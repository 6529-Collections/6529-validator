// Language round 6, the merge: where two parts changed the same words, the
// one they now agree on, and what one part asked of another's files,
// each held by a test (setup, Today, the pages and the node).
//
//   node --test crates/node-ui/tools/merge9.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";
import { withNeeds } from "./nodeview.mjs";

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

const DAY_S = DAY;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
// An unsafe release with 0.1.1 out, as the node's UpdateView says it.
function unsafe(paused = false) {
  const st = status({ today: T, now: T * DAY + 3 * 3600, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  const now = st.now_unix;
  st.update = {
    state: "URGENT", check: true, url: "https://6529.io/validator/releases.json", current: "0.1.0-rc.5", listed: true, channel: "test",
    latest: "0.1.1", newer: true, severity: "urgent", reason: "Fixes a vote sent for the wrong day.", notes: null, notes_url: null, date: "2026-11-12", commit: null,
    download_url: "https://6529.io/validator", files: [], deadline_unix: null, deadline_reason: null, unsafe_reason: "It can sign the wrong day.",
    sequence: 15, source: "6529.io", received_unix: now - 3600, checked_unix: now - 600, attempted_unix: now - 600, next_check_unix: now + 3000, error: null,
  };
  st.signing_paused = paused;
  return st;
}

test("the unsafe step is one sentence on the strip, Today, History and Update", () => {
  store.clear();
  const S = state(unsafe(), { grants: [grant({ from: D1 })] });
  const step = V.updateStep(S);
  assert.equal(step, "Press Pause signing now, then install 0.1.1.");
  const al = { code: "UNSAFE_RELEASE", message: "6529 lists 0.1.0-rc.5 as unsafe" };
  assert.match(P.alertText(al, S), new RegExp(`\\*\\* ${step.replace(/\./g, "\\.")} It can sign the wrong day\\. Nothing installs or pauses by itself\\.$`));
  // a paused validator is never told to press Pause, on History or Update
  const Sp = state(unsafe(true), { grants: [grant({ from: D1 })] });
  assert.equal(V.updateStep(Sp), "Signing is paused. Next, install 0.1.1.");
  assert.doesNotMatch(P.alertText(al, Sp), /Press Pause/);
  assert.doesNotMatch(textOf(all(P.update(Sp, actions()).main, ".lede")[0]), /Press Pause/);
});

test("Today's Tor-blocked card is Welcome's: the site by name, a QR code, Copy for the whole address", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY_S + 3 * 3600, cycles: [rec(T, "OPEN")] });
  st.tor.state = "BLOCKED";
  const v = V.today(state(st, { grants: [grant({ from: D1 })] }), actions());
  const how = all(v.main, "details.how").find((d) => /^Where to get bridges/.test(textOf(d)));
  assert.ok(how, "the bridges How?");
  assert.equal(textOf(how), textOf(L.bridgesHow()));
  assert.equal(all(how, "svg.qr").length, 1);
  assert.doesNotMatch(textOf(v.main), /unlisted entrance|plain bridges|transport=/i);
  // the encoder lives in lib.js, so setup.js keeps no second copy
  assert.doesNotMatch(src("setup.js"), /function qrMatrix|const QR_M/);
  assert.equal(U.qrMatrix, undefined);
});

test("a bridge is said one way on Welcome, Today and Settings", () => {
  // rc.18: "blocks" read as Ethereum's; what blocks Tor is a network
  const def = "A bridge is a way into Tor that isn't on public lists, so networks that block Tor often miss it.";
  assert.ok(textOf(L.bridgesHow()).includes(def));
  assert.ok(src("pages.js").includes(def));
  for (const f of ["lib.js", "views.js", "pages.js", "setup.js"]) assert.doesNotMatch(src(f).replace(/\/\/.*$/gm, ""), /unlisted entrance|Plain bridges|Add plain bridges/, f);
});

test("History's alerts: no words for a code no node raises, nobody else's exclusion, no new key for a report", () => {
  // WEIGHT_BASIS: no node raises it (B76)
  assert.doesNotMatch(src("pages.js"), /WEIGHT_BASIS: \[/);
  assert.doesNotMatch(rust("../docs/node/ARCHITECTURE.md"), /WEIGHT_BASIS/);
  store.clear();
  const st = status({ today: T, now: T * DAY_S + 3 * 3600, cycles: [rec(T, "OPEN")] });
  st.alerts = [
    { id: 1, level: "AL4", code: "EVIDENCE", cycle_day: T - 1, message: "evidence", raised_unix: T * DAY_S, acknowledged: false },
    { id: 2, level: "AL2", code: "REPORT_UNSIGNED", cycle_day: T - 1, message: "This validator couldn't sign its daily report, so the report wasn't sent. Its signature for the day isn't affected. (io)", raised_unix: T * DAY_S + 60, acknowledged: false },
  ];
  const S = state(st, { grants: [grant({ from: D1 })] });
  const t = words(P.history(S, actions()));
  assert.doesNotMatch(t, /Another account's key signed/);
  assert.match(t, /This computer couldn't sign its daily report, so the report wasn't sent\. Its signature for the day isn't affected, and you don't need to do anything\./);
  assert.doesNotMatch(t, /Replace this key/);
  assert.equal(P.needsYou(st.alerts), 0, "a report that wasn't signed needs nobody");
  // the vote's own record still needs the holder: the node raises it at AL1
  // when the record refuses for good (driver.rs), and says needs_you
  const now = T * DAY_S + 3 * 3600;
  assert.equal(P.needsYou(withNeeds([{ code: "SIGNER_STATE", level: "AL1", cycle_day: T - 1, message: "Key 9f3a2c71 didn't sign that day, because its signing record is missing", acknowledged: false }], () => now)), 1);
  // moving the whole folder keeps the record (node signer.rs)
  assert.doesNotMatch(V.SIGNER_STATE_WORDS, /folder is moved/);
});

test("Tor blocked reads the same on Today, History and Settings' link", () => {
  assert.equal(P.alertText({ code: "TOR_BLOCKED" }, null), "**Tor is blocked on this network.** Bridges may help.");
  assert.match(src("pages.js"), /TOR_BLOCKED: \["bad", "alert", "\*\*Tor is blocked on this network\.\*\* Bridges may help\.", "Add bridges", "\/settings#privacy"\]/);
});

test("a peer address without a way to reach it: one sentence, the same in the page and the node", () => {
  const w = "Paste the full address the other validator gave you.";
  assert.ok(src("peers.js").includes(`NO_TRANSPORT: "${w}"`));
  assert.ok(rust("node-ui/src/peers.rs").includes(`pub const NO_TRANSPORT: &str = "${w}";`));
});

test("the top bar names the app as the card and installers do", () => {
  // (rc.10: the release under it, views.js releaseShown)
  assert.match(src("app.js"), /h\("span\.word", h\("span\.wname", "6529 Validator"\)/);
});

test("a How? is quiet and stays where it was when it opens", () => {
  const css = src("app.css");
  assert.match(css, /details\.how summary \{[^}]*text-decoration: none;/);
  assert.doesNotMatch(css, /details\.how\[open\] summary \{ display: block/);
  assert.doesNotMatch(css, /details\.how\[open\][^{]*\{[^}]*(order: 5|display: block; margin: 4px 0 0)/);
  // on a phone the first certificate's Save the card comes before its ring
  assert.match(css, /\.moment \.mtext > \.lede, \.moment \.mtext > \.btns \{ order: 3; \}/);
});
