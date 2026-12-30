// rc.8: the app's Show the log and Report a problem from
// the page, a key this computer saw sign on another computer (the node's
// KeyView.elsewhere and KEY_ELSEWHERE), a mixed install said on
// every page, and the joining screens in fewer words
// (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/pages8.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store, win } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (v) => textOf([v.banner, v.main].filter(Boolean));
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");

// ---------------------------------------------------------------- the app's two words
const WARN = console.warn;
test("in the app's window, the page asks the app for its log and its report; never in a browser", () => {
  const posted = [];
  const S = state(status({ today: T }));
  assert.equal(L.appTalks(S), false, "a browser: no app");
  S.session.app = true;
  assert.equal(L.appTalks(S), false, "the app's session, but no window.ipc");
  win.ipc = { postMessage: (w) => posted.push(w) };
  try {
    assert.equal(L.appTalks(S), true);
    // Report a problem: the app's Log view and its own report, in the app
    // (9 Nov 2026: the Tor card and Help link both)
    const rep = V.reportProblem(S);
    assert.match(textOf(rep), /^Show the log or report a problem ?. You see the whole report before you post it.$/);
    assert.equal(all(rep, "a").length, 0, "no link in the app: its report opens where to post");
    all(rep, "button")[1].click();
    assert.deepEqual(posted, ["report-problem"]);
    // in a browser, the download page's feedback section, as before
    S.session.app = false;
    assert.equal(textOf(V.reportProblem(S)), "To report a problem, use Send feedback on 6529.io/validator.");
  } finally {
    delete win.ipc;
  }
  // ≡'s list in the app's window, from nav.js (tools/nav15.test.mjs), and
  // the footer of every page there (9 Nov 2026)
  assert.match(APP, /navMenu\(\{ on: T\.on, setup: T\.setup != null, pages, app: appTalks\(S\),/);
  assert.match(APP, /const appLinks = \(\) => appTalks\(S\) \? h\("span\.applinks"/);
  const LIB = readFileSync(new URL("../assets/lib.js", import.meta.url), "utf8");
  // B137: Quit in the window's own menu; the validator service keeps running
  assert.match(LIB, /app \? \[h\("hr\.menusep"\), h\("button\.menuitem", \{ type: "button", onclick: say\(QUIT\.app\), title: tr\(QUIT_TITLE\) \}, tr\(QUIT\.label\)\)\] : null/);
});

// ---------------------------------------------------------------- a key seen elsewhere
const seen = (evidence, o = {}) => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")], mode: o.mode });
  st.keys[0].elsewhere = { evidence, cycle_day: T - 1, since_unix: st.now_unix - 600, ...(evidence === "PEER" ? { peer_id: "12D3KooWOther" } : {}) };
  st.alerts = [{ id: "e", level: "AL1", code: "KEY_ELSEWHERE", cycle_day: null, message: "", raised_unix: st.now_unix - 600, acknowledged: false }];
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  if (o.readOnly) S.session.admin = false;
  return S;
};

test("a key seen on another computer: what it saw in one sentence, and what to do", () => {
  const S = seen("VOTE");
  assert.equal(V.derive(S).state, "elsewhere");
  const v = V.today(S, actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "This computer stopped signing.");
  assert.match(t, new RegExp(`Its key signed ${L.dayDate(T - 1)} on another computer\\. This computer didn't sign that day\\.`));
  assert.match(t, /To keep this one, stop the validator service on the other first\. How\? On a PC or a Mac, choose Stop the validator service in the menu of the 6529 Validator logo, by the clock or in the menu bar\. On Linux, run sudo systemctl stop 6529-validator\./);
  assert.match(t, /To keep the other one, leave this one stopped\. Why it stopped One key on two computers can sign one day twice/);
  assert.doesNotMatch(t, /Replace|[Uu]ninstall|[Pp]ause/, "the same key: never a new authorization, Leave's uninstall or a pause");
  assert.equal(v.top.status, "need");
  assert.equal(V.needsYou(S.status.alerts), 1);
  // each kind of evidence in its own words
  const O = V.machine(S);
  const lede = (e) => V.elsewhereLede(seen(e).status.keys[0], O);
  assert.match(lede("SECOND_VOTE"), /^Its key signed .+ twice: here, and differently on another computer\.$/);
  assert.match(lede("CERTIFICATE"), /^A certificate of .+ holds its key's signature, which this computer never made\.$/);
  assert.equal(lede("PEER"), "Another computer on the network says it runs this key too.");
  assert.equal(V.elsewhereLede({ elsewhere: { evidence: "NEW", cycle_day: T } }, O), "Its key also signs on another computer.");
});

test("Sign again here asks first, Not yet the safe default, then resumes the key by its keyId", () => {
  const S = seen("VOTE");
  const A = actions();
  const v = V.today(S, A);
  const again = all(v.main, "button").find((b) => textOf(b) === "Sign again here");
  assert.ok(again && again.classList.contains("btn-ghost"), "never the primary button");
  again.click();
  assert.equal(S.resumeConfirm, true);
  const asked = V.today(S, A);
  assert.match(words(asked), new RegExp(`Is the other computer stopped\\? If both sign with this key, your identity stops counting for 30 days or more\\. ${L.dayDate(T - 1)} and the days before stay unsigned here\\.`));
  assert.ok(all(asked.main, "button").some((b) => b.id === "notyet" && b.classList.contains("btn-primary")));
  all(asked.main, "button").find((b) => textOf(b) === "It's stopped. Sign again here").click();
  assert.deepEqual(A.calls.find((c) => c[0] === "control")[1], { command: "resume_key", key_id: S.status.keys[0].key.key_id });
  // a page that can only look, and a server: the command
  const R = seen("VOTE", { readOnly: true });
  const r = V.today(R, actions());
  assert.ok(!all(r.main, "button").some((b) => textOf(b) === "Sign again here"));
  assert.match(words(r), /Or sign again here with validator resume --key 9f3a2c71/);
});

test("an excluded account needs a new key, not a resume; the old guess KEY_COPIED is gone", () => {
  const S = seen("SECOND_VOTE");
  S.status.keys[0].excluded_until = T + 30;
  assert.equal(V.derive(S).state, "excluded");
  const st = status({ today: T });
  st.alerts = [{ id: "c", level: "AL4", code: "KEY_COPIED", cycle_day: null, message: "", raised_unix: st.now_unix, acknowledged: false }];
  assert.equal(V.needsYou(st.alerts), 0);
  assert.notEqual(V.derive(state(st)).state, "elsewhere");
  // the alert's words in History, and This computer's row
  const H = seen("VOTE");
  H.path = "/history"; H.alerts = H.status.alerts;
  assert.match(words(P.history(H, actions())), /This computer stopped signing\. Its key also signed on another computer\. What to do/);
  assert.match(words(P.thisMachine(seen("VOTE"), actions())), /Signing Stopped Its key also signed on another computer\. Today says what to do\./);
});

// ---------------------------------------------------------------- a mixed install
test("a mixed install: red on every page, the fix in the system's words, and Today's step instead of Nothing to do", () => {
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.mixedBanner(S), null, "nothing without the service's word");
  S.build = { kind: "DEVELOPMENT", development: "a development build: there is no release.json in C:\\x", release: "0.1.0-rc.8" };
  assert.equal(V.mixedBanner(S), null, "a development build is not a mixed install");
  // The service's word (build_kind), never the reason's text read back.
  S.build = { kind: "DEVELOPMENT", development: "release.json lists another binary", release: "0.1.0-rc.8" };
  assert.equal(V.mixedBanner(S), null, "the kind decides, not the words");
  // A progress file from before build_kind: its note is never read.
  console.warn = () => {};
  S.build = { development: "release.json lists another binary", release: "0.1.0-rc.8" };
  assert.equal(V.mixedBanner(S), null, "the note's words decide nothing");
  console.warn = WARN;
  S.build = { kind: "MIXED", development: "release.json lists another binary", release: "0.1.0-rc.8" };
  const b = V.mixedBanner(S);
  assert.equal(b.getAttribute("role"), "alert");
  assert.equal(textOf(all(b, "span.short")[0]), "Mixed install: install the app again.");
  assert.equal(textOf(all(b, "span.long")[0]), "Mixed install: install the app again. This computer's validator program and its files come from different releases. The app from 6529.io/validator puts them back together.");
  assert.equal(V.holderStep(S), "mixed");
  const tv = V.today(S, actions());
  assert.equal(tv.top.status, "need", "never All good under a red strip");
  const t = words(tv);
  assert.match(t, /Download the app from 6529\.io\/validator and install it again\./);
  assert.doesNotMatch(t, /Nothing to do/);
  // Windows and Linux in their own words
  const W = { ...S, setup: { ...S.setup, os: "windows" } };
  assert.equal(textOf(all(V.mixedBanner(W), "span.short")[0]), "Mixed install: run the installer again.");
  assert.match(textOf(V.mixedAct(W, V.machine(W))), /^Download the installer from 6529\.io\/validator and run it again\.$/);
  const X = { ...S, setup: { ...S.setup, os: "linux" } };
  assert.equal(textOf(all(V.mixedBanner(X), "span.short")[0]), "Mixed install: install the package again.");
  // app.js reads it always, once a minute, and draws the strip on every page
  assert.match(APP, /get\(starting \? "progress" : "build", "\/api\/v1\/progress", starting \? 5000 : 60000/);
  assert.match(APP, /parts\.push\(mixedBanner\(S\)\)/);
});

// The joining screens in fewer words: joining6.test.mjs, beside its joiner.

// ---------------------------------------------------------------- B78: where a member runs
test("B78: a member reached directly at a hosting provider is named by its region, and the page says who says so", async () => {
  const N = await import("../assets/network.js");
  const report = { cycle_day: T - 1, infrastructure: "rack", continent: "EUROPE", country: "DE", software: "0.1.0", source_class: "OWN_NODE" };
  assert.equal(N.whereOf({ report }), "Data center · Germany", "its report, as before");
  const k = { report, place: "Frankfurt (europe-west3) · data center · Google", link: "DIRECT" };
  assert.equal(N.whereOf(k), "Frankfurt (europe-west3) · data center · Google", "this validator's own reading of its address first");
  assert.equal(N.whereOf({ report: null }), null);
  const src = readFileSync(new URL("../assets/network.js", import.meta.url), "utf8");
  // rc.26: with no place, whether its report left it out or none of its
  // reports has reached this computer
  assert.match(src, /row\(tr\("Where"\), said\(addressPlace\(k\) \? `\$\{k\.place\}, from its address as \$\{O\.this\} sees it` : placeOf\(r\) \? `\$\{placeOf\(r\)\}, as its report says` : null\)\)/);
  assert.match(src, /const said = \(v\) => v \|\| \(r \? "Its report doesn't say" : "Not known here"\);/);
  assert.match(src, /const place = whereOf\(k\) \|\| \(k\.report \? "Doesn't say where" : "No report here yet"\);/);
});

// ---------------------------------------------------------------- B119: the Tor options in one line each
test("Tor blocked with Connect without Tor offered: one line per option, the cost behind its How?, no glance cards once it needs the holder", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.tor = { ...st.tor, state: "BLOCKED", reason: "TIMEOUT", since_unix: st.now_unix - 420, attempts: [{ way: "relays", state: "failed", reason: "TIMEOUT", since_unix: st.now_unix - 420, ended_unix: st.now_unix - 300 }], without_tor_here: false };
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.today(S, actions());
  const opts = all(v.main, "div.toropts")[0];
  // the steps themselves, not the lines of a fold's list inside one
  const ol = all(opts, "ol")[0];
  const lines = all(ol, "li").filter((li) => li.parentNode === ol).map((li) => textOf(all(li, "p.toptl")[0]));
  assert.deepEqual(lines.map((x) => x.replace(/ How\?.*$/, "")), ["Check this computer and network.", "Last resort."]);
  assert.ok(all(opts, "button").some((b) => textOf(b) === "Connect without Tor on this network"));
  assert.equal(v.top.status, "need");
  assert.doesNotMatch(words(v), /Your validator|Waiting to connect/, "no glance cards");
});

test("Welcome's checklist: each row's name and state are data, its How? and sentence are words", () => {
  store.clear();
  const S = state(status({ today: D1 - 1, noKey: true }), { setup: undefined });
  const v = U.welcome(S, actions());
  const rows = all(all(v.main, "ul.detect")[0], "li");
  assert.ok(rows.length >= 3);
  for (const li of rows) {
    assert.equal(all(li, "b")[0].getAttribute("data-words"), "data", textOf(li));
    const st = all(li, "span.dstate")[0];
    if (st) assert.equal(st.getAttribute("data-words"), "data");
    for (const s of all(li, "span.lline")) assert.equal(s.getAttribute("data-words"), null);
  }
});

// ---------------------------------------------------------------- who sent the history (rc.8)
test("who sent the history: 6529's Bootstraps by name, one line each in the Network page's place words, no closing line on accounts", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  const boot = (i, location = "Tor, location unknown") => ({ peer_id: `12D3KooWBoot${i}`, location, role: "RELAY", accounts: [], built_in: true });
  st.data.history_sources = [boot(1), boot(2), boot(3), boot(4)];
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], setup: { detected_mode: "home", os: "windows", device: "PC", configurable: [] } });
  const t = words(P.thisMachine(S, actions()));
  assert.match(t, /Who sent this computer the history 4 of 6529's Bootstraps sent it\. This computer checked it against the agreed day 6529 signed, so none of them could change it\./);
  assert.match(t, /(6529 Bootstrap · through Tor ){3}6529 Bootstrap · through Tor/);
  // rc.8: no closing line on accounts, which answered no question a holder has
  assert.doesNotMatch(t, /Computer \d|so where it is stays hidden|authorized key|names (an|no) account/);
  // a data center's, in the fixed wording for places; others by what they are
  st.data.history_sources = [boot(1, "US, data center, Amazon"), { peer_id: "p", location: "DE, data center, Hetzner", role: "SIGNER", accounts: ["0x5eed0000000000000000000000000000000000ab"] }, { peer_id: "q", location: "192.0.0.0/16", role: "RELAY", accounts: [] }];
  st.tor.enabled = false;
  const u = words(P.thisMachine(S, actions()));
  assert.match(u, /3 computers sent it, one of them 6529's Bootstraps\./);
  assert.match(u, /6529 Bootstrap · United States · data center · Amazon A validator · Germany · data center · Hetzner · 0x5eed…00ab A computer · at a public address/);
  assert.doesNotMatch(u, /names an account|reached the one/, "one names an account; no Tor note without Tor");
});
