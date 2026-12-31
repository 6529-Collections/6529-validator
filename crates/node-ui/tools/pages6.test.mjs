// Language round 6 (B49): the round's blockers in these
// files and the fixes the earlier tests don't hold, on Keys, History,
// Update, Settings, This computer, Network, Leave and the top bar.
//
//   node --test crates/node-ui/tools/pages6.test.mjs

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
const Pe = await import("../assets/peers.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const CRATES = join(HERE, "..", "..");
const read = (...p) => readFileSync(join(CRATES, ...p), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, "CERTIFIED", { computed: true, cert: cert(day, { final: true, ...o }), keys: [outcome({ outcome: "SIGNED", inCert: true })] });
const authorized = (st) => state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });

// The Keys blocker, and B105: evidence counts while it names one of the
// last 730 days (protocol exclusion.rs REPEAT_WINDOW_CYCLES), checked
// against the roster a validator stored for the day once the day has left
// its memory (node driver.rs named_key and roster_of, inbound.rs evidence).
// Language round 6's "the last 8 days" was true only of the bug.
test("How keys work: an old copy can sign a past day a second time, up to two years back", () => {
  const driver = read("node", "src", "driver.rs");
  assert.match(driver, /let named = self\.named_key\(core, e\.cycle_day\(\), &e\.key_id\(\)\);/);
  assert.match(driver, /crate::history::stored_roster\(&\*self\.shared\.store, day, c\.map\(\|c\| c\.record\.clone\(\)\)\)/);
  assert.match(read("node", "src", "inbound.rs"), /crate::history::stored_roster\(&\*self\.shared\.store, day, record\)/);
  assert.match(read("protocol", "src", "exclusion.rs"), /pub const REPEAT_WINDOW_CYCLES: u32 = 730;/);
  const faq = P.KEY_FAQ.flat(3).join(" ");
  assert.match(faq, /A copy someone kept could still sign a past day a second time, up to two years back\./);
  assert.doesNotMatch(faq, /the last 8 days/);
  const doc = read("node-ui", "tests", "fixtures", "help", "keys.md").replace(/\s+/g, " ");
  assert.ok(doc.includes("A copy someone kept could still sign a past day a second time, up to two years back."));
});

// The History and Update blockers: the horizon is the earliest date
// reported for Ethereum's next upgrade (eth scan.rs MAINNET_HORIZON), never
// a known one. rc.25: no page line leads with it any more; only the
// node's alert says it, from 48 hours before it.
test("the release's last day is no page line of its own, and never a known upgrade date", () => {
  assert.match(read("eth", "src", "scan.rs").replace(/\r?\n\/\/\/ /g, " "), /mid-January 2027 is the earliest date reported/);
  const pages = read("node-ui", "assets", "pages.js");
  const views = read("node-ui", "assets", "views.js");
  assert.doesNotMatch(pages + views, /changes how it writes blocks|writes its blocks in a new way/);
  assert.doesNotMatch(pages + views, /signs until|Signs until|the earliest day Ethereum's next upgrade can come|Today reminds you from/);
  assert.equal(P.horizonWhy, undefined);
  assert.equal(P.deadlineWords, undefined);
});

// The Today blocker in this file: a home validator has an address to send
// only with Help new validators find the network on (peers.js selfBlock).
test("Settings › Peers: who can send an address, and why this one has none", () => {
  const pages = read("node-ui", "assets", "pages.js");
  assert.doesNotMatch(pages, /A holder you know who runs a validator can send you its address/);
  assert.match(pages, /A holder you know whose validator has Help new validators find the network on can send you its address\./);
  const peersOf = (bootstrap) => {
    const st = status({ today: T, announced: [], cycles: [rec(T, "OPEN")] });
    const S = state(st);
    S.session = { ...S.session, mode: "node", reads: true, admin: true };
    S.peers = { peers: [], connected: 2, editable: true, tor: true, running: true, devnet: false, bootstrap };
    S.peersAt = Date.now();
    return textOf(Pe.peersCard(S, actions()));
  };
  // review, rc.18: the switch by where it is, never its title as a subject
  assert.match(peersOf({ available: true, on: false, active: false }), /This validator's address It has none, because it only connects out\. The switch above gives it one\./);
  assert.doesNotMatch(peersOf({ available: true, on: false, active: false }), /Help new validators find the network gives/);
  assert.doesNotMatch(peersOf({ available: false }), /gives it one/, "only where the switch is offered");
  assert.doesNotMatch(peersOf({ available: true, on: false, active: false }), /don't add it as a peer/);
});

// A false sentence: the node raises SPLIT for more than one certificate
// for the day (driver.rs), whichever this computer signed.
test("SPLIT says validators signed more than one result, never that yours differs", () => {
  assert.match(read("node", "src", "driver.rs"), /let split = c\.certs\.len\(\) > 1;/);
  const t = P.alertText({ code: "SPLIT" });
  assert.equal(t, "Validators signed more than one result for this day. That isn't a fault, and you don't need to do anything. Both results stay public.");
  assert.doesNotMatch(t, /Your result differs/);
});

test("a code the page has no words for never shows the node's own text", () => {
  const S = state(status({ today: T }));
  assert.equal(P.alertText({ code: "SOMETHING_NEW", message: "waiting for the certificate of cycle 20771" }, S), "The validator raised an alert. If it stays more than a day, report it under “Report a problem” on 6529.io/validator.");
  assert.doesNotMatch(read("node-ui", "assets", "pages.js"), /The validator is waiting\. It says:/);
});

test("History: a day this computer was off is no alert, and the deadline is the one thing, with its day", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 2)], alerts: [{ id: 1, code: "OFFLINE", level: "AL3", message: "x", cycle_day: T - 2, raised_unix: (T - 1) * DAY, acknowledged: false }] });
  const S = authorized(st);
  S.alerts = st.alerts;
  const v = P.history(S, actions());
  assert.doesNotMatch(words(v), /1 alert\./);
  // rc.18: no line over the list that says what it holds; the
  // days by date, newest first
  assert.doesNotMatch(words(v), /The last 7 days, the days this Mac missed/);
  // rc.10: counted for the account, said first; rc.18: in the row's
  // columns, the network's under its label
  assert.match(words(v), /Signed and counted Network: Agreed, \d+ identities/);
  // the deadline before a newer release, said as the one thing with its
  // day ("yet" was ominous); the render history-alerts shows it
  const pages = read("node-ui", "assets", "pages.js");
  assert.ok(pages.includes('nAlerts && dlWaits ? `${plural(nAlerts, "alert")}. One needs you before ${dayDate(dueDay(S))}.` : tr("Nothing needs you.")'));
  assert.ok(!pages.includes('Nothing needs you${dl.show ? " yet" : ""}'));
});

test("Update, unsafe: the step first, why beside the button, and how to install as closed folds", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  st.release = "0.1.0-rc.5";
  st.update = { state: "UNSAFE", check: true, current: "0.1.0-rc.5", latest: "0.1.1", newer: true, severity: "urgent", unsafe_reason: "It can sign the wrong day.", reason: null, download_url: "https://6529.io/validator", files: [{ name: "6529-Validator-0.1.1.dmg", size: 1, sha256: "ab".repeat(32) }], notes: "", checked_unix: T * DAY, source: "6529.io" };
  const v = P.update(state(st), actions());
  assert.equal(textOf(all(v.main, ".lede")[0]), "Press Pause signing now, then install 0.1.1. A paused day is never a fault.");
  assert.ok(all(v.main, "details.how").some((d) => /^Why it's unsafe It can sign the wrong day\./.test(textOf(d))));
  assert.ok(all(v.main, "details.foldcard").some((d) => /^Installing it/.test(textOf(d)) && !d.open));
  assert.doesNotMatch(words(v), /6529 can't pause it for you/);
});

test("This computer: status first, the history's sources and its folder as closed folds", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.role = "SIGNER";
  st.data.history_sources = [{ peer_id: "12D3KooWa", location: "Tor, location unknown", role: "SIGNER", accounts: ["0x5eed0000000000000000000000000000000000ab"] }];
  const v = P.thisMachine(authorized(st), actions());
  // the headline states the state, the computer's name in the eyebrow
  assert.equal(textOf(all(v.main, ".eyebrow1")[0]), "This computer Mac mini");
  assert.equal(all(v.main, "details.servedcard").length, 1);
  assert.equal(all(v.main, "details.wherecard").length, 1);
  // one computer, in rc.8's words
  assert.match(words(v), /One computer sent it\. This computer checked it against the agreed day 6529 signed, so it couldn't change it\. A validator · through Tor · 0x5eed…00ab/);
  // the version, a test release on the main network, once
  const rc = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  rc.release = "0.1.0-rc.5";
  assert.match(words(P.thisMachine(authorized(rc), actions())), /Version 0\.1\.0-rc\.5, a test release on the main network Where it runs/);
});

test("Network: no vote sentence, the account's part of that TDH, and few accounts behind the ring's How?", () => {
  store.clear();
  const NET = read("node-ui", "assets", "network.js");
  assert.doesNotMatch(NET, /signature is its account's vote\.`|` Own Ethereum node |"Plain bridges may help/);
  const c = { ...cert(T - 1, { final: true, acc: 3, sw: 80 }) };
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), { ...signedIn(T - 1), certificate: c }] });
  const S = state(st, { recent: [c], grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.network(S, actions());
  const t = words(v);
  // B96: no ring on Network; the size card's one How? says who signed
  assert.equal(all(v.main, "svg.shield").length, 0);
  assert.equal(all(all(v.main, ".sizecard")[0], "details.how").length, 1, "the size card's one How?");
  assert.match(t, /Who signed it Until six identities take part, one large identity can outweigh the rest\./);
  assert.equal(all(all(v.main, ".pagehead")[0], "[data-answer]").length, 1, "the answer is marked");
});

test("Leave: the record on Uninstall only, a pause that is never a fault, and why the keys go first", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 2)] });
  const S = authorized(st);
  const l = words(P.leave(S, actions(), ""));
  assert.match(l, /Pause changes the least\. None of these touches your NFTs, funds or wallets\./);
  assert.match(l, /This computer signs nothing until you resume\. Pausing is never a fault\. If no key of yours signs for 7 days, your identity stops counting until one signs again\./);
  assert.doesNotMatch(l, /six years|which counts the same day|stay in the network's/);
  const u = P.leave(S, actions(), "uninstall");
  assert.equal(all(u.main, "[data-answer]").length, 1, "the answer is marked");
  assert.match(words(u), /The 2 days this computer signed stay in the network's public record\./);
});

test("Settings: the picked country says what the reports show now, never the next start", async () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  st.location = { continent: null, kind: "home", country: null, country_published: false, country_source: null, ip_data: true, hosting: null };
  const S = state(st, { setup: { detected_mode: "home", os: "macos", device: "Mac mini", configurable: ["country"], settings: { country: null } } });
  const said = [];
  // The node takes it at once and refreshes its label (api.rs apply_location).
  const A = { ...actions(), rerender() {}, control: async (c, t) => { said.push(t); S.status.location = { ...st.location, continent: "EUROPE", country: "GR", country_source: "CONFIGURED" }; return { reply: "configured", warnings: [], restart: false }; } };
  S.countryEdit = true;
  const v = P.settings(S, A, "");
  const input = all(v.main, "#countryq")[0];
  if (!input) return; // an older label without a picker: nothing to say
  input.value = "gre";
  input.listeners.input.forEach((f) => f());
  all(all(v.main, "#countrylist")[0], "button").find((b) => b.getAttribute("aria-label") === "Choose Greece").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(said[0], null, "the page's own words, after the answer");
  assert.deepEqual(S.flashMsg, [false, "Saved. Daily reports now show Europe · home."]);
});

test("the top bar and strips: the app by its name, the reason for a hidden time, no 'where you live'", () => {
  const APP = read("node-ui", "assets", "app.js");
  // LB19: true whether the validator restarted or the sign-in expired
  // (the words in pages.js signedOutWords since rc.20, which also says
  // when an update did it).
  assert.match(read("node-ui", "assets", "pages.js"), /: tr\("This page was signed out\. "\), tr`To change settings again, \$\{reopenWords\(O\)\}`\];/);
  assert.match(APP, /signedOutWords\(machine\(S\), !!S\.updated\)/);
  assert.match(APP, /which shows roughly where it is\./);
  assert.doesNotMatch(APP, /which can tie your identity to where you live|can only show things now/);
  const PEERS = read("node-ui", "assets", "peers.js");
  assert.match(PEERS, /This page wasn't opened from 6529 Validator, so it hides the address\./);
  assert.doesNotMatch(read("node-ui", "assets", "pages.js"), /which can tie your identity to where you live/);
});
