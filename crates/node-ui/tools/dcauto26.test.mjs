// rc.26, data-center mode chosen by itself (setup.js modeChoice). The .deb
// and the AppImage run `validator init --mode auto`, which chooses
// data-center mode where the firmware names a cloud provider; Welcome's
// first row and This computer's "Where it runs" say so, with a button back
// to home mode. At home on a hosting company's address (a VPN's exit, or a
// rented server) they offer data-center mode and never switch by
// themselves. Either button is Configure's `mode`, which the node saves for
// the next start; the row then says so, with the way back.
//
//   node --test crates/node-ui/tools/dcauto26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all, wordsOf } from "./dom.mjs";
import { status, rec, state, actions } from "./fixtures.mjs";

installDom();
const U = await import("../assets/setup.js");
const P = await import("../assets/pages.js");
const V = await import("../assets/views.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const api = readFileSync(join(HERE, "..", "..", "node", "src", "api.rs"), "utf8");
const CONFIGURABLE = [...api.match(/pub const CONFIGURABLE: \[&str; \d+\] = \[([^\]]*)\]/)[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
// The node's answer to a change it saves for the next start (api.rs
// RESTART_WORDS), which app.js warningWords puts in this system's words.
const RESTART_WORDS = api.match(/pub const RESTART_WORDS: &str = "([^"]*)"/)[1].replace(/\\\s+/g, "");
const T = 20763;
const HETZNER = { continent: "EUROPE", infrastructure: "rack", country: "DE", country_source: "DETECTED", country_published: true, continent_published: true, ip_data: true, hosting: "Hetzner", state: null, metro: null };

// A Linux server on release night, no key yet, as the node's SetupView has
// it: `auto` is SetupView.mode_auto, `offer` SetupView.datacenter_offer,
// `saved` config.toml's settings where they differ from the running ones.
function server({ mode = "rack", auto = null, offer = null, saved = null, admin = true, configurable = CONFIGURABLE, os = "linux", done = false } = {}) {
  const st = status({ today: T, noKey: !done, grantedFor: done ? T : null, cycles: [rec(T, "OPEN")], pending: done ? [] : ["KEY", "GRANT"], mode, location: offer || mode === "rack" ? HETZNER : undefined });
  const S = state(st, {
    setup: {
      detected_mode: mode, reason: "", os, device: null, headless: os === "linux", cores: 8, ram_gb: 32, disk_free_gb: 900, tier: "CLOUD_VM", own_node_found: false,
      configurable, settings: { mode, tor_enabled: mode !== "rack" }, settings_saved: saved, mode_auto: auto, datacenter_offer: offer,
    },
  });
  S.session.admin = admin;
  return S;
}

// Actions that keep the second argument too: null leaves the flash to the
// node's own answer (app.js A.control: warningWords of its restart words).
function recorder() {
  const A = actions();
  A.control = async (c, okText) => { A.calls.push(["control", c, okText]); return { reply: "configured", warnings: [RESTART_WORDS], restart: true }; };
  return A;
}

const firstRow = (S, A = recorder()) => all(all(U.welcome(S, A).main, ".detect")[0], "li")[0];
const buttons = (n) => all(n, "button");
function whereRow(S, A = recorder()) {
  const dt = all(P.thisMachine(S, A).main, "dt").find((d) => textOf(d) === "Where it runs");
  const kids = dt.parentNode.childNodes;
  return kids[kids.indexOf(dt) + 1];
}

test("chosen by itself on a cloud server: Welcome says so, and its one button goes back to home mode", async () => {
  const S = server({ auto: "Amazon EC2" });
  const A = recorder();
  const row = firstRow(S, A);
  assert.equal(textOf(row), "In a data center Set It chose this by itself, since this is a cloud server. Switch to home mode");
  // The row's meaning, in the card's one fold: why, what the mode does,
  // and that the country is in daily reports only by the holder's choice
  // (rc.26).
  const means = textOf(all(U.welcome(S, A).main, ".checkmeans")[0]);
  assert.match(means, /In a data center\. Amazon EC2 runs this server, so the validator chose this mode\. Tor is off, and it keeps one peer ID\. Daily reports name its country only while you have Show my country on\./);
  assert.doesNotMatch(means, /firmware|other validators connect to/);
  const [b] = buttons(row);
  assert.equal(buttons(row).length, 1);
  b.click();
  await new Promise((r) => setTimeout(r, 0));
  // Configure's mode, the node's own word for it; no words of the page's
  // own, so the flash is the node's restart answer in this system's words.
  assert.deepEqual(A.calls, [["control", { command: "configure", mode: "home" }, null]]);
  assert.match(RESTART_WORDS, /^Saved to config\.toml\. Restart the validator/, "app.js warningWords knows it");
  assert.equal(P.restartWords(S, V.machine(S)), "To use it now, run sudo systemctl restart 6529-validator in a terminal.");
});

test("once saved, the row says when it changes, and its button changes it back", async () => {
  // The node removed the record with the holder's choice (api.rs
  // configure_with), and config.toml now differs from the running mode.
  const S = server({ saved: { mode: "home", tor_enabled: false } });
  const A = recorder();
  const row = firstRow(S, A);
  // The way back keeps the mode it runs in (the fourth review).
  assert.equal(textOf(row), "In a data center Set Home mode from the next start. Keep data-center mode");
  buttons(row)[0].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls, [["control", { command: "configure", mode: "datacenter" }, null]]);
  // And the other way: data-center mode saved at home, kept home in one
  // click, Tor staying on.
  const H = server({ mode: "home", saved: { mode: "rack", tor_enabled: true }, offer: { by: "ADDRESS", provider: "Hetzner" } });
  const B = recorder();
  const hrow = firstRow(H, B);
  assert.equal(textOf(hrow), "At home Set Data-center mode from the next start. Keep home mode");
  buttons(hrow)[0].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(B.calls, [["control", { command: "configure", mode: "home" }, null]]);
});

test("at home on a hosting company's address, data-center mode is offered, never made", async () => {
  const S = server({ mode: "home", offer: { by: "ADDRESS", provider: "Hetzner" } });
  const A = recorder();
  const row = firstRow(S, A);
  // The company's data center, as hostingWords names it, in one sentence
  // (the fourth review); a VPN's exit, the case to keep home, in the How?.
  assert.equal(textOf(row), "At home Set This computer's address is in Hetzner's data center. Switch to data-center mode");
  assert.match(textOf(all(U.welcome(S, A).main, ".checkmeans")[0]), /At home\. On a VPN, keep home mode\. Data-center mode turns Tor off, and daily reports name this computer's country only while you have Show my country on\./);
  assert.equal(S.status.mode, "home", "nothing switched by itself");
  assert.deepEqual(A.calls, [], "nothing sent before the press");
  // With Tor on, the press asks first (the fourth review), in words made
  // for a rented server or a VPN (the fifth); Keep home mode sends nothing.
  A.rerender = () => {};
  buttons(row)[0].click();
  assert.equal(S.modeConfirm, true);
  assert.deepEqual(A.calls, [], "nothing sent on the first press");
  let open = firstRow(S, A);
  assert.equal(textOf(all(open, ".bad-card")[0]), "Turn Tor off? Data-center mode turns Tor off, so other validators and the servers this computer reads from see its internet address. That's fine on a rented server. At home or on a VPN, it can link your identity to your home. Keep home mode Switch anyway");
  assert.equal(textOf(all(open, ".bad-card")[0]), `${U.OFFER_TOR_OFF} ${U.offerTorOffWords(V.machine(S))} Keep home mode Switch anyway`);
  buttons(open).find((b) => textOf(b) === "Keep home mode").click();
  assert.equal(S.modeConfirm, false);
  assert.deepEqual(A.calls, []);
  buttons(firstRow(S, A))[0].click();
  open = firstRow(S, A);
  buttons(open).find((b) => textOf(b) === "Switch anyway").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls, [["control", { command: "configure", mode: "datacenter" }, null]]);
  assert.equal(S.modeConfirm, false);
  // Tor off already (the usual way a VPN's exit shows up as a hosting
  // address), or saved off for the next start: one click, no question,
  // since nothing turns off (the fifth review).
  for (const [running, saved] of [[false, null], [true, { mode: "home", tor_enabled: false }]]) {
    const off = server({ mode: "home", offer: { by: "ADDRESS", provider: "Hetzner" }, saved });
    off.status.tor.enabled = running;
    const D = recorder();
    D.rerender = () => {};
    const orow = firstRow(off, D);
    buttons(orow)[0].click();
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(D.calls, [["control", { command: "configure", mode: "datacenter" }, null]], `${running} ${JSON.stringify(saved)}`);
    assert.notEqual(off.modeConfirm, true);
    assert.equal(all(firstRow(off, D), ".bad-card").length, 0, "no question");
  }
  // And Tor saved on for the next start, though off now: it asks.
  const later = server({ mode: "home", offer: { by: "ADDRESS", provider: "Hetzner" }, saved: { mode: "home", tor_enabled: true } });
  later.status.tor.enabled = false;
  const E = recorder();
  E.rerender = () => {};
  buttons(firstRow(later, E))[0].click();
  assert.deepEqual(E.calls, []);
  assert.equal(all(firstRow(later, E), ".bad-card").length, 1);
  // The IP data's "Other hosting" names no company.
  const other = server({ mode: "home", offer: { by: "ADDRESS", provider: "Other hosting" } });
  assert.match(textOf(firstRow(other)), /^At home Set This computer's address is in a data center\. Switch to data-center mode$/);
  // A cloud's virtual machine at home (set up before rc.26, by hand, or
  // on OpenStack, which also runs private clouds).
  const cloud = server({ mode: "home", offer: { by: "CLOUD", provider: "OpenStack" } });
  const C = recorder();
  const crow = firstRow(cloud, C);
  assert.equal(textOf(crow), "At home Set This is a cloud server, where data-center mode is usual. Switch to data-center mode");
  // A cloud's own machine: one click, no question (the fourth review).
  buttons(crow)[0].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(C.calls, [["control", { command: "configure", mode: "datacenter" }, null]]);
  const means = textOf(all(U.welcome(cloud, recorder()).main, ".checkmeans")[0]);
  assert.match(means, /At home\. OpenStack runs this computer\. Data-center mode turns Tor off, and daily reports name this computer's country only while you have Show my country on\./);
  assert.doesNotMatch(means, /firmware/);
});

test("nothing to say: a mode the holder chose, an older node, a page that can only look", () => {
  for (const S of [server(), server({ mode: "home" })]) {
    const row = firstRow(S);
    assert.match(textOf(row), /^(In a data center|At home) Set$/);
    assert.equal(buttons(row).length, 0);
  }
  // A data center the holder chose: what it does, and the country by the
  // holder's choice (it listens on nothing by
  // default, so no word of others connecting to it).
  assert.match(textOf(all(U.welcome(server(), recorder()).main, ".checkmeans")[0]), /In a data center\. This server was set up for a data center\. Tor is off, and it keeps one peer ID\. Daily reports name its country only while you have Show my country on\./);
  // Tor as it is: a data center can have it on (--tor on, or Settings;
  // rc.26).
  for (const auto of [null, "Amazon EC2"]) {
    const on = server({ auto });
    on.status.tor.enabled = true;
    const means = textOf(all(U.welcome(on, recorder()).main, ".checkmeans")[0]);
    assert.match(means, /In a data center\. [^.]*\. Tor is on, and it keeps one peer ID\. Daily reports name its country/, String(auto));
    assert.doesNotMatch(means, /Tor off/);
  }
  // A How? holds 35 words at most (docs/ui-words.md: a word is a run of
  // letters or digits), with the longest provider name the node gives.
  const words = (t) => (t.match(/[\p{L}\p{N}]+/gu) || []).length;
  const hows = [U.rackHow(false), U.rackHow(true), U.modeChoice(server({ auto: "Google Compute Engine" }), recorder()).how,
    U.modeChoice(server({ mode: "home", offer: { by: "CLOUD", provider: "Google Compute Engine" } }), recorder()).how,
    U.modeChoice(server({ mode: "home", offer: { by: "ADDRESS", provider: "Hetzner" } }), recorder()).how];
  for (const h of hows) assert.ok(words(h) <= 35, `${words(h)} words: ${h}`);
  // A node that can't change the mode, or an older one without the fields.
  assert.equal(textOf(firstRow(server({ auto: "Amazon EC2", configurable: CONFIGURABLE.filter((f) => f !== "mode") }))), "In a data center Set");
  assert.equal(U.modeChoice(server({ auto: undefined, offer: undefined }), recorder()), null);
  // Signed out: the words, no button.
  const looking = firstRow(server({ auto: "Amazon EC2", admin: false }));
  assert.equal(textOf(looking), "In a data center Set It chose this by itself, since this is a cloud server.");
  assert.equal(buttons(looking).length, 0);
});

test("This computer's Where it runs says the same, with the same switch", async () => {
  const S = server({ auto: "Amazon EC2" });
  const A = recorder();
  const dd = whereRow(S, A);
  assert.equal(textOf(dd), "Data center Tor is off, so other validators and servers see this server's address. It chose this by itself, since this is a cloud server. Switch to home mode");
  buttons(dd)[0].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.filter((c) => c[0] === "control"), [["control", { command: "configure", mode: "home" }, null]]);
  const offer = whereRow(server({ mode: "home", offer: { by: "ADDRESS", provider: "Hetzner" }, os: "windows" }));
  assert.match(textOf(offer), /This computer's address is in Hetzner's data center\. Switch to data-center mode$/);
  // This computer offers it after setup too; Welcome then doesn't
  // (no asking again on each visit).
  const set = server({ mode: "home", offer: { by: "ADDRESS", provider: "Hetzner" }, os: "windows", done: true });
  assert.match(textOf(whereRow(set)), /Switch to data-center mode$/);
  assert.equal(textOf(firstRow(set)), "At home Set");
  const auto = server({ auto: "Amazon EC2", done: true });
  assert.match(textOf(firstRow(auto)), /It chose this by itself/, "the note of a mode chosen by itself stays");
  assert.equal(textOf(whereRow(server())), "Data center Tor is off, so other validators and servers see this server's address.");
});

// ---------------------------------------------------------------- the word budgets
// docs/ui-words.md's budgets on the four views shots.mjs draws, with no
// browser (no build box has Chrome): the fake's own answers for
// welcome-dcauto and welcome-dcoffer:win (tools/fakedc26.json, which
// tests/fake_dcmode.rs holds to the fake), each page's words counted by
// dom.mjs wordsOf, shots.mjs WORDS_OF's rules. The first screen's budget
// needs layout and is not measured here.
const B = await import("./budgets.mjs");
const FAKE = JSON.parse(readFileSync(join(HERE, "fakedc26.json"), "utf8"));

test("the four rc.26 views keep docs/ui-words.md's budgets, counted on the fake's own answers", () => {
  const views = [["welcome-dcauto", "welcome-dcauto", "/setup/welcome"], ["welcome-dcoffer", "welcome-dcoffer:win", "/setup/welcome"],
    ["this-dcauto", "welcome-dcauto", "/this"], ["this-dcoffer", "welcome-dcoffer:win", "/this"]];
  for (const [name, scenario, path] of views) {
    const F = FAKE[scenario];
    assert.ok(F && F.status && F.setup, `${scenario} in tools/fakedc26.json`);
    const S = state(F.status, { setup: F.setup, network: F.network });
    S.keys = F.keys;
    S.path = path;
    const A = recorder();
    const v = path === "/this" ? P.thisMachine(S, A) : U.welcome(S, A);
    const w = wordsOf(v.main);
    // The page's own lines are there, so the count is of the right page.
    const t = textOf(v.main);
    assert.match(t, scenario.startsWith("welcome-dcauto") ? /It chose this by itself, since this is a cloud server\./ : /This computer's address is in Hetzner's data center\./, name);
    // Every budget but the first screen's (the widths don't change these
    // counts without layout). Welcome's headline (9 words) and lede (24)
    // are every Welcome's, the lines of 14 Nov, over their budgets
    // before rc.26: held here to the same page without the mode's line,
    // so this change adds no word to them.
    const said = `${name}: ${JSON.stringify({ answer: w.answer, page: w.page, folded: w.folded, headline: w.headline, lede: w.lede, howMax: w.howMax })}`;
    const plain = state(F.status, { setup: { ...F.setup, mode_auto: null, datacenter_offer: null }, network: F.network });
    plain.keys = F.keys;
    plain.path = path;
    const w0 = wordsOf((path === "/this" ? P.thisMachine(plain, recorder()) : U.welcome(plain, recorder())).main);
    assert.deepEqual([w.headline, w.lede], [w0.headline, w0.lede], said);
    const problems = B.budgetProblems(path, 0, {}, { ...w, first: 0 }).filter((p) => !/^W (headline|lede):/.test(p));
    assert.deepEqual(problems, [], said);
    assert.ok(w.page <= B.BUDGET.page && w.page > w0.page, said);
    console.log(`${said}, without the mode's line ${w0.page}`);
  }
});
