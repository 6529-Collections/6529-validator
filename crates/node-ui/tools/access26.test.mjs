// Settings › Access as node-ui behaves since rc.26: with it
// on, the page answers only this computer and browsers on its private and
// local networks (src/lan.rs), and closes every other connection
// unanswered. It said "It never answers on the internet", and on a server
// with a public address it did. The words here are held to the code: a
// link works once, a sign-in lasts 7 days or until the validator restarts
// (src/auth.rs), and the traffic isn't encrypted. In a data center the safe
// way in is an SSH tunnel. With it on, Access shows the address it answers
// at (session lan_at), when the node found one. The whole screen keeps
// within a phone's first screen of 90 words (docs/ui-words.md; rc.26).
//
//   node --test crates/node-ui/tools/access26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, status, rec, grant, state, actions } from "./fixtures.mjs";
import { BUDGET } from "./budgets.mjs";

const { store } = installDom();
const P = await import("../assets/pages.js");

const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "src");
const auth = readFileSync(join(SRC, "auth.rs"), "utf8");
const lan = readFileSync(join(SRC, "lan.rs"), "utf8");
const routes = readFileSync(join(SRC, "routes.rs"), "utf8");
const T = 20763;
const words = (v) => textOf([v.banner, v.main].filter(Boolean)).replace(/ \./g, ".").replace(/ ,/g, ",");
const access = (S) => words(P.settings(S, actions(), "access"));
const RACK = { detected_mode: "rack", reason: "", os: "linux", device: "rack-1", headless: true, cores: 8, ram_gb: 16, disk_free_gb: 400, tier: "RACK", own_node_found: false, key_password: false, forget_password: false, configurable: ["ui_lan"], settings: null };

// A holder's validator, authorized (so Settings' line under its headline
// shows), with Access on or off as the running validator says (session lan).
function holder(st, setup, on, at) {
  const S = state(st, { bind: on ? "0.0.0.0:41234" : "127.0.0.1:41234", grants: [grant({ from: T - 3 })], ...(setup ? { setup } : {}) });
  S.session.lan = on;
  if (at !== undefined) S.session.lan_at = at;
  return S;
}
// A Mac at home.
const home = (on, at) => holder(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), null, on, at);
// A Raspberry Pi at home.
const pi = (on, at) => holder(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { ...RACK, detected_mode: "home", device: "Raspberry Pi 5" }, on, at);
// A Linux server in a data center.
const rack = (on, at) => holder(status({ today: T, mode: "rack", grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { ...RACK }, on, at);

const TITLE = "Open this page from your phone or another computer at home";
const ROW = "When on, browsers on private and local networks can open it too. Its traffic isn't encrypted, so use it only on networks you trust.";
const LASTS = "Its sign-in lasts 7 days, or until the validator restarts.";

// The words a holder reads in main, by shots.mjs WORDS_OF's rule: a word is
// a run of characters with a letter or a digit; nav, script and style are
// navigation or code; a closed details shows only its summary; rows of data
// (data-words="data") are counted apart. Without a layout this counts all
// of main, which is never less than what its first screen shows.
function mainWords(main) {
  const RX = /[^\s ]+/g;
  const isWord = (w) => /[\p{L}\p{N}]/u.test(w);
  let n = 0;
  const walk = (el) => {
    for (const c of el.childNodes) {
      if (c instanceof Text) n += (c.data.match(RX) || []).filter(isWord).length;
      else if (!(c instanceof Element) || ["NAV", "SCRIPT", "STYLE"].includes(c.tagName) || c.getAttribute("data-words") === "data") continue;
      else if (c.tagName === "DETAILS" && !c.hasAttribute("open")) c.children.filter((s) => s.tagName === "SUMMARY").forEach(walk);
      else walk(c);
    }
  };
  walk(main);
  return n;
}

test("Access with it on and an address fits a phone's first screen of 90 words, at home, on a Pi and in a data center", () => {
  store.clear();
  // All of main within the smaller budget, so the first screen at 390 x 844
  // and at 1440 x 900 are both within theirs, wherever the fold falls.
  assert.deepEqual([BUDGET.first390, BUDGET.first1440], [90, 120]);
  for (const [what, S] of [["home", home(true, "192.168.1.20:41234")], ["Pi", pi(true, "192.168.1.20:41234")], ["data center", rack(true, "10.0.1.5:41234")]]) {
    const v = P.settings(S, actions(), "access");
    const t = words(v);
    assert.match(t, /(Authorized|Signing) for 0x7a3f/, `${what}: the line under the headline is counted too`);
    assert.match(t, /192\.168\.1\.20:41234|10\.0\.1\.5:41234/, what);
    const n = mainWords(v.main);
    assert.ok(n <= BUDGET.first390, `${what}: ${n} words in main: ${t}`);
  }
});

test("Access says who can open the page, unencrypted, in a Settings row's two short lines", () => {
  store.clear();
  for (const S of [home(false), home(true), pi(false), pi(true), rack(false), rack(true)]) {
    const t = access(S);
    assert.ok(t.includes(`${TITLE} ${ROW}`), t);
    assert.doesNotMatch(t, /internet/, "it no longer says it never answers on the internet");
    assert.doesNotMatch(t, /every network|can only show things until|Off by default/);
    assert.doesNotMatch(t, /—|!/, "no em dash, no exclamation mark");
  }
  // docs/ui-words.md: a Settings row is its title and at most one or two
  // short lines; a row's sentence has 12 words at most.
  const row = all(P.settings(home(true), actions(), "access").main, ".setrow").find((r) => textOf(all(r, "b")[0]) === TITLE);
  const lines = all(row, "div")[0].children.filter((c) => c.tagName === "SPAN").map(textOf);
  assert.deepEqual(lines, [ROW]);
  const sentences = ROW.split(/(?<=\.) /);
  assert.equal(sentences.length, 2);
  for (const s of sentences) assert.ok(s.split(/\s+/).length <= 12, s);
});

test("the words match the code: one use, 24 hours, 7 days, sign-ins in memory, the ranges", () => {
  // auth.rs: a link works once for 24 hours; a session lasts 7 days, and the
  // cookie carries the same Max-Age (routes.rs), so not longer after use.
  assert.match(auth, /pub const LOGIN_TTL: Duration = Duration::from_secs\(24 \* 3600\);/);
  // 0.30: a link made here, for this computer or another device, works
  // within 5 minutes
  assert.match(auth, /pub const LOCAL_LOGIN_TTL: Duration = Duration::from_secs\(5 \* 60\);/);
  assert.match(auth, /pub const NETWORK_LOGIN_TTL: Duration = Duration::from_secs\(5 \* 60\);/);
  assert.match(auth, /pub const SESSION_TTL: Duration = Duration::from_secs\(7 \* 24 \* 3600\);/);
  assert.match(auth, /Sessions\s+(\/\/!\s+)?live in memory: a restart asks for a new link\./);
  assert.match(auth, /s\.logins\.remove\(i\);/, "a token is removed once used");
  assert.match(routes, /Max-Age=\{\}",\s+ctx\.cookie_name\(\),\s+crate::auth::SESSION_TTL\.as_secs\(\)/);
  // lan.rs: the private and local ranges, and nothing for a public peer...
  for (const r of ["[127, ..]", "[10, ..]", "[172, 16..=31, ..]", "[192, 168, ..]", "[100, 64..=127, ..]", "[169, 254, ..]", "0xfc00..=0xfdff", "0xfe80..=0xfebf", "to_ipv4_mapped"]) {
    assert.ok(lan.includes(r), r);
  }
  // ...and this computer itself: a peer on the connection's own address.
  assert.match(lan, /allowed\(peer\) \|\| local\.is_some_and\(\|l\| l\.to_canonical\(\) == peer\.to_canonical\(\)\)/);
});

test("with it on, a phone's line names the address it answers at, when the node found one, and how long a sign-in lasts", () => {
  store.clear();
  // Windows and Mac: the link is made here, with its day.
  assert.ok(access(home(true, "192.168.1.20:41234")).includes(`A phone opens it at 192.168.1.20:41234 with a one-time link, made here. Each link works once, within 5 minutes. ${LASTS} Link for another device`), access(home(true, "192.168.1.20:41234")));
  const mono = all(P.settings(home(true, "192.168.1.20:41234"), actions(), "access").main, ".mono").map(textOf);
  assert.ok(mono.includes("192.168.1.20:41234"), "the address on its own, to read out");
  // An older validator sends none; a node that found none sends null.
  for (const at of [undefined, null]) {
    const t = access(home(true, at));
    assert.ok(t.includes(`A phone opens it with a one-time link, made here. Each link works once, within 5 minutes. ${LASTS}`), t);
  }
  // Linux and a Pi: the validator prints the link; where its commands are
  // is said once, in the SSH card.
  const p = access(pi(true, "192.168.1.20:41234"));
  assert.ok(p.includes("A phone opens it at 192.168.1.20:41234 with a one-time link, which the validator prints. Devices"), p);
  assert.match(p, /On a computer with no screen Open it through SSH\. The commands are in Settings, under Advanced\./);
  assert.equal(p.split("Settings, under Advanced").length - 1, 1, "the commands' place said once");
  assert.doesNotMatch(p, /It answers at/, "the address is in the phone's line, said once");
});

test("with it off, the phone's line says it applies once it's on, and names no address", () => {
  store.clear();
  assert.ok(access(home(false)).includes("Make each phone's link here once it's on."));
  for (const S of [pi(false, "192.168.1.20:41234"), rack(false, "10.0.1.5:41234")]) {
    const t = access(S);
    assert.ok(t.includes("Once it's on, a phone opens it with a one-time link, which the validator prints. Devices"), t);
    assert.doesNotMatch(t, /192\.168|10\.0\.1|sign-in lasts|private network\.|safe way in/);
  }
  // Saved on but not running yet: it answers nowhere else yet.
  const pending = home(false, "192.168.1.20:41234");
  pending.lanPending = true;
  const t = access(pending);
  assert.match(t, /On from the next start/);
  assert.doesNotMatch(t, /192\.168/);
});

test("in a data center with it on: only its private network, and the SSH card says the tunnel is the safe way in", () => {
  store.clear();
  const NET = "It answers only on this server's private network";
  const SSH = "On a computer with no screen An SSH tunnel is the safe way in. The commands are in Settings, under Advanced.";
  const t = access(rack(true, "10.0.1.5:41234"));
  assert.ok(t.includes(`${TITLE} ${ROW} ${NET}, at 10.0.1.5:41234. Devices`), t);
  assert.ok(t.includes(SSH), t);
  assert.equal(t.split("SSH").length - 1, 1, "the tunnel said once");
  assert.doesNotMatch(t, /A phone opens it|sign-in lasts|Open it through SSH/);
  assert.ok(access(rack(true)).includes(`${NET}. Devices`), "no address found: the network alone");
  // A data center server on Windows has no SSH card: the line says it.
  const win = rack(true, "10.0.1.5:41234");
  win.setup = { ...RACK, os: "windows" };
  assert.ok(access(win).includes(`${NET}, at 10.0.1.5:41234. The safe way in is an SSH tunnel.`), access(win));
  // A Pi in a data center keeps its own word, "this computer" (views.js).
  const rackPi = rack(true, "10.0.1.5:41234");
  rackPi.setup = { ...RACK, device: "Raspberry Pi 5" };
  assert.ok(access(rackPi).includes("It answers only on this computer's private network, at 10.0.1.5:41234."), access(rackPi));
  // At home, never the data center's words.
  for (const S of [home(true, "192.168.1.20:41234"), pi(true, "192.168.1.20:41234")]) {
    assert.doesNotMatch(access(S), /server's private network|SSH tunnel|data center|safe way in/);
  }
});

test("Where it lives says who can open the page, with no claim about the internet", () => {
  store.clear();
  const where = (S) => textOf(all(P.settings(S, actions(), "").main, "#where-it-lives")[0]).replace(/ \./g, ".");
  const off = where(home(false));
  assert.match(off, /This page It comes from the validator on this computer\. Only this computer can open it, unless you turn on Settings › Access\./);
  assert.doesNotMatch(off, /internet/);
  const on = where(home(true));
  assert.match(on, /This page It comes from the validator on this computer\. Other computers on this computer's private and local networks can open it too, with a one-time link \(Settings › Access\)\./);
  assert.doesNotMatch(on, /internet|\.\./);
  assert.match(where(rack(true)), /Other computers on this server's private and local networks can open it too, with a one-time link \(Settings › Access\)\./);
});

// rc.27: on Windows, Windows Firewall blocks other devices until the
// automatic updater's task adds a rule as SYSTEM (validator firewall.rs),
// and node-ui reads what it did (session firewall: pending, blocked, open).
const E = await import("../assets/explain.js");
const WIN = { detected_mode: "home", reason: "", os: "windows", device: "Desktop PC", headless: false, cores: 12, ram_gb: 32, disk_free_gb: 262, tier: "GREAT", own_node_found: false, key_password: false, forget_password: false, configurable: ["ui_lan"], settings: null };
// The release check as the node sends it, with the updater's last run
// `ranAgo` seconds back (AutoView.updater_ran_unix); null: never.
function update(S, ranAgo) {
  const now = S.now();
  S.status.update = {
    state: "CURRENT", check: true, url: "https://6529.io/validator/releases.json", current: "0.1.0-rc.27", listed: true, channel: "test",
    latest: "0.1.0-rc.27", newer: false, severity: null, reason: null, notes: null, notes_url: null, date: "2026-11-23", commit: null,
    download_url: "https://6529.io/validator", files: [], deadline_unix: null, deadline_reason: null, unsafe_reason: null,
    sequence: 20, source: "6529.io", received_unix: now - 3600, checked_unix: now - 240, attempted_unix: now - 240, next_check_unix: now + 2460, error: null,
    install: "windows", install_file: null, download: null, go_back: null, whats_new: null,
    auto: { on: true, state: "IDLE", download_at: null, waiting_for: null, blocked: null, last: null, updater_ran_unix: ranAgo == null ? null : now - ranAgo },
  };
  return S;
}
// A Windows PC at home, the updater last run `ranAgo` seconds back.
function win(on, at, firewall, ranAgo = 600) {
  const S = update(holder(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { ...WIN }, on, at), ranAgo);
  if (firewall !== undefined) S.session.firewall = firewall;
  return S;
}
const WAITS = "Windows Firewall lets phones in within 15 minutes.";
const NO_UPDATER = "Phones get in once the automatic updater has run. A validator installed from a terminal has none.";
const BLOCKED = "Windows Firewall still blocks phones, because the validator couldn't add its rule.";

test("rc.27: on Windows, the phone's line says while Windows Firewall keeps phones out", () => {
  store.clear();
  // Waiting for the updater's task, which ran within the hour: in place of
  // the sign-in line.
  const w = access(win(true, "192.168.1.20:41234", "pending"));
  assert.ok(w.includes(`A phone opens it at 192.168.1.20:41234 with a one-time link, made here. Each link works once, within 5 minutes. ${WAITS} Link for another device`), w);
  assert.doesNotMatch(w, /sign-in lasts|still blocks/);
  // No updater has run within the hour, or ever (a service set up in a
  // terminal has none): no 15 minutes.
  for (const ranAgo of [3601, null]) {
    const t = access(win(true, "192.168.1.20:41234", "pending", ranAgo));
    assert.ok(t.includes(`A phone opens it at 192.168.1.20:41234 with a one-time link, made here. ${NO_UPDATER} Link for another device`), t);
    assert.doesNotMatch(t, /15 minutes/);
  }
  // Refused: in place of the phone's line; the button stays, for this
  // computer's other browsers.
  const b = access(win(true, "192.168.1.20:41234", "blocked"));
  assert.ok(b.includes(`${BLOCKED} Link for another device`), b);
  assert.doesNotMatch(b, /A phone opens it|within 15 minutes|sign-in lasts/);
  // In place, or an older validator that sends nothing: as before.
  for (const f of ["open", null, undefined]) {
    const t = access(win(true, "192.168.1.20:41234", f));
    assert.ok(t.includes(`Each link works once, within 5 minutes. ${LASTS}`), t);
    assert.doesNotMatch(t, /Firewall/);
  }
  // Off, or saved on and not on yet: nothing about it, whatever it said.
  const pending = win(false, undefined, "pending");
  pending.lanPending = true;
  for (const S of [win(false, undefined, "blocked"), pending]) assert.doesNotMatch(access(S), /Firewall/);
  // On now but saved off (the task then takes the rule away), or switched
  // off just now: no promise of access.
  const savedOff = win(true, "192.168.1.20:41234", "pending");
  savedOff.setup = { ...WIN, settings: { ui_lan: true }, settings_saved: { ui_lan: false } };
  assert.match(access(savedOff), /Off from the next start/);
  const switchedOff = win(true, "192.168.1.20:41234", "blocked");
  switchedOff.lanPending = false;
  for (const S of [savedOff, switchedOff]) assert.doesNotMatch(access(S), /Firewall|Phones get in/);
  // A data center server on Windows: after where it answers.
  const dc = update(rack(true, "10.0.1.5:41234"), 600);
  dc.setup = { ...RACK, os: "windows" };
  dc.session.firewall = "pending";
  assert.ok(access(dc).includes(`It answers only on this server's private network, at 10.0.1.5:41234. The safe way in is an SSH tunnel. ${WAITS}`), access(dc));
  dc.session.firewall = "blocked";
  assert.ok(access(dc).includes(`at 10.0.1.5:41234. The safe way in is an SSH tunnel. ${BLOCKED}`), access(dc));
});

test("rc.27: every Windows state of Access fits a phone's first screen of 90 words", () => {
  store.clear();
  for (const [f, ranAgo] of [["pending", 600], ["pending", null], ["blocked", 600], ["open", 600]]) {
    const v = P.settings(win(true, "192.168.1.20:41234", f, ranAgo), actions(), "access");
    const n = mainWords(v.main);
    assert.ok(n <= BUDGET.first390, `${f}, updater ${ranAgo}: ${n} words in main: ${words(v)}`);
  }
  // The page reads node-ui's three states (lan.rs firewall_state).
  for (const s of ['"open"', '"blocked"', '"pending"']) assert.ok(lan.includes(s), s);
});

test("rc.27: Help says why a phone can't open the page, and on Windows what to do about the firewall", () => {
  store.clear();
  const help = (S) => textOf(E.topic(S, actions(), "problems").main).replace(/ \./g, ".").replace(/ ,/g, ",");
  const w = help(win(true, "192.168.1.20:41234", "blocked"));
  assert.ok(w.includes("Why can't my phone open the page?"), w);
  assert.ok(w.includes("Turn on Settings › Access, then open a one-time link on the phone, on the same home network as this computer."), w);
  assert.match(w, /Windows lets phones in only on a network it has set to Private\. In Windows Settings, under Network & internet, choose your network and set it to Private\./);
  assert.match(w, /a policy on this computer may forbid rules like the validator's, as on many work computers\. Whoever manages it can allow the page's port for validator\.exe\./);
  assert.ok(E.topic(win(true), actions(), "problems").main.querySelector('a[href="/settings/access"]'), "the way to Access");
  // A Mac has no Windows Firewall to set up.
  const mac = help(home(true));
  assert.ok(mac.includes("Why can't my phone open the page?"), mac);
  assert.ok(mac.includes("Turn on Settings › Access, then open a one-time link on the phone"), mac);
  assert.doesNotMatch(mac, /Windows Settings|set to Private/);
});
