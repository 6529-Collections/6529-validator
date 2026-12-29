// Settings with every switch the node offers (B154). rc.8's Settings drew
// "Ask the Tor Project for bridges" with a name pages.js never imported, so
// on every home node it threw and the screen stayed as it was (a tester:
// "when I click on Settings in the app, nothing happens"). The page tests
// and the fake node never listed bridge_service, so nothing drew the row.
// Here the list is the node's own (node/src/api.rs CONFIGURABLE), with the
// settings rc.8's signed validator answered on a Mac, on each system, at
// home and in a data center.
//
//   node --test crates/node-ui/tools/settings9.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { tr } from "../assets/language.js";
import { installDom, textOf } from "./dom.mjs";
import { status, rec, state, actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const api = readFileSync(join(ROOT, "crates", "node", "src", "api.rs"), "utf8");
const CONFIGURABLE = [...api.match(/pub const CONFIGURABLE: \[&str; \d+\] = \[([^\]]*)\]/)[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);

// The settings as the node sends them (rc.8's signed validator, a fresh
// home install on a Mac), with a bridge line and a chosen server, so the
// rows that only show then are drawn too.
const settings = (mode) => ({
  mode, tor_enabled: mode === "home", tor_ethereum: true, bridges: 1, own_node: null, own_node_beacon: null,
  servers: ["publicnode=https://ethereum-rpc.publicnode.com"], history_mode: "agreed", publish_country: false, publish_continent: true,
  ui_lan: false, python: false, country: null, update_check: true, always_bridge: false, hide_block_turns: false, bridge_service: true, local_time: false,
  bad_bridges: [{ line: "https://bridges.example/", why: "WEB_ADDRESS", transport: null }],
  server_list: [
    { name: "publicnode", role: "execution", url: "https://ethereum-rpc.publicnode.com", chosen: true },
    { name: "publicnode-beacon", role: "beacon", url: "https://ethereum-beacon-api.publicnode.com", chosen: false },
  ],
});

const SYSTEMS = {
  mac: { os: "macos", device: "Mac", places: { program: "/Applications/6529 Validator.app/Contents/Resources/validator", data_dir: "/Users/you/Library/Application Support/6529-validator" } },
  win: { os: "windows", device: "Desktop PC", places: { program: String.raw`C:\Program Files\6529 Validator\validator.exe`, data_dir: String.raw`C:\ProgramData\6529-validator` } },
  pi: { os: "linux", device: "Raspberry Pi 5", headless: true, places: { program: "/usr/bin/validator", data_dir: "/var/lib/6529-validator" } },
};

function holder(system, mode) {
  const today = 20763;
  const st = status({ today, mode, cycles: [rec(today, "OPEN")] });
  const sys = SYSTEMS[system];
  const S = state(st, {
    setup: {
      detected_mode: mode, reason: "", os: sys.os, device: sys.device, headless: !!sys.headless, cores: 12, ram_gb: 32, disk_free_gb: 262,
      tier: "GREAT", own_node_found: false, key_password: false, forget_password: false,
      configurable: CONFIGURABLE, settings: settings(mode), settings_saved: { ...settings(mode), always_bridge: true }, places: sys.places,
    },
  });
  S.session = { ...S.session, app: system !== "pi" };
  return S;
}

test("the node's list is read from its source, and has the rows rc.8 added", () => {
  for (const f of ["bridge_service", "always_bridge", "bridges", "local_time", "update_check", "ui_lan"]) assert.ok(CONFIGURABLE.includes(f), f);
});

test("Settings and Access draw with every setting the node offers, on each system", () => {
  for (const system of Object.keys(SYSTEMS)) {
    for (const mode of ["home", "rack"]) {
      const S = holder(system, mode);
      const O = V.machine(S);
      for (const sub of ["", "access"]) {
        const view = P.settings(S, actions(), sub);
        assert.ok(view && view.main, `${system} ${mode} ${sub || "settings"}`);
        assert.equal(view.tab, "settings");
        assert.match(textOf(view.main), new RegExp(`${O.This}'s validator\\.`), `${system} ${mode} ${sub}`);
      }
      const words = textOf(P.settings(S, actions(), "").main);
      if (mode === "home") {
        // B154's row, and the other switch rc.8 added.
        assert.match(words, /Ask the Tor Project for bridges When the built-in bridges fail\./, `${system}`);
        // copy sweep, rc.18: the line says when, not the title again
        assert.match(words, /Always use a bridge For networks that watch for Tor\. Connecting can take longer\./, `${system}`);
      } else {
        assert.doesNotMatch(words, /Ask the Tor Project for bridges/, `${system} rack`);
      }
    }
  }
});

// rc.25: with bridges of the holder's own, the validator uses only those,
// so the switches for the bridge service and for always using a bridge do
// nothing and aren't shown (a tester with two WebTunnel bridges saw the
// service on, and it did nothing).
test("the bridge service's and Always use a bridge's switches aren't shown while the holder has bridges", () => {
  const row = (S) => P.settings(S, actions(), "").main.querySelectorAll("div.setrow").find((d) => /^Ask the Tor Project for bridges /.test(textOf(d)));
  for (const system of Object.keys(SYSTEMS)) {
    const S = holder(system, "home");
    assert.ok(row(S), `${system}: no bridges of the holder's, the row`);
    assert.match(textOf(P.settings(S, actions(), "").main), /Always use a bridge/, system);
    S.status.tor = { ...S.status.tor, bridges: 2 };
    const words = textOf(P.settings(S, actions(), "").main);
    assert.ok(!row(S), `${system}: 2 bridges, no row`);
    assert.doesNotMatch(words, /Ask the Tor Project for bridges/, system);
    assert.doesNotMatch(words, /Always use a bridge/, system);
    // The Bridges row says the holder's bridges are in use.
    assert.match(words, /2 bridges added, in place of Tor's built-in ones\./, system);
  }
});

// W10 (13 Nov): Hide which blocks are mine, off by default, with
// the upload it adds as the node works it out from the rule in force (GET
// /api/v1/chain hide_block_turns_upload), else rule version 1's.
const hideRow = (S) => P.settings(S, actions(), "").main.querySelectorAll("div.setrow").find((d) => /^Hide which blocks are mine /.test(textOf(d)));

test("Hide which blocks are mine shows only at a home over Tor, with the upload it adds", () => {
  assert.ok(CONFIGURABLE.includes("hide_block_turns"), "the node offers it");
  for (const system of Object.keys(SYSTEMS)) {
    const row = hideRow(holder(system, "home"));
    assert.ok(row, system);
    // what it does and what it costs in the row's lines, no How? (the
    // row pattern: one How? a card, the bridges')
    assert.match(textOf(row), /^Hide which blocks are mine Every 30 seconds it sends a block or padding, so those messages don't show which blocks are yours\. About 100 MB a day more upload, and up to as much more download when blocks are full\./, system);
    assert.equal(row.querySelectorAll("details.how").length, 0, system);
    assert.doesNotMatch(textOf(row), /from the next start/, "nothing saved");
    assert.ok(!hideRow(holder(system, "rack")), `${system}: not in a data center`);
  }
  // Tor off at home, on this network only, or the holder's relays: no way
  // out through Tor, so nothing to hide.
  for (const use of ["OFF", "OFF_HERE", "RELAYS"]) {
    const S = holder("mac", "home");
    S.status.tor = { ...S.status.tor, use };
    assert.ok(!hideRow(S), use);
  }
  // A home Bootstrap sends its own messages as they are: it does nothing there.
  const boot = holder("mac", "home");
  boot.status.net = { ...boot.status.net, bootstrap_service: true };
  assert.ok(!hideRow(boot), "not on a Bootstrap");
  // Unless it is on there: then it shows, so it can be turned off.
  boot.setup = { ...boot.setup, settings_saved: { ...boot.setup.settings, hide_block_turns: true } };
  assert.ok(hideRow(boot), "on at a Bootstrap: shown, to turn off");
  assert.match(textOf(hideRow(boot)), /^Hide which blocks are mine Does nothing here: a computer that helps new validators join sends its messages as they are\./);
  const relays = holder("mac", "home");
  relays.status.tor = { ...relays.status.tor, use: "RELAYS" };
  relays.setup = { ...relays.setup, settings_saved: { ...relays.setup.settings, hide_block_turns: true } };
  assert.match(textOf(hideRow(relays)), /^Hide which blocks are mine Does nothing here: it needs Tor as the way out\./);
  assert.doesNotMatch(textOf(hideRow(boot)), /MB a day|How\?/, "no cost or claim where it does nothing");
  // A block sent as it was is named under the row, counted since the
  // setting was turned on (the node keeps the count across starts).
  const leaked = holder("mac", "home");
  leaked.status.net = { ...leaked.status.net, hide_block_turns: true, turns_shown: 1 };
  // No time: the node couldn't read its record, and says so.
  assert.match(textOf(P.settings(leaked, actions(), "").main), /This validator couldn't read its record of blocks that went out without padding, so it no longer says your blocks are hidden\./);
  leaked.status.net.turns_shown_last_unix = 1_794_650_000;
  assert.match(textOf(P.settings(leaked, actions(), "").main), /Since you turned this on, 1 of your blocks went out without padding, on [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}, so someone watching your connection could tell it was yours\./);
  leaked.status.net.turns_shown = 3;
  assert.match(textOf(P.settings(leaked, actions(), "").main), /Since you turned this on, 3 of your blocks went out without padding, the last on [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}, so someone watching your connection could tell they were yours\./);
  assert.doesNotMatch(textOf(P.settings(holder("mac", "home"), actions(), "").main), /went out without padding/, "none shown");
  // Only while it is in force: off, the count is the node's to drop.
  leaked.status.net.hide_block_turns = false;
  assert.doesNotMatch(textOf(P.settings(leaked, actions(), "").main), /went out without padding/);
  // A devnet's faster slots: the seconds follow the chain view.
  const fast = holder("mac", "home");
  fast.chain = { slot_ms: 3000 };
  assert.match(textOf(hideRow(fast)), /Every 3 seconds it sends a block or padding/);
  // A node without the setting: no row.
  const older = holder("mac", "home");
  older.setup = { ...older.setup, configurable: CONFIGURABLE.filter((f) => f !== "hide_block_turns") };
  assert.ok(!hideRow(older), "an older node");
});

test("the upload follows the node's figure, in two significant figures", () => {
  const S = holder("mac", "home");
  for (const [bytes, words] of [[100_661_760, "About 100 MB"], [146_500_000, "About 150 MB"], [1_234_000_000, "About 1.2 GB"], [0, "About 100 MB"]]) {
    S.chain = { hide_block_turns_upload: bytes };
    assert.match(textOf(hideRow(S)), new RegExp(`^Hide which blocks are mine Every 30 seconds .* ${words.replace(".", "\\.")} a day more upload,`), String(bytes));
  }
  S.chain = null;
  assert.match(textOf(hideRow(S)), /About 100 MB a day more upload,/, "no chain view here");
  // Rule version 1's figure: blockMaxHomeBytes 16,384 (chain-tx rules.rs),
  // 34 Tor cells of 514 bytes a copy, two copies a slot, 2,880 slots a day.
  const rules = readFileSync(join(ROOT, "crates", "chain-tx", "src", "rules.rs"), "utf8");
  assert.match(rules, /block_max_home_bytes: 16_384,/);
  assert.equal(V.HIDE_UPLOAD_V1, 100_661_760);
  assert.equal(V.aboutBytes(999_700_000), "1 GB", "rounded up past 1,000 MB, said in GB");
});

test("Hide which blocks are mine shows config.toml's value, marked until the next start", () => {
  const S = holder("mac", "home");
  S.setup = { ...S.setup, settings_saved: { ...S.setup.settings, hide_block_turns: true } };
  const row = hideRow(S);
  assert.match(textOf(row), /On from the next start/);
  const sw = row.querySelector("button[role=switch]");
  assert.equal(sw.getAttribute("aria-checked"), "true", "the saved value");
  // The note under the page says how to restart, as for the other switches.
  assert.match(textOf(P.settings(S, actions(), "").main), /Changes marked “from the next start” take effect the next time the validator service starts/);
  // Running on, saved off.
  const off = holder("mac", "home");
  off.setup = { ...off.setup, settings: { ...off.setup.settings, hide_block_turns: true }, settings_saved: { ...off.setup.settings, hide_block_turns: false } };
  assert.match(textOf(hideRow(off)), /Off from the next start/);
  // A press writes the setting.
  const fresh = holder("mac", "home");
  fresh.setup = { ...fresh.setup, settings_saved: null };
  const A = actions();
  P.settings(fresh, A, "").main.querySelectorAll("div.setrow").find((d) => /^Hide which blocks are mine /.test(textOf(d))).querySelector("button[role=switch]").click();
  assert.deepEqual(A.calls[0], ["control", { command: "configure", hide_block_turns: true }]);
});

test("Settings draws with the settings and setup missing, as a page that can only look gets them", () => {
  const S = holder("mac", "home");
  S.setup = null;
  S.session = { ...S.session, admin: false };
  assert.ok(P.settings(S, actions(), "").main);
  assert.ok(P.settings(S, actions(), "access").main);
});

// app.js render(): a view that throws gives a screen that says so, the bar
// still there, and the app's log gets the error once (B154: the click on
// Settings seemed to do nothing).
test("a screen whose view throws says so, keeps the bar, and tells the app once", () => {
  const APP = readFileSync(join(ROOT, "crates", "node-ui", "assets", "app.js"), "utf8");
  // 0.31.7: the day of the account the page shows (family.js viewOf)
  assert.match(APP, /try \{\n\s+d = st \? derive\(viewOf\(S\)\) : null;[\s\S]*?view = route\(d\);\n\s+\} catch \(e\) \{\n\s+view = brokenView\(e\);\n\s+\}/);
  const src = APP.match(/let lastBroken = "";\nfunction brokenView\(e\) \{[\s\S]*?\n\}\n/)[0];
  const said = [];
  const S = { path: "/settings", session: { app: true } };
  const brokenView = new Function("tr", "S", "h", "appTalks", "tellApp", "console", `${src}; return brokenView;`)(
    tr, S, (tag, ...kids) => ({ tag, kids }), () => true, (w) => said.push(w), { error() {} });
  const err = new ReferenceError("Can't find variable: MOAT_HOW");
  const v = brokenView(err);
  brokenView(err);
  assert.deepEqual(said, ["page-error\n/settings ReferenceError: Can't find variable: MOAT_HOW"]);
  assert.deepEqual(v.top, {});
  assert.equal(v.main.kids[0].kids[0].kids[0], "This screen couldn't be shown (ReferenceError: Can't find variable: MOAT_HOW). The other screens still work.");
  S.path = "/network";
  brokenView(err);
  assert.equal(said.length, 2, "another screen, said again");
});
