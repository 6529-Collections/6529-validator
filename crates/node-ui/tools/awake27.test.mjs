// rc.27, "Keep this computer awake while plugged in" (node api.rs
// CONFIGURABLE keep_awake; validator keepawake.rs), on by default on a Mac
// or a PC. Settings' "Power and your key" has the switch, in effect within
// seconds, and This computer's Status has a Power row once the validator
// says what it sees (StatusSnapshot.power): kept awake, on battery, turning
// on, off with the way to the switch, or why the system didn't take it;
// and on a Mac with FileVault on, that it waits for a password after a
// restart.
//
//   node --test crates/node-ui/tools/awake27.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { status, rec, state, actions } from "./fixtures.mjs";

installDom();
const P = await import("../assets/pages.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const api = readFileSync(join(HERE, "..", "..", "node", "src", "api.rs"), "utf8");
const CONFIGURABLE = [...api.match(/pub const CONFIGURABLE: \[&str; \d+\] = \[([^\]]*)\]/)[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
const T = 20783;
const HELD = { kept_awake: true, on_battery: false, battery: false, filevault: false };
const REFUSED = "Windows didn't take the request to stay awake (Windows error 5).";

// A signing Mac, PC or Linux computer: `on` is SettingsView.keep_awake (the
// setup's), `power` StatusSnapshot.power.
function computer({ os = "macos", on = true, power = HELD, configurable = CONFIGURABLE } = {}) {
  const st = status({ today: T, grantedFor: T - 3, lastSigned: T - 1, cycles: [rec(T, "OPEN")] });
  st.power = power;
  return state(st, {
    setup: {
      detected_mode: "home", reason: "", os, device: null, headless: os === "linux", cores: 8, ram_gb: 16, disk_free_gb: 400, tier: "GOOD", own_node_found: false,
      configurable, settings: { mode: "home", tor_enabled: true, keep_awake: on }, settings_saved: null,
    },
  });
}

function awakeRow(S, A = actions()) {
  const card = P.settings(S, A).main.querySelector("#your-key");
  return all(card, ".setrow").find((r) => textOf(r).startsWith("Keep this computer awake while plugged in")) || null;
}

function powerRow(S) {
  const dt = all(P.thisMachine(S, actions()).main, "dt").find((d) => textOf(d).startsWith("Power"));
  if (!dt) return null;
  const kids = dt.parentNode.childNodes;
  return textOf(kids[kids.indexOf(dt) + 1]);
}

test("the node offers the switch", () => {
  assert.ok(CONFIGURABLE.includes("keep_awake"));
});

test("Settings: the switch on a Mac or a PC, with what it does, and the lid on a laptop", () => {
  const S = computer();
  const row = awakeRow(S);
  assert.ok(row, "the row");
  assert.equal(textOf(row.querySelector("b")), "Keep this computer awake while plugged in");
  assert.match(textOf(row), /It signs and votes all day, and the screen still turns off\./);
  assert.ok(P.AWAKE_LINE.split(" ").length <= 12, "a row's line: 12 words at most");
  assert.doesNotMatch(textOf(row), /lid/, "a desktop has none");
  const sw = row.querySelector("[role=switch]");
  assert.equal(sw.getAttribute("aria-checked"), "true");
  assert.equal(sw.getAttribute("aria-label"), "Keep this computer awake while plugged in");
  assert.equal(textOf(P.settings(S, actions()).main.querySelector("#your-key").querySelector(".label")), "Power and your key");
  const laptop = awakeRow(computer({ os: "windows", power: { ...HELD, battery: true } }));
  assert.match(textOf(laptop), /On battery or with the lid closed, it sleeps as usual\./);
  // Off, as a holder turned it.
  assert.equal(awakeRow(computer({ on: false })).querySelector("[role=switch]").getAttribute("aria-checked"), "false");
  // Before the validator says what it sees: the switch alone.
  assert.equal(textOf(awakeRow(computer({ power: null }))), "Keep this computer awake while plugged in It signs and votes all day, and the screen still turns off.");
});

test("Settings: a refusal under the switch, in the page's words, two lines at most", () => {
  const refused = awakeRow(computer({ os: "windows", power: { ...HELD, kept_awake: false, battery: true, problem: REFUSED } }));
  const lines = all(refused, "span").filter((s) => !s.querySelector("span"));
  assert.match(textOf(refused), /Windows didn't take the request to stay awake \(Windows error 5\)\.$/);
  assert.doesNotMatch(textOf(refused), /\.\.|lid/, "no added period, and the lid gives way");
  assert.ok(lines.length <= 2, `${lines.length} lines`);
});

test("Settings: no switch on Linux, nor from a node without it", () => {
  assert.equal(awakeRow(computer({ os: "linux", power: null })), null);
  const old = computer({ configurable: CONFIGURABLE.filter((k) => k !== "keep_awake") });
  assert.equal(awakeRow(old), null);
  assert.equal(textOf(P.settings(old, actions()).main.querySelector("#your-key").querySelector(".label")), "Your validator key");
});

test("Settings: the switch is in effect at once, with no next-start mark", async () => {
  const S = computer();
  const A = actions();
  A.control = async (c) => { A.calls.push(["control", c]); return { reply: "configured", warnings: [], restart: false }; };
  awakeRow(S, A).querySelector("[role=switch]").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.find((c) => c[0] === "control")[1], { command: "configure", keep_awake: false });
  assert.doesNotMatch(textOf(awakeRow(S, A)), /next start/);
});

test("This computer: the Power row, kept awake, on battery, turning on, off, or refused", () => {
  assert.equal(powerRow(computer()), "Kept awake while plugged in");
  assert.equal(powerRow(computer({ power: { ...HELD, kept_awake: false, on_battery: true, battery: true } })), "On battery, so it can sleep");
  assert.equal(powerRow(computer({ power: { ...HELD, kept_awake: false } })), "Turning on", "on, and not held yet");
  assert.equal(powerRow(computer({ on: false, power: { ...HELD, kept_awake: false } })),
    "Sleeps as this computer is set Settings can keep it awake while plugged in.");
  assert.equal(powerRow(computer({ os: "windows", power: { ...HELD, kept_awake: false, problem: REFUSED } })), `Not kept awake ${REFUSED}`);
  // What the row means, in the card's one fold, the lid included.
  const means = textOf(all(P.thisMachine(computer(), actions()).main, ".checkmeans")[0]);
  assert.match(means, /Power\. With Keep this computer awake on, the validator keeps it from sleeping while plugged in, so it signs and votes all day\. The screen still turns off; a closed laptop still sleeps\./);
  assert.equal(powerRow(computer({ power: null })), null, "no row before the validator says");
  assert.equal(powerRow(computer({ os: "linux", power: null })), null, "no row on Linux");
});

test("This computer: a Mac with FileVault on waits for its password after a restart", () => {
  const fv = { ...HELD, filevault: true };
  assert.equal(powerRow(computer({ power: fv })), "Kept awake while plugged in After a restart, this Mac waits for your password to start.");
  assert.equal(powerRow(computer({ on: false, power: { ...fv, kept_awake: false } })),
    "Sleeps as this computer is set Settings can keep it awake while plugged in. After a restart, this Mac waits for your password to start.");
  assert.equal(powerRow(computer({ os: "windows", power: fv })), "Kept awake while plugged in", "a Mac's only");
});
