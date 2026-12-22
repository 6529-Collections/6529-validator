// The Mac uninstall steps name each LaunchAgent the app makes, as
// crates/app names them: none is left to start a program that is gone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { status, state, actions } from "./fixtures.mjs";

installDom();
const P = await import("../assets/pages.js");
const app = (f) => readFileSync(new URL(`../../app/src/${f}`, import.meta.url), "utf8");
const label = (f, name) => {
  const m = app(f).match(new RegExp(`pub const ${name}: &str = "([^"]+)";`));
  assert.ok(m, `${name} in crates/app/src/${f}`);
  return m[1];
};
// The updater's before the validator's (rc.26): its runs load the
// validator's agent again while the holder means it to run.
const LABELS = [label("autostart.rs", "MAC_LABEL"), label("update.rs", "UPDATER_AGENT"), label("control.rs", "MAC_AGENT")];
const install = readFileSync(new URL("../tests/fixtures/help/INSTALL.md", import.meta.url), "utf8");

test("the Mac uninstall steps stop and remove each of the app's LaunchAgents, the app's own first", () => {
  assert.deepEqual(P.MAC_AGENTS, LABELS);
  const S = state(status({ today: 20400 }), { setup: { detected_mode: "home", reason: "", os: "macos", headless: false, configurable: [] } });
  const v = P.leave(S, actions(), "uninstall");
  const cmds = all(v.main, "code.cmd").map((c) => c.getAttribute("data-cmd")).filter((c) => c && c.startsWith("launchctl"));
  assert.deepEqual(cmds, LABELS.map((l) => `launchctl bootout gui/$(id -u)/${l}; rm -f ~/Library/LaunchAgents/${l}.plist`));
  // the archived installation guide gives the same lines, in the same order.
  const doc = install.split("\n").map((l) => l.trim()).filter((l) => l.startsWith("launchctl bootout"));
  assert.deepEqual(doc, cmds);
  // Each folder said for what it holds; the key named as a key.
  const words = textOf(v.main);
  assert.match(words, /It holds the validator's signing key/);
  assert.match(words, /No key\./);
});
