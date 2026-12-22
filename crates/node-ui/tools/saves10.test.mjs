// rc.10: in the app's window the page says "Saved" only once the app has
// saved the file. The app's download handlers call window.appSaved(ok,
// name) (crates/app window.rs saved_script) and mark that they do with
// window.validatorApp.saves (SAYS_SAVES_SCRIPT). A Mac asks once before the
// app may save in Downloads, so the answer can come long after the press;
// after Don't Allow the page says where to allow it. An older app says
// nothing, and the page says Saved as it starts the save, as before.
//
//   node --test crates/node-ui/tools/saves10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

installDom();
const V = await import("../assets/views.js");
const G = await import("../assets/grant.js");

// A save through saveBlob with the blob: URL, the click and the timers
// caught; returns the flashes so far, the revoked URLs, and the answer.
function save(S, file, { says = true } = {}) {
  const flashes = [], revoked = [];
  const real = { create: URL.createObjectURL, revoke: URL.revokeObjectURL, append: document.body.appendChild, timeout: window.setTimeout };
  URL.createObjectURL = () => `blob:http://127.0.0.1:27183/${file}`;
  URL.revokeObjectURL = (u) => revoked.push(u);
  document.body.appendChild = function (el) { el.click = () => {}; return real.append.call(this, el); };
  window.setTimeout = (f) => { f(); return 0; };
  if (says) window.validatorApp = { saves: 1 }; else delete window.validatorApp;
  const A = { flash: (t, bad) => flashes.push([t, !!bad]), rerender() {} };
  V.saveBlob(S, A, new Blob(["x"]), file);
  Object.assign(URL, { createObjectURL: real.create });
  document.body.appendChild = real.append;
  window.setTimeout = real.timeout;
  return { flashes, revoked, done: () => { URL.revokeObjectURL = real.revoke; } , real };
}

const app = (os) => ({ session: { app: true }, setup: os ? { os } : null });

test("an app that says how its saves end: Saving, then Saved with the name it got", () => {
  const r = save(app("windows"), "6529-validator-2026-11-14.png");
  assert.deepEqual(r.flashes, [["Saving 6529-validator-2026-11-14.png…", false]]);
  assert.deepEqual(r.revoked, [], "the file stays readable until the app has it");
  window.appSaved(true, "6529-validator-2026-11-14 (2).png");
  assert.deepEqual(r.flashes.at(-1), ["Saved to your Downloads folder as 6529-validator-2026-11-14 (2).png.", false]);
  assert.deepEqual(r.revoked, ["blob:http://127.0.0.1:27183/6529-validator-2026-11-14.png"]);
  r.done();
});

test("not saved on a Mac: where to allow it; on Windows: try again", () => {
  const mac = save(app("macos"), "certificate-2026-11-14.ce");
  window.appSaved(false, null);
  const [words, bad] = mac.flashes.at(-1);
  assert.ok(bad);
  assert.equal(words, "certificate-2026-11-14.ce wasn't saved. If macOS asked about your Downloads folder and you chose Don't Allow, turn on Downloads Folder for 6529 Validator in System Settings › Privacy & Security › Files and Folders, then save it again.");
  mac.done();
  const win = save(app("windows"), "day-20771.json");
  window.appSaved(false, null);
  assert.deepEqual(win.flashes.at(-1), ["day-20771.json wasn't saved. Try saving it again.", true]);
  win.done();
});

test("two saves, two answers, in order", () => {
  const a = save(app("windows"), "a.png");
  const b = save(app("windows"), "b.png");
  window.appSaved(true, "a.png");
  window.appSaved(false, null);
  assert.deepEqual(a.flashes.at(-1), ["Saved to your Downloads folder as a.png.", false]);
  assert.deepEqual(b.flashes.at(-1), ["b.png wasn't saved. Try saving it again.", true]);
  a.done(); b.done();
});

// rc.11: each answer names its save's address (crates/app sm/saves.rs).
test("answers go to the save their address names, in any order", () => {
  const a = save(app("windows"), "a.png");
  const b = save(app("windows"), "b.png");
  window.appSaved(true, "b (2).png", "blob:http://127.0.0.1:27183/b.png");
  assert.deepEqual(b.flashes.at(-1), ["Saved to your Downloads folder as b (2).png.", false]);
  assert.deepEqual(a.flashes, [["Saving a.png…", false]], "a still waits");
  window.appSaved(true, "a.png", "blob:http://127.0.0.1:27183/a.png");
  assert.deepEqual(a.flashes.at(-1), ["Saved to your Downloads folder as a.png.", false]);
  a.done(); b.done();
});

test("a save that never ends takes nothing from the next", () => {
  const stuck = save(app("macos"), "stuck.png");
  const next = save(app("macos"), "next.png");
  window.appSaved(true, "next.png", "blob:http://127.0.0.1:27183/next.png");
  assert.deepEqual(next.flashes.at(-1), ["Saved to your Downloads folder as next.png.", false]);
  assert.deepEqual(stuck.flashes, [["Saving stuck.png…", false]]);
  // An answer for an address the page doesn't wait for is nobody's.
  window.appSaved(false, null, "blob:http://127.0.0.1:27183/other.png");
  assert.deepEqual(stuck.flashes, [["Saving stuck.png…", false]]);
  stuck.done(); next.done();
});

test("an older app, and a browser: said as the save starts, as before", () => {
  const old = save(app("macos"), "x.png", { says: false });
  assert.deepEqual(old.flashes, [["Saved to your Downloads folder as x.png.", false]]);
  old.done();
  const browser = save({ session: { app: false } }, "x.png");
  assert.deepEqual(browser.flashes, [["Saved as x.png.", false]]);
  browser.done();
});

test("grant.json: Saving, then the name the app gave it; else as before", () => {
  window.validatorApp = { saves: 1 };
  assert.equal(G.grantSavedWords(app("macos"), { saved: false }), "Saving grant.json…");
  assert.equal(G.grantSavedWords(app("macos"), { saved: "grant (2).json" }), "Saved to your Downloads folder as grant (2).json.");
  assert.equal(G.grantSavedWords(app("macos"), { saved: null }), "Saved to your Downloads folder as grant.json.");
  assert.equal(G.grantSavedWords({ session: { app: false } }, {}), "Saved as grant.json.");
  // Not saved: the flow says so with what to do, and Save the message is
  // to press again (grant.js offline save).
  const src = readFileSync(new URL("../assets/grant.js", import.meta.url), "utf8");
  assert.match(src, /else \{ X\.typed = null; X\.saved = null; X\.err = saveWords\("failed", name \|\| "grant\.json", machine\(S\)\.os\); \}/);
  assert.match(src, /h\("p\.cap\.mt8", grantSavedWords\(S, X\),/);
});
