// rc.10, a tester: the card's "Save as image" in the app's window saved
// nothing while the page said "Saved as …": the PNG was a data: URL, and
// the app saves only the page's own blob: files (crates/app window.rs
// may_save). The card now saves through a blob: URL, as grant.json does,
// and says where in the app's window.
//
//   node --test crates/node-ui/tools/cardsave10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";
import { actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");

function saving(app) {
  const made = [], revoked = [], clicked = [];
  const real = { create: URL.createObjectURL, revoke: URL.revokeObjectURL, append: document.body.appendChild };
  URL.createObjectURL = (b) => { made.push(b); return "blob:http://127.0.0.1:27183/5f1c0b2e-card"; };
  URL.revokeObjectURL = (u) => revoked.push(u);
  document.body.appendChild = function (el) { el.click = () => clicked.push({ href: el.getAttribute("href"), download: el.getAttribute("download") }); return real.append.call(this, el); };
  const timers = [];
  const realTimeout = globalThis.window.setTimeout;
  globalThis.window.setTimeout = (f, ms) => { timers.push([f, ms]); return 0; };
  const A = actions();
  const png = new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" });
  V.saveCard({ session: { app } }, A, png, "6529-validator-2026-11-14.png");
  for (const [f] of timers) f();
  URL.createObjectURL = real.create;
  URL.revokeObjectURL = real.revoke;
  document.body.appendChild = real.append;
  globalThis.window.setTimeout = realTimeout;
  return { made, revoked, clicked, flash: A.calls.filter(([k]) => k === "flash").map(([, t]) => t) };
}

test("Save as image: a blob: URL of the page's own origin, the file named, revoked after", () => {
  const r = saving(false);
  assert.equal(r.made.length, 1);
  assert.equal(r.made[0].type, "image/png");
  assert.deepEqual(r.clicked, [{ href: "blob:http://127.0.0.1:27183/5f1c0b2e-card", download: "6529-validator-2026-11-14.png" }]);
  assert.deepEqual(r.revoked, ["blob:http://127.0.0.1:27183/5f1c0b2e-card"]);
  // a browser may ask where: the name only
  assert.deepEqual(r.flash, ["Saved as 6529-validator-2026-11-14.png."]);
});

test("in the app's window, where it went", () => {
  assert.deepEqual(saving(true).flash, ["Saved to your Downloads folder as 6529-validator-2026-11-14.png."]);
});

test("no image: said, nothing saved", () => {
  const A = actions();
  V.saveCard({ session: {} }, A, null, "x.png");
  assert.deepEqual(A.calls, [["flash", "The image couldn't be made in this browser. Copy the words instead."]]);
});

test("the PNG is a Blob from the canvas, never a data: URL", () => {
  const src = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  assert.match(src, /return await new Promise\(\(done\) => cv\.toBlob\(\(b\) => done\(b \|\| null\), "image\/png"\)\);/);
  assert.doesNotMatch(src, /toDataURL\("image\/png"\)/);
  assert.match(src, /const png = await cardPng\(sheet, /);
  assert.match(src, /saveCard\(S, A, png, fileName\);/);
});

// The Certificate page's two files (the certificate, the day's figures)
// had the same problem in the app's window: a link to the node's address
// is not a file of the page's own. There they are read and saved as one.
test("the certificate's files: a plain link in a browser; read and saved as a blob: file in the app's window", async () => {
  const A = actions();
  const browser = V.fileLink({ session: { app: false } }, A, "/api/v1/cycles/20771", "day-20771.json", "The day's figures");
  assert.equal(browser.getAttribute("href"), "/api/v1/cycles/20771");
  assert.equal(browser.getAttribute("download"), "day-20771.json");
  assert.equal((browser.listeners.click || []).length, 0, "the browser saves it itself");
  const app = V.fileLink({ session: { app: true } }, A, "/api/v1/cycles/20771", "day-20771.json", "The day's figures");
  const realFetch = globalThis.fetch;
  const asked = [];
  globalThis.fetch = async (u) => { asked.push(u); return { ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) }; };
  const made = [];
  const realMake = URL.createObjectURL;
  URL.createObjectURL = (b) => { made.push(b); return "blob:http://127.0.0.1:27183/figures"; };
  let prevented = false;
  await app.listeners.click[0]({ preventDefault() { prevented = true; }, currentTarget: app });
  globalThis.fetch = realFetch;
  URL.createObjectURL = realMake;
  assert.ok(prevented);
  assert.deepEqual(asked, ["/api/v1/cycles/20771"]);
  assert.equal(made.length, 1);
  assert.deepEqual(A.calls.filter(([k]) => k === "flash").map(([, t]) => t), ["Saved to your Downloads folder as day-20771.json."]);
  const src = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  assert.match(src, /fileLink\(S, A, `\/api\/v1\/certificates\/\$\{day\}\?format=ce`, file, "The certificate file"\)/);
  // the day's figures named by the date, as the certificate file is
  assert.match(src, /fileLink\(S, A, `\/api\/v1\/cycles\/\$\{day\}`, `day-\$\{isoDate\(day\)\}\.json`, "The day's figures"\)/);
});
