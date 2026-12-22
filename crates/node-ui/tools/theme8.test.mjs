// B147, a tester in the app's window: "dark mode resets when you close the
// window and re-open". The theme lived only in the page's own storage,
// which the app's window can lose and which belongs to the page's address
// (rc.8's port of its own changes it once). The validator keeps it now
// (node-ui memory.rs, POST /api/v1/ui {theme}, the session's theme), and
// the page follows it (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/theme8.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const P = await import("../assets/pages.js");
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");

test("B147: Settings › Theme is kept by the validator for a signed-in page", async () => {
  store.clear();
  const sent = [];
  const was = globalThis.fetch;
  globalThis.fetch = async (path, o) => { sent.push([path, JSON.parse(o.body)]); return { ok: true, json: async () => ({}) }; };
  try {
    const S = state(status({}));
    const v = P.settings(S, actions(), "");
    const card = v.main.querySelector("div#appearance");
    assert.match(textOf(card), /Theme The validator keeps your choice\./);
    const dark = all(card, "button").find((b) => textOf(b) === "Dark");
    dark.click();
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(sent, [["/api/v1/ui", { theme: "dark" }]]);
    assert.equal(store.getItem("validator.theme"), "dark", "this browser too, for the first paint");
    assert.equal(S.session.theme, "dark");
    all(P.settings(S, actions(), "").main.querySelector("div#appearance"), "button").find((b) => b.getAttribute("aria-label") === "Same as this device").click();
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(sent[1], ["/api/v1/ui", { theme: "device" }]);
    assert.equal(store.getItem("validator.theme"), null);
    // a page that can only look keeps it in this browser alone
    const look = state(status({}));
    look.session.admin = false;
    const lv = P.settings(look, actions(), "").main.querySelector("div#appearance");
    assert.match(textOf(lv), /Theme This browser remembers your choice\./);
    all(lv, "button").find((b) => textOf(b) === "Light").click();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(sent.length, 2, "nothing sent");
    assert.equal(store.getItem("validator.theme"), "light");
  } finally {
    globalThis.fetch = was;
  }
});

test("B147: the page starts in the theme the validator keeps", () => {
  // the session's theme wins over this browser's, and the page redraws in it
  assert.match(APP, /if \(Object\.prototype\.hasOwnProperty\.call\(S\.session, "theme"\)\) \{\n    const t = S\.session\.theme === "light" \|\| S\.session\.theme === "dark" \? S\.session\.theme : null;\n    if \(\(store\("validator\.theme"\) \|\| null\) !== t\) \{ store\("validator\.theme", t\); applyTheme\(\); \}\n  \}/);
});
