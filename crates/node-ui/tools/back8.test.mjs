// B146, a tester in the app's window: "we 'GO BACK' button on the
// software... I'm finding it hard to navigate the software without the
// button". The window is a web view with no browser bar. Every page that
// isn't a top tab starts with Back: to where the holder came from, else
// the page above it (lib.js backParent, backButton; app.js backFor and go)
// (tools/dom.mjs).
//
//   node --test crates/node-ui/tools/back8.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const L = await import("../assets/lib.js");
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");

test("B146: Back on every page that isn't a top tab, to the page above it", () => {
  // the top tabs, setup and the grant page: none
  for (const p of ["/", "/wallet", "/network", "/keys", "/history", "/alerts", "/settings", "/certificate", "/setup/welcome", "/setup/key", "/setup/authorize", "/setup/done", "/grant"]) assert.equal(L.backParent(p), null, p);
  const parents = {
    "/help": "/", "/help/day": "/help", "/help/keys": "/help",
    "/wallet/pay": "/wallet", "/wallet/join": "/wallet", "/wallet/devices": "/wallet",
    "/keys/add": "/keys", "/keys/replace": "/keys", "/keys/how": "/keys", "/keys/stop": "/keys", "/keys/move": "/keys",
    "/settings/access": "/settings", "/update": "/settings", "/leave": "/settings", "/leave/uninstall": "/leave",
    "/certificate/20771": "/history", "/card/20771": "/history",
    "/this": "/", "/no-such-page": "/",
  };
  for (const [p, up] of Object.entries(parents)) assert.equal(L.backParent(p), up, p);
});

test("B146: the link says Back, points at the page above, and steps back when pressed", () => {
  const went = [];
  const a = L.backButton("/help", (to) => went.push(to));
  assert.equal(a.tagName, "A");
  assert.ok(a.classList.contains("goback"));
  assert.equal(a.getAttribute("href"), "/help", "a real link: it opens in a new tab too");
  assert.equal(textOf(a), "Back");
  assert.equal(all(a, "svg").length, 1, "the arrow that points back");
  let prevented = false;
  a.listeners.click[0]({ button: 0, preventDefault() { prevented = true; } });
  assert.deepEqual(went, ["/help"]);
  assert.ok(prevented);
  // a click with a modifier is the browser's (a new tab or window)
  a.listeners.click[0]({ button: 0, metaKey: true, preventDefault() { throw new Error("not this one"); } });
  assert.deepEqual(went, ["/help"]);
});

test("B146: app.js puts Back first in the content and steps back through the page's own history", () => {
  // each entry names the page it was opened from
  assert.match(APP, /if \(push\) history\.pushState\(\{ from: S\.path \}, "", path\);/);
  // back to it when there is one, else the page above
  assert.match(APP, /return backButton\(parent, \(to\) => \{ if \(history\.state && history\.state\.from\) history\.back\(\); else go\(to, true\); \}\);/);
  // never on the Certificate tab's own day
  assert.match(APP, /if \(!parent \|\| \(S\.status && S\.path === `\/certificate\/\$\{certDefault\(d, S\.status\.today\)\}`\)\) return null;/);
  // first in the content, in place of the phone's "Today" link
  assert.match(APP, /const w = view\.main\.querySelector\("\.wrap"\) \|\| view\.main\.querySelector\("\.sheet"\) \|\| view\.main;\n    for \(const x of view\.main\.querySelectorAll\("a\.backlink"\)\) x\.remove\(\);\n    w\.prepend\(back\);/);
  // shown at every width, 14 px, in the page's own colours
  assert.match(CSS, /\.goback \{ display: inline-flex; align-items: center; gap: 6px; margin-bottom: 14px; font-size: 14px; font-weight: 600; color: var\(--ink-2\); text-decoration: none; \}/);
  assert.doesNotMatch(CSS, /\.goback \{ display: none/);
});
