// rc.10: the running release under the logo in the app's
// header, and the service's when it differs from the app's (testers asked
// which release they run; the Mac's menu-bar logo disagreed with the
// page). The app's window sends its own release beside its login header
// (X-Validator-App; node-ui routes.rs, session.app_release).
//
//   node --test crates/node-ui/tools/version10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom } from "./dom.mjs";
import { ACCOUNT, status, state } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const src = (f) => readFileSync(join(HERE, "..", "assets", f), "utf8");
const T = V.MAINNET_FIRST_DAY + 6;

function scene(release, session = {}) {
  const st = status({ today: T, grantedFor: ACCOUNT });
  st.release = release;
  st.update = null;
  const S = state(st);
  Object.assign(S.session, session);
  return S;
}

test("a browser: this computer's release, one line", () => {
  const r = V.releaseShown(scene("0.1.0-rc.10"));
  assert.deepEqual(r.lines, ["0.1.0-rc.10"]);
  assert.equal(r.one, "Version 0.1.0-rc.10");
  assert.equal(r.differs, false);
  // a release the app sent never counts outside the app's session
  assert.deepEqual(V.releaseShown(scene("0.1.0-rc.10", { app: false, app_release: "0.1.0-rc.11" })).lines, ["0.1.0-rc.10"]);
});

test("the app's window: one line when the app and the service run the same release", () => {
  const r = V.releaseShown(scene("0.1.0-rc.10", { app: true, app_release: "0.1.0-rc.10" }));
  assert.deepEqual(r.lines, ["0.1.0-rc.10"]);
  // an app from before rc.10 sends none: the service's alone
  assert.deepEqual(V.releaseShown(scene("0.1.0-rc.10", { app: true })).lines, ["0.1.0-rc.10"]);
});

test("the app's window: the app's and the service's when they differ, in the bar, the menu and the footer", () => {
  const r = V.releaseShown(scene("0.1.0-rc.10", { app: true, app_release: "0.1.0-rc.11" }));
  assert.deepEqual(r.lines, ["App 0.1.0-rc.11", "Service 0.1.0-rc.10"]);
  assert.equal(r.one, "App 0.1.0-rc.11 · Service 0.1.0-rc.10");
  assert.equal(r.title, "The app is 0.1.0-rc.11. The validator service runs 0.1.0-rc.10.");
  assert.equal(r.differs, true);
  // nothing known yet: nothing shown
  const none = scene("", {});
  assert.equal(V.releaseShown(none), null);
});

test("under the name in the bar; in the ≡ menu where the bar shows the mark alone", () => {
  const app = src("app.js");
  assert.match(app, /h\("span\.word", h\("span\.wname", "6529 Validator"\), r \? h\("span", \{ class: `ver/);
  assert.match(app, /release: releaseShown\(S\) \? releaseShown\(S\)\.one : null/);
  assert.match(src("lib.js"), /release \? h\("div\.menuver", release\) : null/);
  const css = src("app.css");
  assert.match(css, /\.brand \.ver \{[^}]*font-size: 12px;/);
  assert.match(css, /\.menuver \{ display: none;/);
  // the mark alone (.nobrand) once the tabs have given way, its words still
  // the link's name; the release in ≡'s list (.norel), measured (fitBar)
  assert.match(css, /\.topbar\.nobrand \.brand \.word \{ position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect\(0 0 0 0\); white-space: nowrap; \}/);
  assert.match(css, /\.topbar\.norel \.menuver \{ display: block; \}/);
  assert.match(app, /"fold noclock noname norel nobrand"/);
});

// rc.10: the app's window says plainly
// that the validator runs in the background, first in the footer on every
// page; a browser tab never says it.
test("the app's window: the validator runs in the background, and where its logo is", () => {
  assert.equal(V.backgroundWords({ os: "mac" }), "The validator runs in the background. Closing this window doesn't stop it. The 6529 Validator logo in the menu bar opens it again.");
  assert.equal(V.backgroundWords({ os: "win" }), "The validator runs in the background. Closing this window doesn't stop it. The 6529 Validator logo by the clock opens it again.");
  assert.match(V.backgroundWords({ os: "linux" }), /logo in the panel opens it again\.$/);
  assert.equal(V.backgroundWords({ os: null }), "The validator runs in the background. Closing this window doesn't stop it.");
  const app = src("app.js");
  assert.match(app, /const bgLine = \(\) => appTalks\(S\) \? h\("span\.bgline", backgroundWords\(machine\(S\)\)\) : null;/);
  // both footers: setup's and every other page's
  assert.equal((app.match(/h\("div\.wrap", bgLine\(\),/g) || []).length, 2);
  assert.match(src("app.css"), /\.foot \.bgline \{ flex-basis: 100%;/);
});
