// rc.20, testers 15 Nov: a tab left open across an update kept the
// release before's page (Today, Certificate... instead of Chain and
// Account) under the new release's number, and said only "This page was
// signed out". The page now knows the build its files are from, reloads
// once when the validator serves another, can never loop, asks with one
// line where a reload would lose something, and says the validator was
// updated when its sign-in ended with it.
//
//   node --test crates/node-ui/tools/reload20.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

const { tab } = installDom();
const L = await import("../assets/lib.js");
const P = await import("../assets/pages.js");

const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const ROUTES = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");
const ASSETS = readFileSync(new URL("../src/assets.rs", import.meta.url), "utf8");
const INDEX = readFileSync(new URL("../assets/index.html", import.meta.url), "utf8");
const OLD = "0.1.0-rc.19+00000000000000aa";
const NEW = "0.1.0-rc.20+00000000000000bb";

test("a page from another build than the validator serves reloads once, else asks", () => {
  assert.equal(typeof L.staleStep, "function");
  const idle = { busy: false, tried: null, canNote: true };
  assert.equal(L.staleStep(OLD, OLD, idle), null, "the same build");
  assert.equal(L.staleStep(null, NEW, idle), null, "a page with no stamp never reloads");
  assert.equal(L.staleStep(OLD, null, idle), null, "a session with no build never reloads");
  assert.equal(L.staleStep(OLD, NEW, idle), "reload");
  assert.equal(L.staleStep(OLD, NEW, { ...idle, busy: true }), "ask", "something typed or a wallet step under way");
  assert.equal(L.staleStep(OLD, NEW, { ...idle, canNote: false }), "ask", "a tab that can't note the reload never reloads by itself");
  assert.equal(L.staleStep(OLD, NEW, { ...idle, recent: true }), "ask", "at most one reload by itself a minute");
});

test("a reload can never loop: after one for a build, the page asks; a newer build reloads once more", () => {
  tab.clear();
  const KEY = "validator.reloadedFor";
  let reloads = 0;
  // what app.js checkBuild does on each session it reads
  const look = (mine, served) => {
    const canNote = L.tabNote("validator.probe", "1") === "1";
    const step = L.staleStep(mine, served, { busy: false, tried: L.tabNote(KEY), canNote });
    if (step === "reload") { L.tabNote(KEY, served); reloads++; }
    return step;
  };
  assert.equal(look(OLD, NEW), "reload");
  // the reloaded page is somehow still the old one: it asks, every time
  for (let i = 0; i < 20; i++) assert.equal(look(OLD, NEW), "ask");
  assert.equal(reloads, 1);
  assert.equal(look(NEW, NEW), null);
  assert.equal(look(OLD, "0.1.0-rc.21+00000000000000cc"), "reload");
  assert.equal(reloads, 2);
});

test("app.js stamps nothing itself: it reads the page's build and the session's, notes before it reloads, and reloads in one place", () => {
  assert.match(APP, /const OWN_BUILD = html\.getAttribute\("data-build"\) \|\| null;/);
  assert.match(APP, /Object\.prototype\.hasOwnProperty\.call\(S\.session, "page_build"\) \? S\.session\.page_build : OLDER/);
  assert.match(APP, /staleStep\(OWN_BUILD, served, \{ busy: busyHere\(\), tried: tabNote\(RELOADED\), canNote, recent: Date\.now\(\) - at < RELOAD_GAP \}\)/);
  assert.equal(APP.match(/location\.reload\(\)/g).length, 1, "one place reloads");
  const at = APP.indexOf("function reloadTo(");
  const body = APP.slice(at, APP.indexOf("\n}\n", at));
  assert.ok(body.indexOf("tabNote(RELOADED, served)") < body.indexOf("location.reload()"), "noted before it reloads");
  assert.match(body, /if \(auto && !kept\) return;/, "by itself only once the note is kept");
  // a plan for the wallet, or a key made and not yet authorized, is something a reload would lose
  assert.match(APP, /!!S\.freshKey \|\| \(S\.path\.startsWith\("\/grant"\) && !!S\.grantPlan\)/);
  // a page that can only look still reads the session, so it sees the
  // update (one session read at a time, rc.25)
  assert.match(APP, /if \(!S\.session\.reads\) \{ if \(force \|\| \(!pending\.session && due\("session", 30000\)\)\) await once\("session", loadSession, force\)/);
  // and the validator stamps the page and says the build in the session
  assert.match(INDEX, /<html /);
  assert.match(ROUTES, /page_build: crate::assets::page_build\(\),/);
  assert.match(ASSETS, /data-build=/);
});

test("signed out by the update's restart, the strip says so and the way back, in the system's words", () => {
  assert.equal(typeof P.signedOutWords, "function");
  const win = { os: "win" };
  assert.deepEqual(P.signedOutWords(win, true), ["The validator was updated, so this page was signed out. ", "To change settings again, open 6529 Validator from the Start menu."]);
  assert.deepEqual(P.signedOutWords({ os: "mac" }, true)[1], "To change settings again, open 6529 Validator from Applications.");
  assert.deepEqual(P.signedOutWords({ os: "linux", rack: true }, true)[1], "To change settings again, run validator open --print on the validator and open the link it prints.");
  // without an update, the words as before
  assert.deepEqual(P.signedOutWords(win, false), ["This page was signed out. ", "To change settings again, open 6529 Validator from the Start menu."]);
  // the line of a page that didn't reload by itself
  assert.deepEqual(P.staleWords(false), ["The validator was updated. ", "Reload for the new version."]);
  assert.deepEqual(P.staleWords(true), ["The validator was updated, so this page was signed out. ", "Reload for the new version."]);
  // the reloaded page reads its note: signed in before, so updated words
  assert.match(APP, /if \(note === "in" && !S\.session\.admin\) \{ S\.sessionLost = true; S\.updated = true; \}/);
  assert.match(APP, /signedOutWords\(machine\(S\), !!S\.updated\)/);
});
