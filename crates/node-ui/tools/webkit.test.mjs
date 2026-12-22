// The page and the app's own screens run in the Mac's own web view, the
// WebKit of the Safari that Mac last installed: on macOS 11 (the app's
// oldest, LSMinimumSystemVersion) as old as Safari 14. A script feature
// newer than that stops a page on such a Mac. A syntax it cannot parse (a
// lookbehind, Safari 16.4) stops the whole module and every module that
// imports it, so the page stayed at "Reading this validator's state…" on
// an Intel Mac with macOS 12 (rc.7, pages.js pathParts). A call it lacks
// throws where it runs.
//
//   node --test crates/node-ui/tools/webkit.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const APP_SRC = join(HERE, "..", "..", "app", "src");

// What Safari 14 lacks, and the Safari that brought it.
const NEWER = [
  [/\(\?<[=!]/, "a lookbehind assertion in a regular expression (Safari 16.4)"],
  [/\bstatic\s*\{/, "a class static block (Safari 16.4)"],
  [/\.at\(/, "Array or String .at() (Safari 15.4)"],
  [/\bObject\.hasOwn\(/, "Object.hasOwn (Safari 15.4)"],
  [/\bstructuredClone\(/, "structuredClone (Safari 15.4)"],
  [/\.findLast(Index)?\(/, "findLast (Safari 15.4)"],
  [/\.to(Sorted|Reversed|Spliced)\(/, "toSorted, toReversed, toSpliced (Safari 16)"],
  [/\b(Object|Map)\.groupBy\(/, "groupBy (Safari 17.4)"],
  [/\bPromise\.withResolvers\(/, "Promise.withResolvers (Safari 17.4)"],
  [/\bArray\.fromAsync\(/, "Array.fromAsync (Safari 16.4)"],
  [/\bAbortSignal\.(timeout|any)\(/, "AbortSignal.timeout or any (Safari 16, 17.4)"],
  [/\.(is|to)WellFormed\(/, "isWellFormed, toWellFormed (Safari 16.4)"],
  [/\bIntl\.DurationFormat\b/, "Intl.DurationFormat (Safari 16.4)"],
  [/\.(union|intersection|symmetricDifference|isSubsetOf|isSupersetOf|isDisjointFrom)\(/, "Set methods (Safari 17)"],
  [/\brequestIdleCallback\b/, "requestIdleCallback (no Safari)"],
  [/\.checkVisibility\(/, "checkVisibility (Safari 17.4)"],
  [/\b(showPopover|hidePopover|togglePopover)\(/, "popovers (Safari 17)"],
  [/\bthis\.#/, "a private class member (Safari 14.1, 15)"],
  [/^await\b/m, "a top-level await (Safari 15)"],
];

// The page's scripts, and the app's own screens (their scripts are in Rust
// strings: crates/app/src/pages.rs, logview.rs).
function sources() {
  const page = readdirSync(ASSETS).filter((f) => f.endsWith(".js")).map((f) => [`node-ui/assets/${f}`, readFileSync(join(ASSETS, f), "utf8")]);
  const app = ["pages.rs", "logview.rs"].map((f) => [`app/src/${f}`, readFileSync(join(APP_SRC, f), "utf8")]);
  return [...page, ...app];
}

test("the page and the app's screens use nothing newer than Safari 14's WebKit", () => {
  const found = [];
  for (const [name, text] of sources()) {
    text.split("\n").forEach((line, i) => {
      for (const [re, what] of NEWER) if (re.test(line)) found.push(`${name}:${i + 1}: ${what}: ${line.trim().slice(0, 100)}`);
    });
  }
  assert.deepEqual(found, []);
});

test("the check finds what it looks for", () => {
  const hits = (s) => NEWER.filter(([re]) => re.test(s)).map(([, w]) => w);
  // rc.7's line, which stopped the page on macOS 12.
  assert.equal(hits("String(p).split(/(?<=[\\\\/])/)").length, 1);
  assert.equal(hits("x.split(/(?<![a-z])b/)").length, 1);
  assert.equal(hits("const last = list.at(-1);").length, 1);
  assert.equal(hits("class A { static { init(); } }").length, 1);
  assert.equal(hits("await start();").length, 1);
  // What the page uses, which Safari 14 has.
  assert.deepEqual(hits("const a = b ?? c; x ||= y; s.replaceAll('a', 'b'); o?.p;"), []);
  assert.deepEqual(hits("  await loadSession();"), [], "an await inside a function");
});

test("a path still breaks after each separator", async () => {
  const { installDom } = await import("./dom.mjs");
  installDom();
  const P = await import("../assets/pages.js");
  const parts = P.pathSplit;
  assert.deepEqual(parts("/Users/you/Library"), ["/", "Users/", "you/", "Library"]);
  assert.deepEqual(parts(String.raw`C:\ProgramData\6529-validator`), ["C:\\", "ProgramData\\", "6529-validator"]);
  assert.deepEqual(parts("a//b/"), ["a/", "/", "b/"]);
  assert.deepEqual(parts(""), [""]);
});

// boot.js, in a context of its own: the error it saw, and what it does 20
// seconds on, started or not.
async function runBoot(started, error) {
  const vm = await import("node:vm");
  let timer = null;
  const listeners = [];
  const said = [];
  const app = { textContent: "Reading this validator's state…", children: [], appendChild(c) { this.children.push(c); } };
  const attrs = started ? { "data-started": "1" } : {};
  const ctx = {
    window: { addEventListener: (_t, f) => listeners.push(f), setTimeout: (f) => { timer = f; }, ipc: { postMessage: (w) => said.push(w) } },
    document: {
      documentElement: { getAttribute: (k) => attrs[k] || null },
      getElementById: (id) => (id === "app" ? app : null),
      createElement: () => ({ className: "", textContent: "" }),
    },
  };
  vm.runInNewContext(readFileSync(join(ASSETS, "boot.js"), "utf8"), ctx);
  if (error) listeners.forEach((f) => f(error));
  timer();
  return { app, said };
}

test("a page whose scripts never start says why after 20 seconds, and tells the app", async () => {
  const lookbehind = { message: "SyntaxError: Invalid regular expression: invalid group specifier name" };
  const { app, said } = await runBoot(false, lookbehind);
  assert.equal(app.children.length, 1);
  assert.match(app.children[0].textContent, /^This page could not start here \(SyntaxError: Invalid regular expression: invalid group specifier name\)\. On a Mac, install the Safari update in Software Update/);
  assert.deepEqual(said, ["page-failed\nSyntaxError: Invalid regular expression: invalid group specifier name"]);
  // A file that did not load.
  const missing = await runBoot(false, { target: { src: "http://127.0.0.1:20001/assets/pages.js" } });
  assert.deepEqual(missing.said, ["page-failed\ncould not load pages.js"]);
  // Started: nothing changes.
  const fine = await runBoot(true, lookbehind);
  assert.equal(fine.app.children.length, 0);
  assert.deepEqual(fine.said, []);
  // app.js marks the start first thing.
  const appJs = readFileSync(join(ASSETS, "app.js"), "utf8");
  assert.match(appJs, /async function start\(\) \{\n[^\n]*\n  document\.documentElement\.setAttribute\("data-started", "1"\);/);
  // index.html runs it before the modules, as a plain script.
  const index = readFileSync(join(ASSETS, "index.html"), "utf8");
  assert.ok(index.indexOf('<script src="/assets/boot.js"></script>') < index.indexOf('type="module"'), index);
});

test("a read with no answer fails after 30 seconds", async (t) => {
  const { installDom } = await import("./dom.mjs");
  installDom();
  const L = await import("../assets/lib.js");
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const saved = globalThis.fetch;
  globalThis.fetch = (_p, init) => new Promise((_ok, fail) => {
    init.signal.addEventListener("abort", () => fail(Object.assign(new Error("aborted"), { name: "AbortError" })));
  });
  try {
    const read = L.getJson("/api/v1/status");
    t.mock.timers.tick(L.READ_PATIENCE_MS - 1);
    let done = false;
    read.catch(() => {}).finally(() => { done = true; });
    await Promise.resolve();
    assert.equal(done, false);
    t.mock.timers.tick(1);
    await assert.rejects(read, { name: "AbortError" });
    assert.equal(L.READ_PATIENCE_MS, 30000);
  } finally {
    globalThis.fetch = saved;
  }
});
