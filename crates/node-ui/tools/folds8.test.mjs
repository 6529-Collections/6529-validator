// B142, testers on Windows and Mac: "When I click on "The Detail" for more
// information, it only shows it for a few seconds and then disappears. In
// fact, this is the case with all sections where there is an arrow that
// opens additional text." Each answer from the node redraws the page
// (app.js render and draw), and a fold without a data-key came back
// closed. Here: a fold opened, then the page drawn again as a poll draws
// it, on Help, Today, Settings and setup; the words typed in Settings'
// boxes; and app.js's draw keeping them (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/folds8.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, all } from "./dom.mjs";
import { rec, grant, status, state, actions, cert } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const isOpen = (d) => (typeof d.open === "boolean" ? d.open : d.hasAttribute("open"));
// The page as app.js holds it: one root, its children replaced on a
// redraw, each fold marked as drawn (app.js draw, markDrawn).
const mount = (view) => { const root = document.createElement("div"); root.appendChild(view.main); L.markDrawn(root); return root; };
// A poll: the node's next answer, a new status object, the view built
// again and drawn into the same root, the state held and put back.
function poll(root, build) {
  const held = L.holdState(root);
  for (const c of [...root.childNodes]) root.removeChild(c);
  root.appendChild(build().main);
  held.restore(root);
  L.markDrawn(root);
  return root;
}
const folds = (root) => all(root, "details");
const final = () => status({ today: T, cycles: [rec(T, "SIGNED", { computed: true, cert: cert(T, { acc: 3, sw: 70 }) }), rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })] });

test("B142: every fold on Today, Settings and setup keeps its state across a poll", () => {
  store.clear();
  const pages = [
    ["Today", () => V.today(state(final(), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions())],
    ["Settings", () => P.settings(state(final(), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "")],
    ["Welcome", () => U.welcome(state(status({ today: T, noKey: true, pending: ["KEY"] })), actions())],
  ];
  for (const [name, build] of pages) {
    const root = mount(build());
    const list = folds(root);
    // Settings has no fold since rc.18 (one link per card, no
    // How? in a row; the server list opens from a button, S.srvOpen)
    if (name === "Settings") { assert.equal(list.length, 0); continue; }
    assert.ok(list.length > 0, `${name} has folds`);
    // open every other one, as a holder reading might
    list.forEach((d, i) => L.setOpen(d, i % 2 === 0 ? !isOpen(d) : isOpen(d)));
    const want = folds(root).map(isOpen);
    poll(root, build);
    assert.deepEqual(folds(root).map(isOpen), want, `${name}: each fold as the holder left it`);
  }
});

test("B142: words typed in Settings' boxes survive a poll (bridges, servers)", () => {
  store.clear();
  const S = state(final(), { setup: { detected_mode: "home", reason: "", os: "windows", device: "PC", headless: false, configurable: ["bridges", "servers"], settings: { servers: [], server_list: [] } } });
  S.bridgeEdit = true;
  S.serverEdit = true;
  const build = () => P.settings(S, actions(), "");
  const root = mount(build());
  const [bridges, servers] = all(root, "textarea");
  assert.equal(bridges.getAttribute("aria-label"), "Bridge lines, one per line");
  assert.equal(servers.getAttribute("aria-label"), "Ethereum servers, one per line");
  bridges.value = "192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567";
  bridges.dataset.typed = "1";
  bridges.scrollTop = 40;
  servers.value = "mine=https://rpc.example";
  servers.dataset.typed = "1";
  poll(root, build);
  const [b2, s2] = all(root, "textarea");
  assert.notEqual(b2, bridges, "a new box");
  assert.equal(b2.value, "192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567");
  assert.equal(b2.scrollTop, 40);
  assert.equal(s2.value, "mine=https://rpc.example");
  poll(root, build);
  assert.equal(all(root, "textarea")[1].value, "mine=https://rpc.example", "and the poll after");
  // the page puts other words there (the servers saved): the page's words
  S.setup.settings.servers = ["saved=https://saved.example"];
  poll(root, build);
  assert.equal(all(root, "textarea")[1].value, "saved=https://saved.example");
  assert.equal(all(root, "textarea")[0].value, "192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567", "the bridge lines are still the holder's");
  // a box nobody typed in keeps what the page puts there
  const fresh = mount(build());
  const untouched = all(fresh, "textarea")[1];
  untouched.value = "changed by the page";
  poll(fresh, build);
  assert.notEqual(all(fresh, "textarea")[1].value, "changed by the page");
});

// In a browser an element's children is an HTMLCollection: iterable and
// indexed, with no array methods (the first B142 build called .find on it
// and threw on every redraw of the page that held one).
test("B142: holding the folds works on a browser's HTMLCollection children", () => {
  store.clear();
  const proto = Object.getPrototypeOf(Element.prototype);
  const own = Object.getOwnPropertyDescriptor(proto, "children");
  Object.defineProperty(proto, "children", {
    configurable: true,
    get() {
      const list = this.childNodes.filter((c) => c instanceof Element);
      const coll = { length: list.length, item: (i) => list[i] || null, [Symbol.iterator]: () => list[Symbol.iterator]() };
      list.forEach((c, i) => { coll[i] = c; });
      return coll;
    },
  });
  try {
    const S = state(final(), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
    // Today: Settings has no fold left (rc.18's row pattern: no How? in
    // a row).
    const build = () => V.today(S, actions());
    const root = mount(build());
    const i = all(root, "details").findIndex((d) => !isOpen(d));
    assert.ok(i >= 0, "a closed fold on Today");
    L.setOpen(all(root, "details")[i], true);
    poll(root, build);
    assert.equal(isOpen(all(root, "details")[i]), true);
  } finally {
    Object.defineProperty(proto, "children", own);
  }
});

test("B142: app.js draws a page again with what the holder opened, typed and scrolled", () => {
  // the same page: held before the redraw, put back after it, and the
  // window's scroll kept
  assert.match(APP, /const held = fresh \? null : holdState\(root\);\n  const scrollY = window\.scrollY \|\| 0;/);
  assert.match(APP, /if \(held\) held\.restore\(root\);\n  markDrawn\(root\);/);
  assert.match(APP, /if \(held && Math\.abs\(\(window\.scrollY \|\| 0\) - scrollY\) > 1\) window\.scrollTo\(0, scrollY\);/);
  // a field the holder typed in is marked as such
  assert.match(APP, /root\.addEventListener\("input", \(e\) => \{ const t = e\.target; if \(t && t\.dataset && \/\^\(INPUT\|TEXTAREA\)\$\/\.test\(t\.tagName\)\) t\.dataset\.typed = "1"; \}, true\);/);
  // the restore runs before the focus comes back, so the caret lands in
  // the restored words
  assert.ok(APP.indexOf("held.restore(root)") < APP.indexOf("kept = focusAgain(root, keep)"));
});
