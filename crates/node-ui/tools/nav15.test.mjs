// The top bar's tabs and ≡ (9 Nov 2026). At about 1,680 px the
// app's window showed no tabs, and ≡ opened a full-width grid of twelve
// items, pages and actions mixed. Now the tabs show wherever the bar has
// room for them, measured in the bar; ≡ opens a short list under it, the
// actions alone, or the pages first where the tabs don't fit. One list
// (nav.js, src/nav.rs) drives the tabs, the phone's tab bar, the list and
// the footer.
//
//   node --test crates/node-ui/tools/nav15.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { status, state } from "./fixtures.mjs";

const { win } = installDom();
const L = await import("../assets/lib.js");
const N = await import("../assets/nav.js");
const V = await import("../assets/views.js");

const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
const labels = (menu) => all(menu, "a, button, span.off, hr").map((x) => (x.tagName === "HR" ? "—" : textOf(x)));
const pages = () => N.TABS.map((t) => L.h("a", { href: t.route }, t.label));

test("the list: the tabs' nine in their order, then the five actions; Quit last in the app's window", () => {
  // Chain and Account in Certificate's place (14 Nov 2026: "why is
  // the chain hidden down here, shouldn't this be top level menu"); Identity
  // after Account (rc.27, identities on the 6529 chain); Transactions after
  // Identity (29 Nov: every transaction the page can make, in one place);
  // Wallet right after Balance (rule version 9, the 6529 wallet), then
  // one page and one tab with Identity (5 Dec), /wallet opening it at its
  // wallets
  assert.deepEqual(N.TABS.map((t) => t.label), ["Today", "Chain", "Balance", "Identity", "Transactions", "Network", "Keys", "History", "Settings"]);
  // the holder's own balance page, by the word of 29 Nov, named
  // once: every other place reads BALANCE_TAB
  assert.equal(N.BALANCE_TAB, "Balance");
  assert.deepEqual(N.TABS.map((t) => t.route), ["/", "/chain", "/account", "/identity", "/transactions", "/network", "/keys", "/history", "/settings"]);
  assert.deepEqual(N.ACTIONS.map((a) => a.label), ["Help", "How TDH is computed", "Open in your browser", "Show the log", "Report a problem"]);
  const said = [];
  const app = L.navMenu({ on: "network", pages: pages(), app: true, open: true, close: () => said.push("closed") });
  assert.deepEqual(labels(app), ["Today", "Chain", "Balance", "Identity", "Transactions", "Network", "Keys", "History", "Settings", "—",
    "Help", "How TDH is computed", "Open in your browser", "Show the log", "Report a problem", "—", "Quit"]);
  // the pages and their line are one part, shown only where the bar folds
  assert.equal(all(all(app, "nav.menupages")[0], "a").length, 9);
  assert.equal(all(app, "hr.pagesep").length, 1);
  assert.match(CSS, /\.menupages, \.menusep\.pagesep \{ display: none; \}\n\.topbar\.fold \.menupages, \.topbar\.fold \.menusep\.pagesep \{ display: block; \}/);
  // Quit says the service keeps running
  const quit = all(app, "button.menuitem").at(-1);
  assert.equal(quit.getAttribute("title"), "The validator service keeps running.");
  // a press closes the list, then asks the app
  win.ipc = { postMessage: (w) => said.push(w) };
  try {
    for (const b of all(app, "button.menuitem")) b.click();
  } finally {
    delete win.ipc;
  }
  assert.deepEqual(said, ["closed", "browser", "closed", "show-log", "closed", "report-problem", "closed", "quit"]);
});

test("in a browser, the validator's own pages only: Help and How TDH is computed, no Quit", () => {
  const web = L.navMenu({ on: "", pages: pages(), app: false, open: false, close() {} });
  assert.deepEqual(labels(web).slice(9), ["—", "Help", "How TDH is computed"]);
  assert.equal(all(web, "button").length, 0);
  assert.equal(web.classList.contains("open"), false);
  // Help opens in the page; How TDH is computed is a page of its own
  const [help, tdh] = all(web, "a").slice(9);
  assert.equal(help.getAttribute("href"), "/help");
  assert.equal(help.getAttribute("data-nav"), "");
  assert.equal(tdh.getAttribute("href"), "/help/tdh");
  assert.equal(tdh.getAttribute("data-nav"), null);
});

test("the current page is marked, in the list as in the tabs", () => {
  const m = L.navMenu({ on: "help", pages: [], app: false, open: true, close() {} });
  const on = all(m, "a.on");
  assert.equal(on.length, 1);
  assert.equal(textOf(on[0]), "Help");
  assert.equal(on[0].getAttribute("aria-current"), "page");
  // the tabs: one builder for the bar and the list, with History's count
  // and Settings' update dot
  assert.match(APP, /const tab = \(t\) => \{[\s\S]*?const on = onTab\(T\.on\) === t\.key;[\s\S]*?class: on \? "on" : null, "aria-current": on \? "page" : null \}, tr\(t\.label\),/);
  assert.match(APP, /t\.key === "history" && need \? h\("span\.count", String\(need\), h\("span\.cwords", tr` \$\{need === 1 \? "needs" : "need"\} you`\)\) : null,/);
  assert.match(APP, /t\.key === "settings" && upd \? updDot\(upd\) : null\);/);
  assert.match(APP, /h\("nav\.nav", \{ "aria-label": tr\("Screens"\) \}, TABS\.map\(tab\)\)/);
  assert.match(APP, /: \[TABS\.map\(tab\), upd && !off \?/);
  // each tab opens its page; the Certificate, a tab until 14 Nov, is
  // Today's now, and marks Today
  assert.match(APP, /return h\("a", \{ href: t\.route, "data-nav": "",/);
  assert.match(APP, /const onTab = \(on\) => \(on === "cert" \? "home" : on\);/);
  assert.doesNotMatch(APP, /certDay/);
  // the mark: the label in ink and the tab's blue, at the item's left
  // inside the item's rounded corner, never on it
  assert.match(CSS, /\.menu a\.on::before \{ content: ""; position: absolute; left: 4px; top: 12px; bottom: 12px;[^}]*background: var\(--you\); \}/);
});

test("the time and the release head the list where the bar has no room for them", () => {
  const m = L.navMenu({ on: "", pages: [], app: false, open: true, close() {}, clock: L.h("span", "Mon 9 Nov 14:05:12 UTC"), release: "0.1.0-rc.15" });
  assert.equal(textOf(all(m, ".menuclock")[0]), "Mon 9 Nov 14:05:12 UTC");
  assert.equal(textOf(all(m, ".menuver")[0]), "0.1.0-rc.15");
  assert.match(CSS, /\.topbar\.noclock \.menuclock \{ display: block; \}\n\.topbar\.norel \.menuver \{ display: block; \}/);
  // a line between them and Help, where either shows
  assert.equal(all(m, "hr.headsep").length, 1);
  assert.equal(all(L.navMenu({ on: "", pages: [], app: false, open: true, close() {} }), "hr.headsep").length, 0);
  assert.match(CSS, /\.topbar\.noclock \.menusep\.headsep, \.topbar\.norel \.menusep\.headsep \{ display: block; \}/);
});

test("≡ on every bar, a short list under it: no grid, no ⋯, no fixed width for the tabs", () => {
  assert.match(APP, /h\("div\.menuwrap", menuBtn, panel\)/);
  // ≡ in the Help button's place: Help is its list's first item, and the
  // bar is no wider than before
  assert.doesNotMatch(APP, /helpBtn|"aria-label": "Help"/);
  assert.match(CSS, /\.menubtn \{ display: grid; \}/);
  assert.match(CSS, /\.menu\.open \{ display: block; position: absolute; right: 0; top: calc\(100% \+ 8px\); z-index: 30; min-width: 220px; width: max-content;/);
  assert.match(CSS, /\.menu a, \.menu span\.off, \.menu button\.menuitem \{[^}]*white-space: nowrap; \}/);
  for (const gone of [/menulist/, /moremenu/, /\bmorebtn\b/, /morePanel/, /appItems/, /auto-fill/, /topmenu\.open/]) {
    assert.doesNotMatch(APP + CSS, gone);
  }
  // the tabs and the time give way by the measure only
  assert.doesNotMatch(CSS, /@media \(max-width: 1180px\) \{\n  \.topmid \.nav/);
  assert.doesNotMatch(CSS, /@media \(min-width: 1181px\) \{\n  \.topmenu/);
  assert.match(CSS, /\.topbar\.noclock \.topend \.clock, \.topbar\.fold \.topmid \.nav, \.topbar\.fold \.stepper \.bar, \.topbar\.fold \.stepper span:not\(\.on\) b \{ display: none; \}/);
  // before the tabs give way: this computer as its glyph, then the release lines into ≡'s list
  assert.match(CSS, /\.topbar\.noname \.machine \.mname \{ display: none; \}/);
  assert.match(CSS, /\.topbar\.norel \.brand \.ver \{ display: none; \}/);
  // the name never wider than 150 px, at any width
  assert.match(CSS, /\n\.topend \.machine \{ max-width: 150px; \}/);
  // on a phone the state's word gives way before the bar scrolls sideways
  assert.match(CSS, /\n  \.topend \{ gap: 8px; flex: 0 1 auto; min-width: 0; \}\n  \.topend \.status \{ min-width: 0; \}/);
});

test("the measure: everything, without the time, this computer as its glyph, the release in ≡, then folded, tried before the next paint", () => {
  assert.match(APP, /const FITS = \["", "noclock", "noclock noname", "noclock noname norel", "noclock noname norel nobrand", "noclock noname norel nobrand noword", "fold noclock noname norel", "fold noclock noname norel nobrand", "fold noclock noname norel nobrand noword"\];/);
  assert.match(APP, /const FIT_CLASSES = \["noclock", "noname", "norel", "nobrand", "noword", "fold"\];/);
  // each step keeps the ones before it
  assert.match(APP, /const set = \(f\) => \{ const on = f\.split\(" "\); for \(const x of FIT_CLASSES\) bar\.classList\.toggle\(x, on\.includes\(x\)\); \};/);
  // the state as its glyph, its words still its name
  assert.match(CSS, /\.topbar\.noword \.topend \.status \.sword \{ position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect\(0 0 0 0\); white-space: nowrap; \}/);
  // the time as wide as its words: UTC alone, or this computer's time too
  assert.match(CSS, /\.topbar \.clock \{ width: 96px; flex: none; white-space: normal; \}\n  \.topbar \.clock\.local \{ width: 176px; \}/);
  assert.match(APP, /const clock = st \? h\("div", \{ class: utcHere\(\) \? "clock" : "clock local" \}, clockWords\(\)\) : null;/);
  const fit = APP.slice(APP.indexOf("function fitBar() {"), APP.indexOf("\n}\n", APP.indexOf("function fitBar() {")));
  // the tabs fit when they show and the bar's right end stays inside its edge
  assert.match(fit, /const fits = \(f\) => \(f\.startsWith\("fold"\) \|\| \(!!mid && mid\.getClientRects\(\)\.length > 0\)\) && inside\(\);/);
  assert.match(fit, /end\.getBoundingClientRect\(\)\.right <= edge\(\) \+ 0\.5;/);
  assert.match(fit, /end\.getBoundingClientRect\(\)\.left >= wrap\.getBoundingClientRect\(\)\.left/);
  assert.match(fit, /bar\.classList\.add\("measure"\);\n  for \(const f of FITS\) \{\n    set\(f\);\n    if \(f === fit \|\| fits\(f\)\) \{ fit = f; break; \}\n  \}\n  bar\.classList\.remove\("measure"\);/);
  // every tab measured as the current one, so the bar decides the same on every page
  assert.match(CSS, /\n\.topbar\.measure \.nav a \{ font-weight: 600; \}/);
  // and the right end at its full width: an ellipsis is no fit
  assert.match(CSS, /\n\.topbar\.measure \.topend \{ flex: none; \}/);
  assert.match(CSS, /\n\.nav a\.on \{ color: var\(--ink-1\); font-weight: 600; \}/);
  // after every draw, and again on a resize, a font that loads, or a label
  // whose words change in place (a browser's translation)
  assert.match(APP, /document\.body\.classList\.toggle\("has-tabbar", tabs\);\n  watchBar\(\);/);
  assert.match(APP, /window\.addEventListener\("resize", fitSoon\);/);
  assert.match(APP, /document\.fonts\.addEventListener\("loadingdone", fitSoon\)/);
  assert.match(APP, /relabeled\.observe\(x, \{ childList: true, characterData: true, subtree: true \}\)/);
  // a redraw starts from the last fit, so nothing moves while it measures
  assert.match(APP, /const fitCls = S\.barFit \|\| "";/);
});

test("the list closes on Escape, a press outside it, the focus leaving it, or another page", () => {
  assert.match(APP, /const inMenu = \(el\) => !!\(el && el\.closest && el\.closest\("\.menuwrap"\)\);/);
  assert.match(APP, /if \(ev\.key === "Escape"\) closeMenu\(inMenu\(document\.activeElement\)\);/);
  assert.match(APP, /document\.addEventListener\("pointerdown", \(ev\) => \{ if \(!inMenu\(ev\.target\)\) closeMenu\(false\); \}\);/);
  assert.match(APP, /document\.addEventListener\("focusin", \(ev\) => \{ if \(!inMenu\(ev\.target\)\) closeMenu\(false\); \}\);/);
  assert.match(APP, /if \(S\.menuPath !== S\.path\) \{ S\.menuOpen = false; S\.menuPath = S\.path; \}/);
  // a press on a page in the list closes it, the page it is on included
  const closed = [];
  const m = L.navMenu({ on: "home", pages: pages(), app: false, open: true, close: () => closed.push("closed") });
  const press = (onLink) => m.listeners.click.forEach((f) => f({ target: { closest: (sel) => (sel === "a" && onLink ? {} : null) } }));
  press(false);
  assert.deepEqual(closed, [], "a press between the items keeps it open");
  press(true);
  assert.deepEqual(closed, ["closed"]);
});

test("Show the log and Report a problem: in every footer of the app's window, in Help and on the Tor card", () => {
  // the footer, from nav.js, in the setup and the standard footers
  assert.match(APP, /const appLinks = \(\) => appTalks\(S\) \? h\("span\.applinks", ACTIONS\.filter\(\(a\) => a\.key === "log" \|\| a\.key === "report"\)/);
  const foot = APP.slice(APP.indexOf("function footer(f)"), APP.indexOf("function torBanner()"));
  assert.equal(foot.match(/appLinks\(\)/g).length, 2, "the setup and the standard footers");
  // Help's "If something goes wrong" and the Tor card, as one sentence
  const said = [];
  const S = state(status({ today: 20771 }));
  S.session.app = true;
  win.ipc = { postMessage: (w) => said.push(w) };
  try {
    const line = V.reportProblem(S);
    assert.equal(textOf(line), "Show the log or report a problem . You see the whole report before you post it.");
    for (const b of all(line, "button")) b.click();
    assert.deepEqual(said, ["show-log", "report-problem"]);
  } finally {
    delete win.ipc;
  }
  const explain = readFileSync(new URL("../assets/explain.js", import.meta.url), "utf8");
  assert.match(explain, /\["report", "How do I report a problem\?", \(S, O\) => \[\s+P\(reportProblem\(S\)\)\]\]/);
  const views = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  assert.match(views, /appTalks\(S\) \? h\("p\.reportline", reportProblem\(S\)\) : h\("div\.reportline", torReportFold\(S, A\)\)/);
});

test("the phone's tab bar: Today, Chain, Balance, Network and More, from the same list", () => {
  // the Certificate is Today's (14 Nov 2026): it marks Today
  const VIEWS = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  assert.equal(VIEWS.match(/tab: "cert", title: tr\("Certificate"\)/g).length, 2);
  assert.match(APP, /return phoneTabs\(\{ tabs: TABS, here: onTab\(on\), open: !!S\.moreOpen, dot: upd \? \(\) => updDot\(upd\) : null, toggled: \(now\) => \{ S\.moreOpen = now; \} \}\);/);
  // every tab of nav.js has its glyph
  for (const t of N.TABS) assert.ok(L.TAB_ICONS[t.key], t.key);
  const bar = (here, o = {}) => L.phoneTabs({ tabs: N.TABS, here, ...o });
  const labels = (x) => all(x, "a, button").map((e) => textOf(e));
  // the four, then More, whose list follows its button in the page's order
  const b0 = bar("chain");
  assert.deepEqual(labels(b0), ["Today", "Chain", "Balance", "Network", "More", "Identity", "Transactions", "Keys", "History", "Settings"]);
  const wrap = all(b0, "div.tabmorewrap")[0];
  assert.deepEqual([...wrap.children].map((x) => x.tagName), ["BUTTON", "NAV"]);
  assert.equal(all(b0, "a.on")[0].getAttribute("href"), "/chain");
  const more = all(b0, "button.tabmore")[0], sheet = all(b0, "nav.tabsheet")[0];
  assert.equal(more.getAttribute("aria-expanded"), "false");
  assert.equal(more.getAttribute("aria-controls"), "tabsheet");
  assert.ok(!sheet.classList.contains("open"));
  // a press opens it, puts the focus on its first item and says so; another closes it
  const said = [];
  const b1 = bar("chain", { toggled: (now) => said.push(now) });
  const m1 = all(b1, "button.tabmore")[0], s1 = all(b1, "nav.tabsheet")[0];
  m1.click();
  assert.ok(s1.classList.contains("open"));
  assert.equal(m1.getAttribute("aria-expanded"), "true");
  assert.equal(globalThis.document.activeElement, all(s1, "a")[0], "the focus on Identity");
  m1.click();
  assert.ok(!s1.classList.contains("open"));
  assert.equal(m1.getAttribute("aria-expanded"), "false");
  assert.deepEqual(said, [true, false]);
  // More is marked while one of its pages is shown, and open where the page keeps it open
  assert.ok(all(bar("history"), "button.tabmore")[0].classList.contains("on"));
  assert.ok(!all(bar("home"), "button.tabmore")[0].classList.contains("on"));
  assert.ok(all(bar("keys", { open: true }), "nav.tabsheet")[0].classList.contains("open"));
  // Settings' update dot, on Settings and on More
  const dotted = bar("home", { dot: () => L.h("span.updot") });
  assert.equal(all(dotted, "span.updot").length, 2);
  // it closes on Escape, a press outside it, or another page
  assert.match(APP, /document\.addEventListener\("keydown", \(ev\) => \{ if \(ev\.key === "Escape"\) closeMore\(inMore\(document\.activeElement\)\); \}\);/);
  assert.match(APP, /document\.addEventListener\("focusin", \(ev\) => \{ if \(!inMore\(ev\.target\)\) closeMore\(false\); \}\);/);
  assert.match(APP, /if \(b\) \{ b\.setAttribute\("aria-expanded", "false"\); if \(focus\) b\.focus\(\); \}\n\}\nconst inMore/);
  assert.match(APP, /if \(S\.morePath !== S\.path\) \{ S\.moreOpen = false; S\.morePath = S\.path; \}/);
  // five places fit a 360 px phone: 72 px each
  assert.match(CSS, /\.tabbar \{ display: grid; grid-template-columns: repeat\(5, 1fr\);/);
  assert.match(CSS, /\.tabsheet\.open \{ display: grid; position: absolute; right: 8px; bottom: calc\(100% \+ 10px\);/);
});


test("the app's window shows no tab bar at the bottom: ≡'s list has the ten; a phone's browser keeps the bar, and the list its actions", () => {
  assert.match(APP, /const tabs = view\.tab !== undefined && !appTalks\(S\);/);
  assert.match(APP, /document\.body\.classList\.toggle\("has-tabbar", tabs\);/);
  // the bar and More hold every page, so ≡'s list on a phone holds the actions
  assert.match(CSS, /@media \(max-width: 760px\) \{\n  body\.has-tabbar \.menupages, body\.has-tabbar \.menusep\.pagesep \{ display: none; \}\n\}/);
  assert.match(APP, /"data-tab": t\.key/);
});

test("the bar's state goes to the app, for its own screens: the pill, this computer, the time's kind and the theme", () => {
  assert.match(APP, /S\.barState = \{/);
  assert.match(APP, /machine: \{ name: O\.device, icon: O\.icon, dot: st \? pm\[0\] : null \},/);
  // the tabs' count and dot, as the tabs show them
  assert.match(APP, /need: off \? 0 : needsYou\(st \? st\.alerts : \[\]\) \+ \(st && deadlineNeeds\(S\) && !urgentUpdate\(S\) \? 1 : 0\),/);
  assert.match(APP, /update: off \? null : updPill,/);
  const tell = APP.slice(APP.indexOf("function tellBar() {"), APP.indexOf("\n}\n", APP.indexOf("function tellBar() {")));
  // only in the app's window, and only when it changes
  assert.match(tell, /if \(!appTalks\(S\) \|\| !S\.barState\) return;/);
  assert.match(tell, /if \(said === toldBar\) return;/);
  assert.match(tell, /theme: t === "light" \|\| t === "dark" \? t : null/);
  assert.match(tell, /tellApp\(`bar\\n\$\{said\}`\);/);
  assert.match(APP, /watchBar\(\);\n  tellBar\(\);/);
});
