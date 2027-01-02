import { displayHandle } from "./chain.js";
import { tr } from "./language.js";
// The identity page (Sat 5 Dec 2026): one page for an identity and its
// wallets, in eight sections, top to bottom: who this is, anything that
// needs you, standing, wallets and money, validators, collection and
// creations, control and safety, history. Each section is its own file
// (idwho.js ... idhistory.js) with one shape:
//
//   export const SECTION = { id, title };      // the heading, in plain words
//   export function reads(ctx, data) { ... }   // [{ key, url, every?, own? }]
//   export function render(ctx, data) { ... }  // an Element, or null
//
// `reads` is asked again on each refresh with the answers so far, so a
// section can ask a second read from what a first one said. `every` is how
// often, in ms (30 s when left out); `own` marks a read only this node's own
// app may make (the document routes), sent with the page's token. `data[key]`
// is the parsed answer, or `{ error, status }`; a key not answered yet is
// absent. `render` returns null when the section has nothing to show (the
// page leaves it out). The shell draws each section's heading from
// SECTION.title (`bare: true`: a heading for screen readers only), and one
// plain line when a section throws, so one part never blanks the page.
//
// Where: /identity, this validator's own identity; /wallet, the same page
// opened at its wallets; /identity/0x{64 hex} another identity by its ID,
// /identity/0x{40 hex} the identity a wallet is in. Every read is this
// node's: its identity routes and its chain, never 6529.io.

import { h, getOwn, appTalks } from "./lib.js";
import { identityPage, screenOf, ID_API } from "./identity.js";
import { walletPage, useIdentityPage } from "./wallet.js";
import { myWallet } from "./chainauth.js";
import * as who from "./idwho.js";
import * as needs from "./idneeds.js";
import * as standing from "./idstanding.js";
import * as wallets from "./idwallets.js";
import * as validators from "./idvalidators.js";
import * as collection from "./idcollection.js";
import * as control from "./idcontrol.js";
import * as history from "./idhistory.js";

// ---------------------------------------------------------------- the sections, in order
// `file`: each section's module, imported here. A section a test sets to
// null (useSections) shows as coming.
export const ORDER = [
  { id: "who", file: "idwho.js", title: "Who this is" },
  { id: "needs", file: "idneeds.js", title: "Anything that needs you" },
  { id: "standing", file: "idstanding.js", title: "Standing" },
  { id: "wallets", file: "idwallets.js", title: "Wallets and money" },
  { id: "validators", file: "idvalidators.js", title: "Validators" },
  { id: "collection", file: "idcollection.js", title: "Collected and created" },
  { id: "control", file: "idcontrol.js", title: "Control and safety" },
  { id: "history", file: "idhistory.js", title: "History" },
];
const MODS = { who, needs, standing, wallets, validators, collection, control, history };
// Every section is here once the page's modules load (kept for the tests
// that wait on it).
export const loaded = Promise.resolve();
// A test's own sections in place of the files (null: none).
export function useSections(mods) { for (const [k, m] of Object.entries(mods)) MODS[k] = m; }

// ---------------------------------------------------------------- paths
const PRINCIPAL = /^\/identity\/(0x[0-9a-fA-F]{64})$/;
const WALLET = /^\/identity\/(0x[0-9a-fA-F]{40})$/;
export const WALLETS_PATH = "/wallet";
export const isIdPagePath = (p) => p === "/identity" || p === WALLETS_PATH || PRINCIPAL.test(p) || WALLET.test(p);
// Whose page the path opens: this validator's identity ("mine"), or one
// by its ID ("principal") or by a wallet of it ("wallet").
export function viewedOf(p) {
  let m;
  if ((m = PRINCIPAL.exec(p))) return { kind: "principal", id: m[1].toLowerCase() };
  if ((m = WALLET.exec(p))) return { kind: "wallet", id: m[1].toLowerCase() };
  return { kind: "mine", id: null };
}
// The page of an identity by its ID, or of the identity a wallet is in.
export const identityHref = (x) => `/identity/${String(x || "").toLowerCase()}`;
const identityUrl = (v) => (v.kind === "principal" ? `${ID_API}/identities/${v.id}?at=head` : `${ID_API}/identities/by-wallet/${v.id}?at=head`);

// ---------------------------------------------------------------- shared helpers
// What every section uses: an item the chain doesn't carry yet, a read that
// failed, an answer's data, a short address.
export function coming(label) {
  return h("div.idp-coming", null, h("span", label), h("span.idp-tag", tr("Coming")));
}
export function failedLine(words) {
  return h("p.cap.idp-failed", { role: "status" }, words || READ_FAILED);
}
export const READ_FAILED = "This validator didn't answer for this part. It asks again in a few seconds.";
// The node's identity routes answer `{ read, data }`; its other routes the
// object itself.
export function dataOf(x) {
  return x && typeof x === "object" && !Array.isArray(x) && "data" in x && "read" in x ? x.data : x;
}
export const isFailed = (x) => !!(x && typeof x === "object" && !Array.isArray(x) && typeof x.error === "string" && "status" in x);
export const notThere = (x) => isFailed(x) && x.status === 404;
export const lc = (x) => String(x == null ? "" : x).toLowerCase();
export const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
export function shortAddr(a) {
  return typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || "");
}
// words with each short wallet address kept on one line ("0xa1c4…9f02"
// would otherwise break after the "…")
export const addrsWhole = (words) => String(words).split(/(0x[0-9a-fA-F]+…[0-9a-fA-F]+)/).filter((p) => p !== "").map((p) => (/^0x[0-9a-fA-F]+…/.test(p) ? h("span.idp-nobr", p) : p));
export const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const mayChange = (S) => !(S.session && S.session.admin === false);

// ---------------------------------------------------------------- reads
const P = (S) => S.idp || (S.idp = { answers: {}, ownAt: {}, seq: 0, visit: null, since: 0 });
// The words a failed read keeps.
const failWords = (e) => (e && e.status === 404 ? tr("Not on this validator.") : READ_FAILED);

// The page's context for every section; null until the identity is known.
export function contextOf(S, A) {
  const v = viewedOf(S.path);
  const I = S.idv || {};
  const own = I.mine || null;
  let identity = null, staleIdentity = false;
  if (v.kind === "mine") identity = own;
  else {
    const a = P(S).answers[identityUrl(v)];
    identity = a && !isFailed(a) ? dataOf(a) : null;
    staleIdentity = !!a?.read?.stale;
  }
  if (!identity || !identity.principalId) return null;
  const now = S && typeof S.now === "function" ? Math.round(S.now() * 1000) : Date.now();
  return {
    principalId: lc(identity.principalId), identity, staleIdentity, mine: !!own && same(own.principalId, identity.principalId),
    session: S.session || null, app: appTalks(S), now,
    go: (p) => (A && A.go ? A.go(p) : undefined), rerender: () => (A && A.rerender ? A.rerender() : undefined),
    // beyond the contract: the page's state, this validator's identity reads
    // (identity.js), its wallet, whether this page may change things, the
    // chain and its currency
    S, A, idv: I, me: myWallet(S), can: mayChange(S), chain: S.chain, cur: curOf(S), currency: curOf(S), viewed: v,
    // Revoke on a delegation (idcontrol.js): Identity's own screen, with the
    // row chosen here, as identity.js's Delegations did; only on your own
    // page at /identity or /wallet, where that screen keeps the choice
    revokeDelegation: v.kind === "mine" && !!own && mayChange(S) && A && A.go ? (r) => {
      const F = S.idf || (S.idf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {} });
      Object.assign(F, { target: r, msg: null, phase: "idle", draft: null });
      A.go("/identity/delegations/revoke");
    } : undefined,
  };
}

// A section's reads and the answers it has, asked until no new read follows
// from an answer (at most four rounds: a read, then what it names, ...).
export function sectionData(S, m, ctx) {
  const A = P(S).answers;
  let data = {}, list = [], seen = null;
  for (let i = 0; i < 4; i++) {
    try { list = (typeof m.reads === "function" ? m.reads(ctx, data) : []) || []; } catch (_) { list = []; }
    const next = {};
    for (const r of list) if (r && r.key && r.url && A[r.url] !== undefined) next[r.key] = A[r.url];
    const k = JSON.stringify(list.map((r) => r && r.url));
    data = next;
    if (k === seen) break;
    seen = k;
  }
  return { data, list };
}

// Every read of the page, as app.js refresh asks them: `get(name, path, ms,
// apply, onErr)`; `changed()` draws the page again when an answer changes.
export function idpageReads(S, get, changed) {
  const st = P(S);
  const ask = (r) => {
    const put = (v) => { const was = st.answers[r.url]; st.answers[r.url] = v; if (JSON.stringify(was) !== JSON.stringify(v)) { st.seq++; changed(); } };
    // the node's own word too, where it gave one (`no_rules`)
    const fail = (e) => put({ error: failWords(e), status: (e && e.status) || null, ...(e && e.code ? { code: e.code } : {}) });
    const every = Number(r.every) > 0 ? Number(r.every) : 30000;
    if (r.own) {
      const t = Date.now();
      if (st.ownAt[r.url] && t - st.ownAt[r.url] < every) return;
      st.ownAt[r.url] = t;
      return getOwn(r.url).then(put, fail);
    }
    get(`idp:${r.url}`, r.url, every, put, fail);
  };
  const v = viewedOf(S.path);
  if (v.kind !== "mine") ask({ key: "identity", url: identityUrl(v), every: 15000 });
  const ctx = contextOf(S, null);
  if (!ctx) return;
  for (const o of ORDER) {
    const m = MODS[o.id];
    if (!m) continue;
    for (const r of sectionData(S, m, ctx).list) if (r && r.url) ask(r);
  }
}

// ---------------------------------------------------------------- the page
export function idPage(S, A, atWallets = false) {
  const v = viewedOf(S.path);
  const top = { on: "identity", crumb: tr("Identity") };
  const wrap = (kids, title = "Identity") => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.idpage.idp", kids)), tab: "identity", title });
  if (v.kind === "mine") {
    const sc = screenOf(S);
    // no identity yet, the chain off or importing: Identity's own screens,
    // and at /wallet the wallet's, as before
    if (sc === "loading") return wrap(h("p.loading", tr("Reading the 6529 chain…")));
    if (sc !== "identity") return S.path === WALLETS_PATH ? walletPage(S, A) : identityPage(S, A);
  } else {
    const a = P(S).answers[identityUrl(v)];
    if (a === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
    if (isFailed(a)) {
      return wrap(h("div.idanswer", { "data-answer": "" },
        h("h1.h1.mb12", a.status === 404 ? (v.kind === "wallet" ? tr("This wallet isn't in an identity.") : tr("No identity has this ID.")) : tr("This identity can't be shown now.")),
        h("p.lede", a.status === 404 ? tr("This validator's copy of the 6529 chain has no identity for it.") : READ_FAILED)));
    }
  }
  const ctx = contextOf(S, A);
  if (!ctx) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  // what needs you, for the short list beside the name (idwho.js)
  ctx.needs = [];
  try { const nm = MODS.needs; if (nm && typeof nm.needsOf === "function") ctx.needs = nm.needsOf(ctx, sectionData(S, nm, ctx).data) || []; } catch (_) { ctx.needs = []; }
  // the validators it runs, from Validators' own reads, for the mark on its
  // picture, its ring and that heading (idvalidators.js runsOf)
  ctx.runs = null;
  try { const vm = MODS.validators; if (vm && typeof vm.runsOf === "function") ctx.runs = vm.runsOf(ctx, sectionData(S, vm, ctx).data); } catch (_) { ctx.runs = null; }
  const drawn = ORDER.map((o) => drawSection(S, o, ctx)).filter(Boolean);
  // every section's Coming rows, gathered into one list at the end
  const soon = comingSoon(drawn);
  if (soon) drawn.push(soon);
  scrollToWallets(S, v, atWallets);
  const name = displayHandle(ctx.identity.handle) || null;
  if (name) top.crumb = ctx.mine ? "Identity" : name;
  // the header (who this is), then the tabs, then the identity's details
  // (the Identity tab's own part) and the rest
  const [first, ...rest] = drawn;
  const lead = first && first.o.id === "who" ? [first] : [];
  const identity = identityPart(lead[0]);
  watchTabs();
  return wrap([...lead.map((d) => d.el), tabsOf(drawn, ctx, !!identity), identity, ...(lead.length ? rest : drawn).map((d) => d.el).filter(Boolean)], ctx.mine || !name ? "Identity" : name);
}

// One section: its heading and what it draws; null when it has nothing.
function drawSection(S, o, ctx) {
  const m = MODS[o.id];
  // the validator mark beside the Validators heading, for an identity that runs one
  const mark = o.id === "validators" && m && typeof m.validatorMark === "function" && ctx.runs && ctx.runs.count > 0 ? m.validatorMark("vmark-h") : null;
  const sec = (kids, title, bare) => h(`section#idp-${o.id}.idp-sec.idp-${o.id}`, { "aria-labelledby": `idp-${o.id}-h` },
    mark ? h("div.idp-hrow", h(`h2#idp-${o.id}-h.idp-h${bare ? ".vh" : ""}`, title), mark) : h(`h2#idp-${o.id}-h.idp-h${bare ? ".vh" : ""}`, title), kids);
  // a section whose file isn't loaded yet draws nothing; one that isn't
  // there at all shows as coming (never "needs you": it shows only real items)
  if (m === undefined) return null;
  // a section not built: one row in Coming soon, no section of its own
  if (m === null) return o.id === "needs" ? null : { o, el: null, soonOnly: o.title };
  const title = (m.SECTION && m.SECTION.title) || o.title;
  let el;
  try {
    el = typeof m.render === "function" ? m.render(ctx, sectionData(S, m, ctx).data) : null;
  } catch (e) {
    if (typeof console !== "undefined") console.error(e);
    el = failedLine("This part of the page couldn't be shown. The rest of the page still works.");
  }
  if (!el) return null;
  return { o, title, el: sec(el, title, !!(m.SECTION && m.SECTION.bare)) };
}

// The Coming rows of every section (.idp-coming, the shared row), taken out
// of their sections into one plain list near the end of the page: each the
// item, then its section's name. null when there are none.
export const SOON = { id: "soon", title: "Coming soon" };
// The tab each section's coming items belong to, by the tabs' names.
const TAB_OF = { who: "Identity", standing: "Identity", wallets: "Wallets", validators: "Validators", collection: "Collected", control: "Control", history: "History" };
export function comingSoon(drawn) {
  const rows = [];
  const where = (d) => TAB_OF[d.o.id] || d.title || d.o.title;
  for (const d of drawn) {
    if (d.soonOnly) { rows.push([d.soonOnly, where(d)]); continue; }
    if (!d.el || typeof d.el.querySelectorAll !== "function") continue;
    for (const c of [...d.el.querySelectorAll(".idp-coming")]) {
      const label = c.firstChild ? String(c.firstChild.textContent || "").trim() : "";
      if (label) rows.push([label, where(d)]);
      c.remove();
    }
  }
  if (!rows.length) return null;
  // each item once, under the last section that names it
  const last = new Map(rows.map(([label], i) => [label, i]));
  const once = rows.filter(([label], i) => last.get(label) === i);
  return { o: SOON, title: SOON.title, el: h("section#idp-soon.idp-sec.idp-soon", { "aria-labelledby": "idp-soon-h" },
    h("h2#idp-soon-h.idp-h", SOON.title),
    h("div.card.idp-card", h("ul.idp-soonlist", once.map(([label, where]) => h("li", null, h("span.idp-soonw", label), h("span.idp-soons", where)))))) };
}

// The tabs, with 6529.io's names, under the header. On this page each opens
// its part of the one page, so nothing leaves it: Identity the details and
// Standing, Wallets, Validators, Collected (Collected and created), Proxy
// (the proxy TDH part of Control and safety), Control (your own identity
// only) and History. A tab whose part isn't on the page is left out.
// These are parts of this page, not the app's own tabs (nav.js): each is
// keyed by the anchor it opens. [anchor, tab name]
export const TABS = [["idp-identity", "Identity"], ["idp-wallets", "Wallets"], ["idp-validators", "Validators"], ["idp-collection", "Collected"], ["idp-proxy", "Proxy"], ["idp-control", "Control"], ["idp-history", "History"]];
export function tabsOf(drawn, ctx, details = true) {
  const el = (anchor) => (drawn.find((d) => `idp-${d.o.id}` === anchor) || {}).el || null;
  const control = el("idp-control");
  const inside = (box, sel) => !!(box && typeof box.querySelectorAll === "function" && box.querySelectorAll(sel).length);
  // with no details on the page, Identity opens Standing
  const target = (anchor) => (anchor === "idp-identity" && !details ? (el("idp-standing") ? "idp-standing" : null) : anchor);
  const has = (anchor) => (anchor === "idp-identity" ? !!target(anchor)
    : anchor === "idp-proxy" ? inside(control, "#idp-proxy") : !!el(anchor));
  const list = TABS.filter(([anchor]) => has(anchor));
  if (list.length < 2) return null;
  // the row scrolls sideways on a phone; while tabs are past its right
  // edge, a fade and an arrow say so (markTab sets .more)
  return h("div.idp-tabsbox",
    h("nav.idp-tabs", { "aria-label": tr("Sections") },
      h("ul", list.map(([anchor, label]) => h("li", h("a", { href: `#${target(anchor)}`, "data-tab": anchor }, label))))),
    h("span.idp-tabsmore", { "aria-hidden": "true" }, "›"));
}

// The identity's details (statements and links, from Who this is) open the
// Identity tab's part, after the tabs; with none to show, the tab opens
// where they would be, just above Standing.
function identityPart(who) {
  const words = who && who.el && typeof who.el.querySelectorAll === "function" ? who.el.querySelectorAll(".idp-words")[0] : null;
  if (words) words.remove();
  if (!words || !words.children || !words.children.length) return null;
  return h("section#idp-identity.idp-sec.idp-identity", { "aria-labelledby": "idp-identity-h" }, h("h2#idp-identity-h.idp-h.vh", tr("Identity")), words);
}

// The tab for the part in view, marked as the page scrolls: the last whose
// part starts above the tabs' lower edge. One listener for the window,
// whichever page draws the tabs.
export function markTab(doc = typeof document !== "undefined" ? document : null) {
  if (!doc || typeof doc.querySelector !== "function") return null;
  const nav = doc.querySelector("nav.idp-tabs");
  if (!nav || typeof nav.getBoundingClientRect !== "function") return null;
  const links = [...nav.querySelectorAll("a[data-tab]")];
  const edge = nav.getBoundingClientRect().bottom + 24;
  let best = null, top = -Infinity;
  for (const a of links) {
    const t = typeof doc.getElementById === "function" ? doc.getElementById(String(a.getAttribute("href") || "").slice(1)) : null;
    if (!t || typeof t.getBoundingClientRect !== "function") continue;
    // a part above the tabs is marked only by its own tab being chosen, never by scrolling
    if (typeof nav.compareDocumentPosition === "function" && nav.compareDocumentPosition(t) & 2) continue;
    const y = t.getBoundingClientRect().top;
    if (y <= edge && y > top) { top = y; best = a; }
  }
  for (const a of links) {
    if (a === best) { a.classList.add("on"); a.setAttribute("aria-current", "true"); } else { a.classList.remove("on"); a.removeAttribute("aria-current"); }
  }
  // on a phone the tabs scroll sideways in their own row: keep the marked one in it
  if (best && nav.scrollWidth > nav.clientWidth) {
    const r = best.getBoundingClientRect(), n = nav.getBoundingClientRect();
    if (r.left < n.left || r.right > n.right) nav.scrollLeft += r.left - n.left - 16;
  }
  moreTabs(nav);
  return best ? best.getAttribute("data-tab") : null;
}
// The fade and arrow at the row's right edge, while tabs are past it.
function moreTabs(nav) {
  const box = nav && nav.parentNode;
  if (!box || !box.classList) return;
  if (nav.scrollWidth - nav.scrollLeft - nav.clientWidth > 4) box.classList.add("more"); else box.classList.remove("more");
  if (!nav.__more && typeof nav.addEventListener === "function") { nav.__more = true; nav.addEventListener("scroll", () => moreTabs(nav), { passive: true }); }
}
function watchTabs() {
  if (typeof window === "undefined" || typeof window.addEventListener !== "function") return;
  const later = (f) => (typeof window.requestAnimationFrame === "function" ? window.requestAnimationFrame(f) : setTimeout(f, 50));
  if (!window.__idpTabs) {
    window.__idpTabs = true;
    let wait = false;
    window.addEventListener("scroll", () => { if (wait) return; wait = true; later(() => { wait = false; markTab(); }); }, { passive: true });
  }
  // after this draw is on the screen
  later(() => markTab());
}

// /wallet opens the page at its wallets: for the first three seconds of the
// visit, as the sections above it fill in, then never again.
function scrollToWallets(S, v, atWallets = false) {
  const st = P(S);
  if (st.visit !== S.path) { st.visit = S.path; st.since = Date.now(); }
  if ((S.path !== WALLETS_PATH && !atWallets) || v.kind !== "mine" || Date.now() - st.since > 3000) return;
  if (typeof document === "undefined" || typeof setTimeout !== "function") return;
  setTimeout(() => {
    const el = typeof document.getElementById === "function" ? document.getElementById("idp-wallets") : null;
    if (el && typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "start" });
  }, 0);
}

// The Wallet page hands an identity with wallets on the chain, none of them
// on this computer, to this page: it lists them with their balances.
useIdentityPage({ page: (S, A) => idPage(S, A, true), screen: screenOf, wallets: (S) => { const I = S.idv || {}; return screenOf(S) === "identity" && I.mine && Array.isArray(I.mine.wallets) ? I.mine.wallets : []; } });
