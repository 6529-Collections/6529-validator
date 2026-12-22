// A small DOM for the page's unit tests (node --test): enough of
// document, Node, Element, SVGElement, window and location for the views
// to build their trees, and textOf() to read them back as words. Standard
// library only; nothing here is shipped.

class Node {
  constructor() { this.childNodes = []; this.parentNode = null; }
  get firstChild() { return this.childNodes[0] || null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
  get children() { return this.childNodes.filter((c) => c instanceof Element); }
  appendChild(c) {
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this;
    this.childNodes.push(c);
    return c;
  }
  removeChild(c) {
    const i = this.childNodes.indexOf(c);
    if (i >= 0) this.childNodes.splice(i, 1);
    c.parentNode = null;
    return c;
  }
  replaceWith(n) {
    const p = this.parentNode;
    if (!p) return;
    const i = p.childNodes.indexOf(this);
    p.childNodes[i] = n;
    n.parentNode = p;
    this.parentNode = null;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) { this.childNodes = [new Text(String(v))]; }
}

class Text extends Node {
  constructor(t) { super(); this.data = t; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
  cloneNode() { return new Text(this.data); }
}

class ClassList {
  constructor(el) { this.el = el; }
  get list() { return (this.el.getAttribute("class") || "").split(/\s+/).filter(Boolean); }
  contains(c) { return this.list.includes(c); }
  add(...cs) { this.el.setAttribute("class", [...new Set([...this.list, ...cs])].join(" ")); }
  remove(...cs) { this.el.setAttribute("class", this.list.filter((x) => !cs.includes(x)).join(" ")); }
  toggle(c, on) { const want = on === undefined ? !this.contains(c) : !!on; if (want) this.add(c); else this.remove(c); return want; }
  forEach(f) { this.list.forEach(f); }
}

class Element extends Node {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.attrs = new Map();
    this.listeners = {};
    this.dataset = {};
    this.classList = new ClassList(this);
  }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  removeAttribute(k) { this.attrs.delete(k); }
  hasAttribute(k) { return this.attrs.has(k); }
  get id() { return this.getAttribute("id") || ""; }
  set id(v) { this.setAttribute("id", v); }
  get className() { return this.getAttribute("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  removeEventListener() {}
  // The focus as the page sees it (app.js draw keeps it across a redraw):
  // document.activeElement, and a text field's selection.
  focus() { if (globalThis.document) globalThis.document.activeElement = this; }
  blur() { if (globalThis.document && globalThis.document.activeElement === this) globalThis.document.activeElement = globalThis.document.body; }
  setSelectionRange(s, e) { this.selectionStart = s; this.selectionEnd = e; }
  click() { for (const f of this.listeners.click || []) f({ currentTarget: this, preventDefault() {}, stopPropagation() {} }); }
  cloneNode(deep) {
    const e = new this.constructor(this.tagName.toLowerCase());
    for (const [k, v] of this.attrs) e.attrs.set(k, v);
    if (deep) for (const c of this.childNodes) e.appendChild(c.cloneNode(true));
    return e;
  }
  matches(sel) {
    // "tag", ".class", "#id", "tag.class" and "[attr]" / "[attr=value]"
    const m = /^([a-z0-9]*)((?:\.[\w-]+)*)(?:#([\w-]+))?(?:\[([\w-]+)(?:="?([^"\]]*)"?)?\])?$/i.exec(sel.trim());
    if (!m) return false;
    if (m[1] && this.tagName !== m[1].toUpperCase()) return false;
    for (const c of (m[2] || "").split(".").filter(Boolean)) if (!this.classList.contains(c)) return false;
    if (m[3] && this.id !== m[3]) return false;
    if (m[4] && !this.hasAttribute(m[4])) return false;
    if (m[4] && m[5] !== undefined && this.getAttribute(m[4]) !== m[5]) return false;
    return true;
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => { for (const c of n.children) { if (sel.split(",").some((s) => c.matches(s))) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
class HTMLElement extends Element {}
class SVGElement extends Element {}

// A Storage over a Map: get, set, remove, clear, and length with key(i)
// to walk it (lib.js importKeyNames).
const storage = (m) => ({
  getItem: (k) => (m.has(k) ? m.get(k) : null),
  setItem: (k, v) => m.set(k, String(v)),
  removeItem: (k) => m.delete(k),
  clear: () => m.clear(),
  get length() { return m.size; },
  key: (i) => [...m.keys()][i] ?? null,
});

// A browser that has kept no change's number: the numbers its changes hold
// are kept in localStorage, one store per network (assets/pending.js), so
// a case that wants a browser of its own clears them, as a fresh tab's
// sessionStorage alone no longer does.
export function clearNonces() {
  const s = globalThis.window && window.localStorage;
  if (!s) return;
  for (let i = s.length - 1; i >= 0; i--) {
    const k = s.key(i);
    if (k && k.startsWith("validator.nonces")) s.removeItem(k);
  }
}

export function installDom(o = {}) {
  const store = new Map();
  const tab = new Map();
  const win = {
    innerWidth: o.width || 1440,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    localStorage: storage(store),
    sessionStorage: storage(tab),
    addEventListener() {},
    dispatchEvent() {},
    setTimeout: (f) => f(),
  };
  const body = new HTMLElement("body");
  const document = {
    body,
    activeElement: body,
    createElement: (t) => new HTMLElement(t),
    createElementNS: (_ns, t) => new SVGElement(t),
    createTextNode: (t) => new Text(t),
    documentElement: new HTMLElement("html"),
    getElementById: () => null,
  };
  Object.assign(globalThis, { Node, Element, HTMLElement, SVGElement, Text, document, window: win, location: { host: o.host || "127.0.0.1:27183", search: "", pathname: "/" } });
  return { store: win.localStorage, tab: win.sessionStorage, win };
}

// The words a tree shows, one space between blocks.
export function textOf(n) {
  if (!n) return "";
  if (Array.isArray(n)) return n.map(textOf).join(" ");
  if (n instanceof Text) return n.data;
  // A no-wrap run (lib.js: "two-thirds", a command's words) is inline:
  // no space is added on either side of it.
  const inline = (c) => c instanceof Element && c.classList.contains("nw");
  let out = "";
  n.childNodes.forEach((c, i) => {
    const prev = n.childNodes[i - 1];
    const glue = i === 0 || inline(c) || inline(prev) ? "" : " ";
    out += glue + textOf(c);
  });
  return out.replace(/\s+/g, " ").trim();
}
// Every element of a view (main, banner) matching sel.
export const all = (n, sel) => (n ? n.querySelectorAll(sel) : []);

// A view's words by shots.mjs WORDS_OF's rules (budgets.mjs, the budgets
// of docs/ui-words.md), on this DOM: the main area only, a word a run with
// a letter or a digit, a closed fold's words apart (`folded`) except its
// summary, rows of data apart. Without layout, text that CSS hides at one
// width counts too, so these counts are at most what a browser counts; the
// first screen's budget needs layout and is not measured.
export function wordsOf(main) {
  const RX = /[^\s\u00a0]+/g;
  const isWord = (w) => /[\p{L}\p{N}]/u.test(w);
  const n = { answer: 0, page: 0, folded: 0, data: 0 };
  const walk = (node, ctx) => {
    if (!node.tagName) {
      const words = (node.data || "").match(RX) || [];
      const k = words.filter(isWord).length;
      if (ctx.shut) n.folded += k;
      else if (ctx.data) n.data += k;
      else { n.page += k; if (ctx.answer) n.answer += k; }
      return;
    }
    if (["NAV", "SCRIPT", "STYLE", "TITLE", "DESC"].includes(node.tagName) || node.hasAttribute("hidden")) return;
    const c = { ...ctx, data: ctx.data || node.getAttribute("data-words") === "data", answer: ctx.answer || node.hasAttribute("data-answer") };
    const closed = node.tagName === "DETAILS" && !node.hasAttribute("open");
    for (const k of node.childNodes) walk(k, closed && k.tagName !== "SUMMARY" ? { ...c, shut: true } : c);
  };
  walk(main, {});
  const count = (t) => (String(t || "").match(RX) || []).filter(isWord).length;
  const h1 = main.querySelector("h1");
  const lede = main.querySelector("p.lede");
  const hows = main.querySelectorAll("details.how").map((d) => {
    const p = d.querySelector("p");
    const link = p && p.querySelector("a.howmore");
    return { summary: textOf(d.querySelector("summary")), words: count((p ? textOf(p) : "").replace(link ? textOf(link) : "", "")) };
  });
  return { ...n, headline: h1 ? count(textOf(h1)) : 0, lede: lede ? count(textOf(lede)) : 0, hows, howMax: Math.max(0, ...hows.map((x) => x.words)) };
}
