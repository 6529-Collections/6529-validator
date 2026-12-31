// Helpers every screen uses: building the page without HTML strings (the
// data never becomes markup), the local API, and the words for numbers,
// times and hashes (UI-SPEC §2.6: local time first, UTC once).

import { language, tr } from "./language.js";
import { ICONS } from "./icons.js";
import { ACTIONS, QUIT, QUIT_TITLE } from "./nav.js";

const SVG_NS = "http://www.w3.org/2000/svg";

// h("div#id.card.tight", {attrs}, child, "text", [more]): an element. The
// attributes may be left out. Children may be nodes, strings, numbers,
// arrays, null or false. No style attribute is ever set (the CSP refuses
// them, and SCORECARD S5 counts them).
export function h(sel, attrs, ...children) {
  const [head, ...cls] = sel.split(".");
  const [tag, id] = head.split("#");
  const el = document.createElement(tag || "div");
  if (id) el.id = id;
  if (cls.length) el.className = cls.join(" ");
  if (isAttrs(attrs)) setAttrs(el, attrs);
  else children.unshift(attrs);
  append(el, children);
  return el;
}

// s("path", {d: "..."}): an SVG element.
export function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  if (isAttrs(attrs)) setAttrs(el, attrs);
  else children.unshift(attrs);
  append(el, children);
  return el;
}

function isAttrs(a) {
  return a !== null && typeof a === "object" && !(a instanceof Node) && !Array.isArray(a);
}

function setAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "class" && el.className && !(el instanceof SVGElement)) el.className += " " + v;
    else if (k === "dataset") for (const [n, x] of Object.entries(v)) el.dataset[n] = String(x);
    else if (k === "style") throw new Error("no style attributes");
    else el.setAttribute(k, v === true ? "" : String(v));
  }
}

function append(el, children) {
  // Code keeps its own spaces: a command is copied exactly as shown.
  const code = /^(CODE|PRE|TEXTAREA)$/.test(el.tagName || "") || (el.classList && el.classList.contains && el.classList.contains("mono"));
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    if (c instanceof Node) { el.appendChild(c); continue; }
    const t = code ? String(c) : typeset(String(c));
    // A compound that must not break at its hyphen ("the
    // two- / thirds a strong day needs") sits in a no-wrap run.
    if (code || el instanceof SVGElement || !UNBROKEN.test(t)) { el.appendChild(document.createTextNode(t)); continue; }
    for (const part of t.split(UNBROKEN_SPLIT)) {
      if (!part) continue;
      if (UNBROKEN_WORDS.includes(part.toLowerCase()) || RELEASE_TAG.test(part)) { const sp = document.createElement("span"); sp.className = "nw"; sp.appendChild(document.createTextNode(part)); el.appendChild(sp); }
      else el.appendChild(document.createTextNode(part));
    }
  }
}
const UNBROKEN_WORDS = ["two-thirds", "one-time", "read-only"];
// A release with its pre-release tag ("0.1.0-rc.5") is one word too (the
// release check: "until then 0.1.0- / rc.5 keeps signing").
const RELEASE_TAG = /^\d+\.\d+\.\d+-[a-z]+\.\d+$/i;
const UNBROKEN = /\b(two-thirds|one-time|read-only|\d+\.\d+\.\d+-[a-z]+\.\d+)\b/i;
const UNBROKEN_SPLIT = /\b(two-thirds|one-time|read-only|\d+\.\d+\.\d+-[a-z]+\.\d+)\b/i;

// The page's typography, applied to every text it sets (
// "Sun / 1 Nov", "4 / keys" and "Mon 2 / Nov" split across lines at 390):
// a date, a time with its zone word and a number with the word it counts
// are joined by no-break spaces. Only spaces change, so the words read the
// same to a screen reader and to the tests.
const NBSP = " ";
const WEEKDAY = "(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)";
const MONTH3 = "(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)";
const RE_DATE = new RegExp(`\\b(${WEEKDAY}) (\\d{1,2}) (${MONTH3})\\b( \\d{4}\\b)?`, "g");
const RE_DAYTIME = new RegExp(`\\b(${WEEKDAY}) (\\d{1,2}:\\d{2})\\b`, "g");
const RE_ZONE = /\b(\d{1,2}:\d{2}) (here|UTC)\b/g;
// A count and its noun ("4 keys", "378 GB", "12 days"), never a figure
// that ends a sentence or a list.
const RE_COUNT = /(^|[\s(])(\d[\d,.]*%?) (?=[A-Za-z½⅔])/g;
export function typeset(t) {
  if (!/\d/.test(t)) return t;
  return t.replace(RE_DATE, (_m, wd, d, mo, y) => `${wd}${NBSP}${d}${NBSP}${mo}${y ? NBSP + y.trim() : ""}`)
    .replace(RE_DAYTIME, `$1${NBSP}$2`)
    .replace(RE_ZONE, `$1${NBSP}$2`)
    .replace(RE_COUNT, `$1$2${NBSP}`);
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

// Text with **bold** runs, as text nodes and <b> elements: the only
// "markup" the page's own words use. A value from the API inside it can at
// most come out bold, never as markup.
export function rich(text) {
  const out = [];
  String(text).split("**").forEach((part, i) => { if (part) out.push(i % 2 ? h("b", part) : part); });
  return out;
}

// An icon from icons.js: an object before a label, an arrow after it.
export function icon(name, cls = "g") {
  const draw = (items) => items.map(([tag, attrs, kids]) => s(tag, attrs, kids ? draw(kids) : null));
  return s("svg", { class: cls || "gi", viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" }, draw(ICONS[name] || []));
}

// The one quiet Close (README "Buttons", xbtn): an ✕ lighter than the words
// around it, named in words for a screen reader (Today's What's new and the
// updater's line, Network awards' day picker).
export function closeButton(label, onclick) {
  return h("button.xbtn", { type: "button", "aria-label": label, title: tr("Close"), onclick }, icon("x", ""));
}

// ---------------------------------------------------------------- the API

let csrf = null;

export function setCsrf(token) {
  csrf = token || null;
}

// A read with no whole answer in 30 seconds fails (the slowest, an
// account's grants, waits 15), so a validator that stalls reads as not
// answering instead of leaving the page at "Reading this validator's
// state…" for good.
export const READ_PATIENCE_MS = 30000;

export async function getJson(path) {
  const ctl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), READ_PATIENCE_MS) : null;
  try {
    const r = await fetch(path, ctl ? { credentials: "same-origin", cache: "no-store", signal: ctl.signal } : { credentials: "same-origin", cache: "no-store" });
    if (!r.ok) {
      const err = new Error(`${path}: ${r.status}`);
      err.status = r.status;
      // the node's own word for it, where its answer gives one (`no_rules`
      // for a wallet with no rules, beside the 404)
      try { const b = await r.json(); if (b && b.error && typeof b.error.code === "string") err.code = b.error.code; } catch (_) { /* no JSON answer */ }
      throw err;
    }
    return await r.json();
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// A change whose answer didn't arrive (lostAnswer) may have happened: the
// error's words, what the page says while it finds out (sendChecked), and
// when it couldn't.
export const LOST = "The validator's answer didn't arrive, so this page can't tell whether that went through.";
export const CHECKING = "The validator's answer didn't arrive. It may have gone through; checking.";
// The check found no answer either.
export const NO_ANSWER = "The validator isn't answering, so this page can't tell whether that went through. It shows the validator's state again once it answers.";
const lost = (message, status) => Object.assign(new Error(message), { lost: true, status: status || undefined });

// Every POST the page sends is JSON in, JSON out. An error with `lost` is
// an answer that didn't arrive after the request may have gone out: the
// connection failed or closed, the answer came cut short (no JSON), or
// node-ui answered 504, which says the validator is still working on it.
// What was asked may have happened, so it is never "That didn't work."
// (sendChecked).
export async function postJson(path, body) {
  const headers = { "Content-Type": "application/json" };
  if (csrf) headers["X-CSRF-Token"] = csrf;
  let r;
  try {
    r = await fetch(path, { method: "POST", credentials: "same-origin", cache: "no-store", headers, body: JSON.stringify(body) });
  } catch (_) {
    throw lost(LOST);
  }
  let data = null;
  let read = true;
  try { data = await r.json(); } catch (_) { read = false; }
  if (r.status === 504) throw lost((data && data.error) || LOST, 504);
  if (!r.ok) {
    const err = new Error((data && data.error) || `${path}: ${r.status}`);
    err.status = r.status;
    // the refusal's own body: the chain's code and the words to show (409)
    err.data = data;
    throw err;
  }
  if (!read) throw lost(LOST);
  return data;
}

export const lostAnswer = (e) => !!(e && e.lost);

// A read only this node's own app may make (the document routes' reads: a
// statement's words and nonce are this computer's until published): sent
// with the page's CSRF token, which no other page has. As getJson
// otherwise.
export async function getOwn(path) {
  const headers = {};
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const ctl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), READ_PATIENCE_MS) : null;
  try {
    const r = await fetch(path, { credentials: "same-origin", cache: "no-store", headers, ...(ctl ? { signal: ctl.signal } : {}) });
    if (!r.ok) {
      const err = new Error(`${path}: ${r.status}`);
      err.status = r.status;
      // the node's own word, where it gave one (`fetching`, `not_yet`)
      const body = await r.json().catch(() => null);
      if (body && body.error && typeof body.error.code === "string") err.code = body.error.code;
      throw err;
    }
    return await r.json();
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// A DELETE, as a POST is sent (its CSRF token): the document routes'
// erasure of a document this computer keeps. JSON out; an error carries
// its status.
export async function deleteJson(path) {
  const headers = {};
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const r = await fetch(path, { method: "DELETE", credentials: "same-origin", cache: "no-store", headers });
  let data = null;
  try { data = await r.json(); } catch (_) { data = null; }
  if (!r.ok) {
    const err = new Error(`${path}: ${r.status}`);
    err.status = r.status;
    err.data = data;
    throw err;
  }
  return data;
}

export function control(command) {
  return postJson("/api/v1/control", command);
}

// The control commands a second send of changes nothing more (each arm of
// the node's control handler, crates/node/src/api.rs): a grant already
// kept answers as kept, a retired key as retired, a setting as set. Only
// generate_key makes something new each time, a second key.
const ONCE_ONLY = new Set(["generate_key"]);
export const safeAgain = (command) => !!(command && typeof command.command === "string" && !ONCE_ONLY.has(command.command));

// A command sent again whose refusal says the first is still at work, as
// the node words it (node-net's connect machine, SAVING): the first went
// through.
const UNDER_WAY = { connect_without_tor: /still being saved/i, use_tor_here: /still being saved/i };

// A key the page can't confirm after a lost answer: never "no key was
// made", which would lead to a second one while the first may still come.
export const KEY_UNKNOWN = "The validator hasn't listed a new key yet, so this page can't tell whether it made one. Look at Keys in a minute before you make another.";
// How many times, and how far apart, the keys are read again.
const KEY_TRIES = 5;
const KEY_EVERY_MS = 2000;
const pause = (ms) => (ms > 0 ? new Promise((ok) => setTimeout(ok, ms)) : Promise.resolve());

// `command`, and when its answer didn't arrive, what the page finds out.
// `checking()` says CHECKING first. A command safe to send again is sent
// once more, and that answer says what happened: it carries `again`. A
// refusal that says the first is still at work counts as done. generate_key
// is never sent twice: `reread()` reads the state again (the status, or
// null when the validator doesn't answer), a few times `every` ms apart,
// and a key that wasn't in `before` (the status before the press) is the
// one made. With no `before` there is nothing to compare. Resolves to the
// reply; rejects with what to say.
export async function sendChecked(command, { checking, reread, before, every = KEY_EVERY_MS } = {}) {
  try {
    return await control(command);
  } catch (e) {
    if (!lostAnswer(e)) throw e;
    if (checking) checking();
    if (safeAgain(command)) {
      try {
        return { ...(await control(command)), again: true };
      } catch (again) {
        const going = UNDER_WAY[command.command];
        if (going && again.status === 409 && going.test(String(again.message || ""))) return { reply: "ok", again: true };
        throw lostAnswer(again) ? lost(NO_ANSWER, again.status) : again;
      }
    }
    if (!before || !Array.isArray(before.keys) || !reread) throw lost(KEY_UNKNOWN);
    const had = new Set(before.keys.map((k) => k.key && k.key.key_id));
    let answered = false;
    for (let i = 0; i < KEY_TRIES; i++) {
      if (i > 0) await pause(every);
      const st = await reread();
      if (!st) continue;
      answered = true;
      const made = (st.keys || []).find((k) => k.key && !had.has(k.key.key_id));
      if (made) return { reply: "key", key: made.key, again: true };
    }
    throw lost(answered ? KEY_UNKNOWN : NO_ANSWER);
  }
}

// A refused control command, in words (a raw lowercase "log in
// first: open the link that validator run printed" on a service install).
// `reopen`: how to open the page signed in, in this system's words
// (pages.js reopenWords: a Mac app user was sent to a
// terminal by the 401 words).
export function controlError(e, reopen) {
  // The read-only strip's words ("read-only" left
  // readers asking what they had done differently).
  if (e && e.status === 401) return tr`This page can only show things. To change settings, ${reopen || "run validator open --print in a terminal on the validator, and open the link it prints."}`;
  if (e && e.status === 501) return tr`This version of the validator doesn't support ${String(e.message).replace(/^not yet: /, "")}.`;
  // A route the page sent wrongly is a page and a validator of two versions
  // (routes.rs 404, 405, 415, "not a control command"), never words for a
  // script ("send the command as application/json").
  if (e && ([404, 405, 415].includes(e.status) || /^not a control command\b/.test(String(e.message || "")))) return tr("This page and the validator don't match. Reload the page.");

  const m = String((e && e.message) || e || "").trim();
  return m ? m.charAt(0).toUpperCase() + m.slice(1) : tr("That didn't work.");
}

// ---------------------------------------------------------------- numbers

const NF = new Intl.NumberFormat("en-US");
export const fmt = (n) => (n === null || n === undefined ? "–" : NF.format(n));
// 0.764 → "76.4%"; everything rounds to one decimal, all of it to "100%".
export const pct = (x, d = 1) => (x === null || x === undefined || !isFinite(x) ? "–" : (x >= 0.9995 ? "100" : (x * 100).toFixed(d)) + "%");
// TDH short, for headers and cards (rc.9): 87.6M, 2.1B, 611K;
// the exact figure stays in the details.
export const tdhShort = (n) => (n === null || n === undefined ? "–" : n >= 1e9 ? `${(n / 1e9).toFixed(1)}B` : n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${Math.round(n / 1e3)}K` : NF.format(Math.round(n)));
export const ord = (n) => n + (n % 10 === 1 && n % 100 !== 11 ? "st" : n % 10 === 2 && n % 100 !== 12 ? "nd" : n % 10 === 3 && n % 100 !== 13 ? "rd" : "th");
// "1 account", "3 accounts": every count the page prints goes through this.
// Format labels, never the strings a wallet checks or a terminal accepts.
// Every validator agrees on the same UTC days, even on a device using a
// different calendar. Keep the existing English layout on English pages.
let formats;
function displayFormats() {
  const { locale } = language();
  if (locale.startsWith("en-")) return null;
  if (formats && formats.locale === locale) return formats;
  if (!Intl.DateTimeFormat.supportedLocalesOf([locale]).length) return null;
  const date = (options) => new Intl.DateTimeFormat(locale, { timeZone: "UTC", calendar: "gregory", ...options });
  const short = { weekday: "short", day: "numeric", month: "short" };
  formats = {
    locale,
    count: new Intl.NumberFormat(locale),
    plural: new Intl.PluralRules(locale),
    day: date(short),
    year: date({ ...short, year: "numeric" }),
    month: date({ month: "long", year: "numeric" }),
  };
  return formats;
}
export function plural(n, one, many) {
  const f = Number.isSafeInteger(n) && displayFormats();
  const singular = f ? f.plural.select(n) === "one" : n === 1;
  return `${f ? f.count.format(n) : fmt(n)} ${tr(singular ? one : many || one + "s")}`;
}

// A time the node or the chain sends, as Unix ms, or null for none. Zero,
// empty, or anything before 2020 is no time: a field left at 0 (the chain's
// delegation with no end has expiry 0, as has a role grant), or a version
// number. Never a date in 1970 (0.31.1: "Signed Thu 1 Jan, 00:00 UTC", and
// a Safe's delegation "until Thu 1 Jan 1970" beside others' "No end").
// `unit` "s" for Unix seconds. Asked where a node or chain field can be
// 0 or empty for none: the Signed step (chainauth.js), Auto-approve's end
// (wallet-words.js), a signing request's end (cosign.js, rules.js), the Tor
// speed report's time (torspeed.js) and the release list's deadline
// (pages.js). Not for a delegation's expiry, whose no end is exactly 0 and
// any other value a date, even before 2020 (identity.js expiryWords).
const TIME_FROM_MS = Date.UTC(2020, 0, 1);
export function timeMs(x, unit = "ms") {
  const n = typeof x === "number" ? x : typeof x === "bigint" ? Number(x) : typeof x === "string" && /^\d{1,20}$/.test(x) ? Number(x) : NaN;
  if (!Number.isFinite(n)) return null;
  const ms = unit === "s" ? n * 1000 : n;
  return ms >= TIME_FROM_MS ? ms : null;
}

// One line of a list or a table drawn from the node's answers: `make()`'s,
// or, where it can't be read (an amount that isn't one), `instead()`'s,
// which marks that line with UNREAD. The rest of the page still shows
// (0.30.0: one figure below zero took the whole Account page down). The
// error goes to the console, so a line marked here can still be traced.
export const UNREAD = "This line couldn't be read";
// lineOr, telling the console each error once, though the page draws the
// line again every few seconds (as awards.js readDay does).
const toldOnce = new Set();
export function lineOnce(make, instead) {
  try {
    return make();
  } catch (e) {
    const k = String(e && e.message ? e.message : e);
    if (!toldOnce.has(k)) {
      toldOnce.add(k);
      console.error(`${UNREAD}:`, e);
    }
    return instead();
  }
}
export function lineOr(make, instead) {
  try {
    return make();
  } catch (e) {
    console.error(`${UNREAD}:`, e);
    return instead();
  }
}

// ---------------------------------------------------------------- hashes and keys

export const hex = (x) => String(x || "").replace(/^0x/i, "").toLowerCase();
// 0x7a3f…c91e
export const short = (x, a = 4, b = 4) => { const t = hex(x); return t.length <= a + b ? "0x" + t : `0x${t.slice(0, a)}…${t.slice(-b)}`; };
// The key code (UI-SPEC call 3, node_api::hex::key_code): the last 8 hex
// digits of the 48-byte public key, lowercase, exactly as a wallet prints
// the end of keys[0].pubkey.
export const keyCode = (pubkey) => hex(pubkey).slice(-8);

// ---------------------------------------------------------------- what the chain runs
// Whether the chain's rules run every operation named, by the names GET
// id/ops lists (chain-tx schema.rs's registry): `ops` is that read's
// answer, undefined while it is asked and null where the node has no
// such route, and then nothing runs. The one test of it: no page reads a
// rule version number.
export const opListed = (ops, ...names) => !!(ops && Array.isArray(ops.ops)) && names.every((n) => ops.ops.some((o) => o && o.name === n));
// The same over the read app.js, identity.js and rules.js make (S.idv.ops).
export const opsOpen = (S, ...names) => opListed(S && S.idv ? S.idv.ops : undefined, ...names);
// The most wallets an identity holds: the chain's maxWalletsPerIdentity,
// which each rule set sets (4 to 16), as GET id/ops gives it for the rule
// set at the head's next slot. Null while it isn't read, where the read
// failed, or where the node doesn't give it: the page then states no
// number at all, never one of its own.
export const walletCap = (S) => {
  const o = S && S.idv ? S.idv.ops : null;
  const n = o && typeof o === "object" ? Number(o.maxWalletsPerIdentity) : NaN;
  return Number.isSafeInteger(n) && n > 0 ? n : null;
};
// Where a join or a merge stops: at that most, else at 16, the most any
// rule set allows (chain-tx rules.rs, 4 to 16), so an identity of 16 is
// full whatever the rule set. Without the node's most the page stops
// there but states no number.
export const MOST_ANY_RULES = 16;
export const walletStop = (S) => {
  const cap = walletCap(S);
  return cap != null ? cap : MOST_ANY_RULES;
};

// ---------------------------------------------------------------- time
//
// API times are protocol seconds: Unix seconds on mainnet, a faster clock
// on a devnet. Day N is named by the UTC date its votes are signed on.

export const DAY = 86400;
const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const tz = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch (_) { return "UTC"; } })();
export const timeZone = tz;
const tf = (z) => new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: z });
const T_HERE = tf(tz), T_UTC = tf("UTC");
// Every time on the page is in UTC unless Settings › Appearance › Show
// this computer's time is on (`[ui] local_time`, off by default; B134: a
// tester, "It can dox someone's geographical region/timezone if they
// screenshot the validator"). app.js sets it from the install's settings
// before each draw. Off, the page reads as on a UTC machine: one time, in
// UTC, and UTC's calendar for today and tomorrow.
let LOCAL = false;
export function setLocalTime(on) { LOCAL = !!on; }
export const localTimeShown = () => LOCAL;
// The install's choice, as the node's settings carry it: what config.toml
// holds now, else what the running node read.
export const localTimeOf = (setup) => { const s = setup && (setup.settings_saved || setup.settings); return !!(s && s.local_time); };
// The local offset can change between a signature and the time we read it.
// Pass the event instant; omitted defaults to now.
export const utcHere = (unix = Date.now() / 1000) => !LOCAL || new Date(unix * 1000).getTimezoneOffset() === 0;

// "Sat 14 Nov" (with the year: "Sat 14 Nov 2026"): the date of day n.
export function dayDate(n, year) {
  const d = new Date(n * DAY * 1000);
  const f = displayFormats();
  if (f && Number.isFinite(d.getTime())) return (year ? f.year : f.day).format(d);
  return `${tr(DOW[d.getUTCDay()])} ${d.getUTCDate()} ${tr(MON[d.getUTCMonth()])}${year ? " " + d.getUTCFullYear() : ""}`;
}
export function monthName(n) {
  const d = new Date(n * DAY * 1000);
  const f = displayFormats();
  if (f && Number.isFinite(d.getTime())) return f.month.format(d);
  return `${tr(MONTHS[d.getUTCMonth()])} ${d.getUTCFullYear()}`;
}
export const monthStart = (n) => { const d = new Date(n * DAY * 1000); return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000 / DAY); };
// "20:30" in this machine's time, or in UTC while the page shows UTC.
export const hhmm = (unix) => (utcHere(unix) ? T_UTC : T_HERE).format(new Date(unix * 1000));
export const hhmmUtc = (unix) => T_UTC.format(new Date(unix * 1000));
// Compact labels in the event list and the validator table.
export const shortTime = (unix) => `${hhmm(unix)}${utcHere(unix) ? " UTC" : ""}`;
// One rule for every time on the page: UTC, said once ("19:30 UTC"; B134).
// With Show this computer's time on (B42: "21:30 here" read as two
// and a half hours after the 19:00 UTC close): the holder's own time,
// called "your time", then UTC in brackets, with UTC's weekday where its
// date is another. A machine on UTC says UTC once. "here" is never a time
// zone. "20:30 your time (19:30 UTC)".
const utcPart = (unix) => `${Math.floor(unix / DAY) !== localDay(unix) ? `${tr(DOW[new Date(unix * 1000).getUTCDay()])} ` : ""}${hhmmUtc(unix)} UTC`;
export const here = (unix) => (utcHere(unix) ? `${hhmmUtc(unix)} UTC` : `${hhmm(unix)} your time (${utcPart(unix)})`);
// The same; kept for the callers that named the UTC form.
export const hereUtc = here;
// "16:05 your time (15:05 UTC)": the top bar, in B42's form like
// every other time.
export const clockText = (unix) => (utcHere(unix) ? tr`${hhmmUtc(unix)} UTC` : tr`${hhmm(unix)} your time (${hhmmUtc(unix)} UTC)`);
// This machine's calendar date as numbers, so the words are this file's
// own ("Sep", never "Sept").
const D_HERE = (() => { try { return new Intl.DateTimeFormat("en-US", { day: "numeric", month: "numeric", year: "numeric", timeZone: tz }); } catch (_) { return null; } })();
// The day number of this machine's own calendar date at `unix`: compared
// with a protocol day (named by its UTC date) it says whether that day is
// today, yesterday or tomorrow here.
export function localDay(unix) {
  if (!D_HERE || utcHere(unix)) return Math.floor(unix / DAY);
  const p = Object.fromEntries(D_HERE.formatToParts(new Date(unix * 1000)).map((x) => [x.type, x.value]));
  const y = Number(p.year), m = Number(p.month), d = Number(p.day);
  if (!y || !m || !d) return Math.floor(unix / DAY);
  return Math.floor(Date.UTC(y, m - 1, d) / 1000 / DAY);
}
// The date on this machine's own calendar at `unix` ("Mon 2 Nov"): the top
// bar's clock, so its date and its local time always agree (
// "Sun 18 Oct · 01:05 here" on Mon 19 Oct locally).
export const localDate = (unix) => dayDate(localDay(unix));
// One instant, said once: the local date and time, then UTC from the same
// instant. "Sun 1 Nov, 00:13 your time (Sat 23:13 UTC)": UTC carries its
// own weekday where its date is another ("(23:00 UTC)" fell
// on Saturday while the local date was Sunday).
export function whenFull(unix) {
  return `${localDate(unix)}, ${here(unix)}`;
}
// A time against another instant: "15:00 your time (20:00 UTC)", or "Wed
// 15:00 your time (20:00 UTC)" when it falls on another date here (New York: "20:00 to 15:00" read as a window that closes before
// it opens).
export function hereFrom(unix, ref) {
  if (localDay(unix) === localDay(ref)) return here(unix);
  const wd = tr(DOW[new Date(localDay(unix) * DAY * 1000).getUTCDay()]);
  return `${wd} ${here(unix)}`;
}
// A span of time, such as a signing window: "19:00 to Wed 14:00 your time
// (00:00 to 19:00 UTC)", each end with its weekday where its date is
// another (B42).
export function spanHere(a, b) {
  const wd = (d) => `${tr(DOW[new Date(d * DAY * 1000).getUTCDay()])} `;
  const lb = localDay(b) !== localDay(a) ? wd(localDay(b)) : "";
  const ub = Math.floor(b / DAY) !== Math.floor(a / DAY) ? wd(Math.floor(b / DAY)) : "";
  if (utcHere(a) && utcHere(b)) return `${hhmmUtc(a)} to ${ub}${hhmmUtc(b)} UTC`;
  return `${hhmm(a)} to ${lb}${hhmm(b)} your time (${hhmmUtc(a)} to ${ub}${hhmmUtc(b)} UTC)`;
}
// A day's signing time, 00:00 to 19:00 UTC, in B42's form: "01:00 to
// 20:00 your time (00:00 to 19:00 UTC)" ("the whole
// window", what window?).
export const signingHours = (day) => spanHere(day * DAY, day * DAY + 19 * 3600);
// An account's part of a day, one phrase on every page (
// "of the day's TDH" on Today and "of the TDH that voted the day before"
// on Network, for one number). The fixed wording stays where it defines
// Strong and Majority.
export const COUNTED_TODAY = "of the TDH counted today";
// The page of plain bridges: the site's own form calls them "none" and
// sends transport=vanilla (checked on bridges.torproject.org, 2026-11-02).
// They work with any release; from rc.8 obfs4 lines do too, through the
// lyrebird every release ships (node-net hosts.rs). Written out, never a
// link: the page links off this machine only for DB-IP's credit and the
// feedback section (assets.rs). For Settings, Today and Welcome alike
// (every reader read "none" as no bridge).
export const BRIDGES_AT = "bridges.torproject.org/bridges?transport=vanilla";
// What a page shows of it: the site's name (
// "transport=vanilla" read as an ice cream, beside "plain bridges"). Copy
// gives BRIDGES_AT whole.
export const BRIDGES_SHOWN = "bridges.torproject.org";

// B139: what is wrong with a bridge line, by its shape as Tor reads one
// (p2p tor/lines.rs), so Settings can say it as the holder types or
// pastes; the node checks each line again with Tor's own parser at save.
// rc.7 took BRIDGES_AT itself as a line, and the validator then stopped at
// every start. null: it looks like a line; else { why: "web" | "transport"
// | "unreadable", transport }.
export const BRIDGE_TRANSPORTS = ["obfs4", "webtunnel", "snowflake"];
export function bridgeLineProblem(line) {
  let w = String(line || "").trim().split(/\s+/).filter(Boolean);
  if (w.length && /^bridge$/i.test(w[0])) w = w.slice(1);
  const first = w[0] || "";
  if (!first) return null;
  // A scheme, a path or query, or a site's name with no port.
  if (/^(https?:|www\.)/i.test(first) || /[/?#]/.test(first) || (first.includes(".") && !first.includes(":") && !/^\d{1,3}(\.\d{1,3}){3}$/.test(first))) return { why: "web" };
  const ip = (x) => /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:.]+\]):\d{1,5}$/.test(x || "");
  let at = 1;
  let transport = null;
  if (!ip(first)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(first) || !/^\S+:\d{1,5}$/.test(w[1] || "")) return { why: "unreadable" };
    transport = first;
    at = 2;
  }
  const rest = w.slice(at);
  const ids = rest.filter((x) => !x.includes("="));
  const params = rest.filter((x) => x.includes("="));
  // A fingerprint (40 hex digits) and the transport's key=value words after it.
  if (!ids.some((x) => /^\$?[0-9a-fA-F]{40}$/.test(x)) || ids.some((x) => !/^\$?[0-9a-fA-F]{40}$/.test(x) && !/^[A-Za-z0-9+/]{43}=?$/.test(x))) return { why: "unreadable" };
  if (params.length && (!transport || rest.findIndex((x) => x.includes("=")) < ids.length)) return { why: "unreadable" };
  // Last, as the node checks it: a line Tor reads, of a transport this
  // validator doesn't carry.
  if (transport && !BRIDGE_TRANSPORTS.includes(transport)) return { why: "transport", transport };
  return null;
}
// The first problem of the box's lines in words, the node's own
// (node api.rs bridge_refusal); null when none. `typing`: the last line may
// be half typed, so only a web address or a transport is said of it.
export function bridgeCheck(text, typing) {
  const lines = String(text || "").split(/\n/).map((x) => x.trim()).filter(Boolean);
  const ends = /\n\s*$/.test(String(text || ""));
  for (let i = 0; i < lines.length; i++) {
    const p = bridgeLineProblem(lines[i]);
    if (!p || (typing && !ends && i === lines.length - 1 && p.why === "unreadable")) continue;
    const one = lines.length === 1;
    if (p.why === "web") return `${one ? "That's" : `Line ${i + 1} is`} the address of the page that gives bridge lines, not a line itself. Open it in a browser and copy the lines it shows.`;
    const it = one ? "This line" : `Line ${i + 1}`;
    if (p.why === "transport") return `${it} needs ${p.transport}, which this validator doesn't have. It takes plain, obfs4, WebTunnel and Snowflake bridges.`;
    return `${it} isn't a bridge line Tor can read. A bridge line has an address with its port, such as 192.0.2.10:443, and a fingerprint of 40 letters and digits.`;
  }
  return null;
}

// A day as the CLI takes and names it: "2026-11-14" (validator
// common.rs date_of and parse_day: "why 20771 on day
// 14?").
export const isoDate = (day) => new Date(day * DAY * 1000).toISOString().slice(0, 10);

// A date that never breaks across lines ("Sun 1 Nov" joined by no-break
// spaces): eyebrows and the founding line ("Sun / 1 Nov."
// at 390).
export const nb = (t) => String(t).replace(/ /g, " ");
// "Mon 2 Nov, 01:15 your time (00:15 UTC)": a date and a time of one
// instant, the date local (New York: "Tue 20 Oct, about 20:15"
// was Monday evening).
export const whenHere = whenFull;
// Protocol day n (named by its UTC date) against this machine's calendar
// now: "today", "yesterday", "tomorrow", else its date.
export function relDay(n, nowUnix) {
  const t = localDay(nowUnix);
  return n === t ? "today" : n === t - 1 ? "yesterday" : n === t + 1 ? "tomorrow" : dayDate(n);
}
// An instant against this machine's calendar now: "today", "tomorrow", or
// its local date ("Tue 3 Nov").
export function relAt(unix, nowUnix) {
  const dd = localDay(unix) - localDay(nowUnix);
  return dd === 0 ? "today" : dd === 1 ? "tomorrow" : localDate(unix);
}
// The local hour at `unix`, 0 to 23.
export function localHour(unix) {
  const t = hhmm(unix);
  return Number(t.slice(0, 2)) || 0;
}
// How long ago an instant was, for "checked 4 minutes ago": "just now",
// minutes, hours up to a day, then its local date and time ("on Sat 14
// Nov, 18:31 here").
export function ago(unix, nowUnix) {
  const d = Math.max(0, nowUnix - unix);
  if (d < 60) return "just now";
  if (d < 3600) { const m = Math.floor(d / 60); return m === 1 ? "a minute ago" : `${m} minutes ago`; }
  if (d < 86400) { const hr = Math.floor(d / 3600); return hr === 1 ? "an hour ago" : `${hr} hours ago`; }
  return `on ${whenHere(unix)}`;
}
// "today", "tomorrow" or "Tue 3 Nov": day n as seen from `today`.
export const dayRel = (n, today) => (n === today ? "today" : n === today + 1 ? "tomorrow" : dayDate(n));

// ---------------------------------------------------------------- the Help pages (rc.18)
// Help is a home at /help and one page per group of questions at
// /help/<group> (explain.js), each question a section. Every screen links
// its "How?" to the right page and section through howBox, so a screen can
// say two lines in place and send the curious to the answer.
export const HELP = [
  ["start", "Getting started"],
  ["day", "Daily TDH"],
  ["chain", "The 6529 chain"],
  ["awards", "Awards and sending"],
  ["keys", "Keys and wallets"],
  ["privacy", "Privacy and network"],
  ["problems", "Problems and alerts"],
  ["glossary", "Glossary"],
];
// The pages and sections of the Help before rc.18, which screens and
// bookmarks still name: where each answer is now. A page that is gone sends
// its sections it doesn't list here to its own entry.
export const HELP_MOVED = {
  "ethereum#": ["day", "until"],
  ethereum: ["day", "ethereum"],
  certificate: ["day", "agreed"],
  roles: ["start", "signing"],
  history: ["start", "first"],
  proofs: ["day", "ethereum"],
  // the certificate's "What a certificate proves": the glossary's word
  "proofs#": ["glossary", "certificate"],
  "day#twice": ["day", "signing"],
  "day#finality": ["day", "signing"],
  "day#sending": ["day", "signing"],
  "day#close": ["day", "signing"],
  "day#compare": ["day", "signing"],
  "day#sigring": ["day", "result"],
  "day#net": ["day", "result"],
  "certificate#check": ["glossary", "certificate"],
  "certificate#limits": ["day", "result"],
  // the day's picture and its name: the glossary's TDH result
  "certificate#final": ["glossary", "tdh-result"],
  "certificate#stopk": ["keys", "fault"],
  "keys#shares": ["keys", "more"],
  "keys#rules": ["keys", "more"],
  "keys#files": ["keys", "key"],
  // the getting-ready list's "connects to other validators"
  "roles#": ["start", "first"],
  "roles#signer": ["start", "signing"],
  "roles#watcher": ["start", "signing"],
  "roles#named": ["start", "signing"],
  "roles#sentry": ["privacy", "sentries"],
  "roles#bootstrap": ["privacy", "bootstrap"],
  "roles#modes": ["privacy", "home"],
  "awards#offline": ["start", "off"],
  "privacy#stays": ["privacy", "public"],
  "privacy#location": ["privacy", "public"],
  "privacy#never": ["privacy", "updates"],
};
// [page, section] for a link that names `topic` and `section`, old names
// included.
export function helpPlace(topic, section) {
  const moved = HELP_MOVED[`${topic}#${section || ""}`] || (!HELP.some((x) => x[0] === topic) && HELP_MOVED[topic]);
  return moved || [topic, section || null];
}
export const helpTitle = (topic) => tr((HELP.find((x) => x[0] === helpPlace(topic)[0]) || [null, "Help"])[1]);
// Each question's words by its page and section ("chain#list"), which
// explain.js gives when it loads: a How? names the question it answers.
const HELP_Q = new Map();
export const setHelpQuestions = (list) => { for (const [g, id, q] of list) HELP_Q.set(`${g}#${id}`, q); };
export const helpWords = (topic, section) => { const [t, sec] = helpPlace(topic, section); return sec && HELP_Q.has(`${t}#${sec}`) ? tr(HELP_Q.get(`${t}#${sec}`)) : helpTitle(t); };
export const helpHref = (topic, section) => {
  const [t, sec] = helpPlace(topic, section);
  return `/help/${t}${sec ? "#" + sec : ""}`;
};
// A link into the Help pages from another screen: only the link, the
// screen's own words stay its own.
export const helpLink = (topic, section, words = "How?") => h("a.howmore", { href: helpHref(topic, section), "data-nav": "" }, words, " ", icon("arrow", "gi"));
// A "How?" that opens in place: one or two lines, then a link to the page
// and section that tells the rest.
export function howBox(text, topic, section, summary = tr("How?")) {
  // A key, so a How? the holder opened stays open when the page redraws
  // with the node's next answer (app.js draw keeps details[data-key]); lean
  // screens put their explanations here, and a downloading page redraws
  // every few seconds.
  const key = `how:${topic || ""}:${section || ""}:${summary}:${String(text).slice(0, 32)}`;
  const more = topic ? h("a.howmore", { href: helpHref(topic, section), "data-nav": "" }, helpWords(topic, section), " ", icon("arrow", "gi")) : null;
  // A few short lines as a list, its link under them (2 Dec: a
  // paragraph of advice read as a wall of text).
  if (Array.isArray(text)) return h("details.how", { "data-key": key }, h("summary", summary), h("div.small.dim", h("ul.howlist", text.map((t) => h("li", t))), more ? h("p.mt4", more) : null));
  return h("details.how", { "data-key": key }, h("summary", summary), h("p.small.dim", text, more ? [" ", more] : null));
}

// ---------------------------------------------------------------- lean screens (docs/ui-words.md)
// The action slot of a screen where the holder has nothing to do: said in
// three words, never left for the holder to work out (2026-11-02:
// "language is totally baffling"; readers asked "what do I do?" on every
// calm state). `next` may add when the next thing happens, in one sentence.
// The 6529 Validator app's own words from this page (rc.8; crates/app
// main.rs may_say, the page's three: "show-log", "report-problem" and
// "quit", B137). Only
// in its window, which signs in as the app (session.app) and gives the
// page window.ipc.
export const appTalks = (S) => !!(S && S.session && S.session.app) && typeof window !== "undefined" && !!window.ipc && typeof window.ipc.postMessage === "function";
export function tellApp(word) {
  try { window.ipc.postMessage(word); } catch (_) { /* the window is closing */ }
}

// ≡'s list under the top bar's button (app.js topbar; 9 Nov: a
// short list, one item a line, in place of a full-width grid of twelve
// mixed items). `pages` are the tabs, or setup's steps, which show only
// where the bar folds (app.css .fold): first, the current one marked, then
// a line. Then the actions (nav.js), and in the app's window (`app`) Quit
// after a line of its own; a browser keeps the validator's own pages, since
// only the app's window can ask the app. `clock` and `release` head the
// list where the bar has no room for them. A disclosure (its button says
// whether it is open), not an ARIA menu. `close` closes it, before any
// press does what it says.
export function navMenu({ on, setup = false, pages, app, open, close, clock = null, release = null }) {
  const say = (word) => () => { close(); tellApp(word); };
  const item = (a) => {
    if (a.app) return h("button.menuitem", { type: "button", onclick: say(a.app) }, tr(a.label));
    const here = on === a.key;
    // How TDH is computed is a page of its own (tdh.html), loaded whole.
    return h("a", { href: a.page, "data-nav": a.key === "tdh" ? null : "", class: here ? "on" : null, "aria-current": here ? "page" : null }, tr(a.label));
  };
  // A press on a page closes the list, the page it is on included.
  return h("div", { class: `menu${open ? " open" : ""}`, id: "topmenu", onclick: (ev) => { if (ev.target.closest && ev.target.closest("a")) close(); } },
    clock ? h("div.menuclock", clock) : null,
    release ? h("div.menuver", release) : null,
    // a line under them, where either shows (app.css)
    clock || release ? h("hr.menusep.headsep") : null,
    h("nav.menupages", { "aria-label": setup ? tr("Setup") : tr("Screens") }, pages),
    h("hr.menusep.pagesep"),
    ACTIONS.filter((a) => a.page || app).map(item),
    app ? [h("hr.menusep"), h("button.menuitem", { type: "button", onclick: say(QUIT.app), title: tr(QUIT_TITLE) }, tr(QUIT.label))] : null);
}
// rc.10: the app's window says how each of the page's saves ended. Its
// download handlers call window.appSaved(ok, name, url), name the file's
// name as saved ("grant (2).json") and url the save's own blob: address;
// an app that does marks it with window.validatorApp.saves (crates/app
// window.rs SAYS_SAVES_SCRIPT). With an older app the page says Saved as it
// starts the save, as before. A Mac asks once before the app may write to
// Downloads, so the end can come long after the press, or never come if
// nobody answers: each answer goes to the save its address names (rc.11,
// crates/app sm/saves.rs), so one that never comes takes nothing from the
// next. An rc.10 app gives no address: its answers go in order.
export const appSaysSaves = (S) => !!(S && S.session && S.session.app) && typeof window !== "undefined" && !!(window.validatorApp && window.validatorApp.saves);
const savesWaiting = [];
// `done(ok, name)` runs when the app says how the save of `url` (the blob:
// address just saved) ended.
export function whenAppSaved(done, url) {
  savesWaiting.push({ done, url });
  window.appSaved = (ok, name, from) => {
    const i = typeof from === "string" ? savesWaiting.findIndex((w) => w.url === from) : 0;
    if (i < 0) {
      // A save this page doesn't wait for (a press before it loaded), or an
      // address the web view gave in another form: said, for a report.
      console.warn("the app answered a save this page doesn't wait for:", from);
      tellApp(`page-error\nsaves: an answer for ${from} matched no save`);
      return;
    }
    const w = savesWaiting.splice(i, 1)[0];
    if (w) w.done(!!ok, typeof name === "string" && name ? name : null);
  };
}
export const nothingToDo = (next, cls = "") => h(`p.nothing${cls}`, icon("checkc", "g"), h("span", next ? tr`Nothing to do. ${next}` : tr("Nothing to do.")));

// ---------------------------------------------------------------- storage (per-viewer conveniences only)

export function store(key, value) {
  try {
    if (value === undefined) return window.localStorage.getItem(key);
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, String(value));
  } catch (_) { /* private mode or blocked storage: the default stands */ }
  return null;
}

// ---------------------------------------------------------------- key names (rc.20)
// The names Keys' Rename gives keys, kept by the validator (the session's
// key_names, node-ui memory.rs): the app's window runs this page in a
// private webview, so names kept in its storage were gone when it closed.
// A name this browser kept before is read until a signed-in page imports
// it (importKeyNames).
const KEYNAME = "validator.keyname.";
const own = (o, k) => !!o && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
export function keyNameOf(S, pubkey) {
  if (!pubkey) return null;
  const code = keyCode(pubkey);
  const kept = S && S.session && S.session.key_names;
  if (own(kept, code)) return kept[code] || null;
  return store(KEYNAME + code) || null;
}
// Names a key on the validator, or forgets its name (a blank one). Throws
// as postJson does: a page that isn't signed in gets 401 or 403.
export async function saveKeyName(S, pubkey, name) {
  const code = keyCode(pubkey);
  const r = await postJson("/api/v1/ui", { key_name: { code, name: name && name.trim() ? name.trim() : null } });
  if (S.session && r && r.key_names) S.session.key_names = r.key_names;
  store(KEYNAME + code, null);
  return r;
}
// This browser's names from before, as [code, name].
function localKeyNames() {
  const out = [];
  try {
    const ls = window.localStorage;
    for (let i = 0; i < ls.length; i++) {
      const k = ls.key(i);
      if (k && k.startsWith(KEYNAME)) out.push([k.slice(KEYNAME.length), ls.getItem(k)]);
    }
  } catch (_) { /* no storage: nothing to import */ }
  return out;
}
// Once a page is signed in, this browser's names go to the validator, then
// leave this browser. A name the validator already has wins; one it
// refuses is dropped; one it couldn't take now (signed out, not
// answering) stays for the next time. The number sent.
export async function importKeyNames(S, post = postJson) {
  const kept = S && S.session && S.session.admin && S.session.mode === "node" ? S.session.key_names : null;
  if (!kept || typeof kept !== "object") return 0;
  let n = 0;
  for (const [code, name] of localKeyNames()) {
    if (!/^[0-9a-f]{8}$/.test(code)) continue;
    const t = String(name || "").trim().slice(0, 40);
    if (own(S.session.key_names, code) || !t) { store(KEYNAME + code, null); continue; }
    try {
      const r = await post("/api/v1/ui", { key_name: { code, name: t } });
      if (r && r.key_names) S.session.key_names = r.key_names;
      store(KEYNAME + code, null);
      n++;
    } catch (e) {
      if (e && e.status === 400) store(KEYNAME + code, null);
    }
  }
  return n;
}

// ---------------------------------------------------------------- an update under an open page (rc.20)
// The page's files are from one build (its <html data-build>, node-ui
// assets.rs page_build) and the session names the build the validator now
// serves. A page left open across an update reloads once, to the new
// release's page; where that would lose something the holder is doing, or
// where it already reloaded for that build and still differs, it asks
// with one line and a Reload button instead, so it can never loop.
// mine: the page's build; served: the session's; o: {busy, tried (the
// build it last reloaded for), canNote (this tab can note that it did),
// recent (it reloaded by itself within the last minute)}. "reload", "ask"
// or null.
export function staleStep(mine, served, o = {}) {
  if (!mine || !served || mine === served) return null;
  if (o.busy || o.tried === served || !o.canNote || o.recent) return "ask";
  return "reload";
}
// This tab's own notes, kept across a reload and gone with the tab
// (sessionStorage): null where it can't keep them.
export function tabNote(key, value) {
  try {
    const ss = window.sessionStorage;
    if (!ss) return null;
    if (value === undefined) return ss.getItem(key);
    if (value === null) ss.removeItem(key);
    else ss.setItem(key, String(value));
    return value === null ? null : String(value);
  } catch (_) { return null; }
}

// ---------------------------------------------------------------- small parts

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (_) { return false; }
}

// A button or a link that looks like one. o: {href, on, cls, icon, arrow,
// disabled, danger}. Object icons go before the label, arrows after.
export function btn(label, o = {}) {
  const cls = `btn ${o.cls || "btn-primary"}`;
  const kids = [o.icon ? icon(o.icon, "") : null, h("span", label), o.arrow ? icon("arrow", "") : null];
  if (o.href) return h("a", { class: cls, href: o.href, id: o.id, "data-nav": o.external ? null : "", onclick: o.on, download: o.download }, kids);
  return h("button", { class: cls, type: "button", id: o.id, onclick: o.on, disabled: !!o.disabled, "aria-busy": o.busy ? "true" : null }, kids);
}

// A command to type: one line that scrolls sideways rather than wrapping
// mid-flag, with Copy beside it ("--" at the end of one
// line, "network devnet" on the next, and nothing to copy it with).
// A command breaks only between its words, a flag kept with its value
// ("certificate-20758.ce -" then "-full" on the next line,
// "--" then "account" in Help): each word is a no-wrap run, so a line
// breaks at a space or not at all.
export function cmdWords(c) {
  const t = String(c).split(" ").filter((x) => x !== "");
  const out = [];
  for (let i = 0; i < t.length; i++) {
    if (/^--?[a-z]/i.test(t[i]) && t[i + 1] !== undefined && !/^--?[a-z]/i.test(t[i + 1])) { out.push(`${t[i]} ${t[i + 1]}`); i++; } else out.push(t[i]);
  }
  return out;
}
// A path as a shell reads it: quoted when it holds a space or a quote.
export const shellWord = (p) => (/^[\w\-.\/\\:~@+=,]+$/.test(String(p)) ? String(p) : `"${String(p).replace(/"/g, '\\"')}"`);
export const cmd = (c) => {
  const parts = [];
  // A word too long for a phone's box may break (an
  // address or a data folder clipped at the box's edge).
  // A flag with its value keeps the flag whole (rc.18: "--grants"
  // broke into "-" and "-grants").
  cmdWords(c).forEach((w, i) => {
    if (i) parts.push(" ");
    const f = w.length > 24 ? /^(--?[a-z][\w-]*) (.+)$/i.exec(w) : null;
    parts.push(h(w.length > 24 ? "span.cw.long" : "span.cw", f ? [h("span.flag", f[1]), " ", f[2]] : w));
  });
  return h("code.cmd", { "data-cmd": String(c) }, parts);
};
export function copyBtn(text, what = "the command") {
  return h("button.copy.cmdcopy", { type: "button", "aria-label": tr`Copy ${what}`, onclick: async (e) => {
    const b = e.currentTarget;
    const ok = await copyText(text);
    b.lastChild.textContent = ok ? tr("Copied") : tr("Select and copy");
  } }, icon("copy", ""), h("span", tr("Copy")));
}
export const cmdline = (lead, c) => h("div.cmdline", lead ? h("span.lead", lead) : null,
  (Array.isArray(c) ? c : [c]).map((x) => h("div.cmdrow", cmd(x), copyBtn(x))));

// A switch (role="switch"): the row is the target. o: {on, onchange,
// readonly, title, sub}.
export function toggle(o) {
  // The whole row is the switch: one control, its name the title.
  const sw = h("span", { class: `sw${o.on ? " on" : ""}`, "aria-hidden": "true" });
  const row = h("button", { class: `toggle${o.readonly ? " ro" : ""}${o.cls ? " " + o.cls : ""}`, type: "button", role: "switch", "aria-checked": o.on ? "true" : "false", "aria-disabled": o.readonly ? "true" : null },
    sw, h("div", h("b", o.title), o.sub ? h("span", rich(o.sub)) : null));
  row.addEventListener("click", () => {
    if (o.readonly) return;
    const on = row.getAttribute("aria-checked") !== "true";
    sw.classList.toggle("on", on);
    row.setAttribute("aria-checked", on ? "true" : "false");
    if (o.onchange) o.onchange(on);
  });
  return row;
}

// A bare switch for a settings row.
export function switchEl(on, onchange, readonly, label) {
  const b = h("button", { class: `sw${on ? " on" : ""}`, type: "button", role: "switch", "aria-checked": on ? "true" : "false", "aria-label": label, "aria-disabled": readonly ? "true" : null });
  b.addEventListener("click", (e) => {
    e.stopPropagation();
    if (readonly) return;
    const v = b.getAttribute("aria-checked") !== "true";
    b.classList.toggle("on", v);
    b.setAttribute("aria-checked", v ? "true" : "false");
    onchange(v);
  });
  return b;
}

// ---------------------------------------------------------------- focus across a redraw (UI-01)
// A redraw builds every element again, so the control a keyboard holder is
// on is replaced, and most controls have no id. focusMark() names the
// focused one by what it is: its id, else its kind (tag, role, type, link),
// its name (label or words), the nearest id or fold around it, and its place
// among the controls of that kind there. focusFind() finds its replacement:
// by id, then kind and name, then kind alone at the same place (a button
// whose words changed, "Pause signing" to "Resume signing"). A text field
// keeps its caret or selection.
const FOCUSABLE = /^(A|BUTTON|INPUT|SELECT|TEXTAREA|SUMMARY)$/;
const isControl = (el) => el instanceof Element && (FOCUSABLE.test(el.tagName) || el.hasAttribute("tabindex"));
const within = (el, root) => { for (let x = el; x; x = x.parentNode) if (x === root) return true; return false; };
const kindOf = (el) => [el.tagName, el.getAttribute("role") || "", el.getAttribute("type") || "", el.getAttribute("href") || ""].join("|");
const nameOf = (el) => (el.getAttribute("aria-label") || el.getAttribute("name") || el.getAttribute("placeholder") || el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 80);
function scopeOf(el, root) {
  for (let x = el.parentNode; x && x !== root; x = x.parentNode) {
    if (!(x instanceof Element)) continue;
    if (x.id) return { id: x.id };
    if (x.dataset && x.dataset.key) return { key: x.dataset.key };
  }
  return null;
}
function walk(n, f, out = []) {
  for (const c of n.children || []) { if (f(c)) out.push(c); walk(c, f, out); }
  return out;
}
export function focusMark(el, root) {
  if (!el || !root || el === root || !(el instanceof Element) || !within(el, root)) return null;
  const sel = /^(INPUT|TEXTAREA)$/.test(el.tagName) ? { s: el.selectionStart, e: el.selectionEnd } : {};
  if (el.id) return { id: el.id, ...sel };
  const scope = scopeOf(el, root);
  const base = scope ? walk(root, (x) => (scope.id ? x.id === scope.id : x.dataset && x.dataset.key === scope.key))[0] : root;
  const kind = kindOf(el), name = nameOf(el);
  const same = walk(base, (x) => isControl(x) && kindOf(x) === kind);
  const named = same.filter((x) => nameOf(x) === name);
  return { scope, kind, name, at: named.indexOf(el), atKind: same.indexOf(el), ...sel };
}
export function focusFind(root, m) {
  if (!m || !root) return null;
  if (m.id) return walk(root, (x) => x.id === m.id)[0] || null;
  const base = m.scope ? walk(root, (x) => (m.scope.id ? x.id === m.scope.id : x.dataset && x.dataset.key === m.scope.key))[0] : root;
  if (!base) return null;
  const same = walk(base, (x) => isControl(x) && kindOf(x) === m.kind);
  const named = same.filter((x) => nameOf(x) === m.name);
  const pick = (list, i) => (list.length ? list[Math.max(0, Math.min(i, list.length - 1))] : null);
  return pick(named, m.at) || pick(same, m.atKind) || null;
}
// ---------------------------------------------------------------- what the holder opened or typed, across a redraw (B142)
// Testers, Windows and Mac: "When I click on "The Detail" for more
// information, it only shows it for a few seconds and then disappears. In
// fact, this is the case with all sections where there is an arrow that
// opens additional text." Each answer from the node redraws the page, and
// a fold without a data-key came back closed. holdState() notes, before a
// redraw, the state of every fold the holder opened or closed (by its
// data-key or id, else its summary's words and its place among folds of
// those words), the words in every text field the holder typed in (app.js
// marks it data-typed) with its scroll, and the scroll of any part with an
// id or a key; its restore() puts them back on the new page.
const isOpen = (d) => (typeof d.open === "boolean" ? d.open : d.hasAttribute("open"));
export function setOpen(d, on) {
  d.open = !!on;
  if (on) d.setAttribute("open", ""); else d.removeAttribute("open");
}
const words = (el) => (el ? String(el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 80) : "");
function foldKeys(root) {
  const seen = new Map();
  return walk(root, (x) => x.tagName === "DETAILS").map((d) => {
    if (d.dataset && d.dataset.key) return [`k:${d.dataset.key}`, d];
    if (d.id) return [`#${d.id}`, d];
    // children is an HTMLCollection in a browser: no .find of its own.
    const s = words(Array.prototype.find.call(d.children || [], (c) => c.tagName === "SUMMARY"));
    const n = seen.get(s) || 0;
    seen.set(s, n + 1);
    return [`s:${s}#${n}`, d];
  });
}
function fieldKeys(root) {
  const seen = new Map();
  return walk(root, (x) => x.tagName === "TEXTAREA" || (x.tagName === "INPUT" && !/^(checkbox|radio|button|submit|hidden)$/i.test(x.getAttribute("type") || ""))).map((f) => {
    if (f.id) return [`#${f.id}`, f];
    const s = `${f.tagName}|${f.getAttribute("aria-label") || f.getAttribute("name") || f.getAttribute("placeholder") || ""}`;
    const n = seen.get(s) || 0;
    seen.set(s, n + 1);
    return [`${s}#${n}`, f];
  });
}
const scrollKey = (x) => (x.id ? `#${x.id}` : x.dataset && x.dataset.key ? `k:${x.dataset.key}` : null);
// Each fold and field as it was drawn (app.js, after every draw), so
// holdState keeps only what the holder changed: a page that opens a fold
// itself (a link to #detail), or puts new words in a field (a list saved,
// a form sent), still can.
export function markDrawn(root) {
  for (const d of walk(root, (x) => x.tagName === "DETAILS")) d.dataset.drawn = isOpen(d) ? "1" : "0";
  for (const [, f] of fieldKeys(root)) if (f.dataset.drawnValue == null) f.dataset.drawnValue = String(f.value == null ? "" : f.value);
}
const heldFold = (d) => d.dataset.held === "1" || (d.dataset.drawn != null && isOpen(d) !== (d.dataset.drawn === "1"));
export function holdState(root) {
  const folds = new Map(foldKeys(root).filter(([, d]) => heldFold(d)).map(([k, d]) => [k, isOpen(d)]));
  const typed = new Map(fieldKeys(root).filter(([, f]) => f.dataset && f.dataset.typed).map(([k, f]) => [k, { value: f.value, top: f.scrollTop || 0, drawn: f.dataset.drawnValue }]));
  const scrolled = new Map(walk(root, (x) => !!scrollKey(x) && ((x.scrollTop || 0) > 0 || (x.scrollLeft || 0) > 0)).map((x) => [scrollKey(x), [x.scrollTop || 0, x.scrollLeft || 0]]));
  return {
    folds,
    restore(next) {
      for (const [k, d] of foldKeys(next)) {
        if (!folds.has(k)) continue;
        if (folds.get(k) !== isOpen(d)) setOpen(d, folds.get(k));
        d.dataset.held = "1";
      }
      for (const [k, f] of fieldKeys(next)) {
        // What the page puts in it this time, before any typed words.
        const built = String(f.value == null ? "" : f.value);
        f.dataset.drawnValue = built;
        const t = typed.get(k);
        // The page put other words there since (a draft it keeps, a list
        // saved, a form sent): the page's words.
        if (!t || (t.drawn != null && built !== t.drawn)) continue;
        if (f.value !== t.value) f.value = t.value;
        f.dataset.typed = "1";
        if (t.top) f.scrollTop = t.top;
      }
      for (const x of walk(next, (y) => scrolled.has(scrollKey(y) || ""))) {
        const [top, left] = scrolled.get(scrollKey(x));
        x.scrollTop = top;
        x.scrollLeft = left;
      }
    },
  };
}

// ---------------------------------------------------------------- the phone's tab bar
// 14 Nov 2026: Today, Chain, Account and Network, each with its
// glyph, and More, which opens the other tabs (Identity, Transactions,
// Keys, History, Settings) in
// a list above the bar, after its button in the page's order; opening it
// puts the focus on its first item. More is marked while one of them is
// the page. `dot()` makes Settings' update dot, on Settings and on More.
// `toggled(open)` keeps the state across redraws (app.js).
export const TAB_ICONS = { home: "shield", chain: "chain", account: "coins", wallet: "wallet", identity: "person", transactions: "swap", network: "globe", keys: "key", history: "history", settings: "gear" };
export const PHONE_TABS = ["home", "chain", "account", "network"];
export function phoneTabs({ tabs, here, open = false, dot = null, toggled = () => {} }) {
  const link = (t) => h("a", { href: t.route, "data-nav": "", class: here === t.key ? "on" : null, "aria-current": here === t.key ? "page" : null }, icon(TAB_ICONS[t.key], ""), h("span", tr(t.label)),
    t.key === "settings" && dot ? dot() : null);
  const more = tabs.filter((t) => !PHONE_TABS.includes(t.key));
  const moreOn = more.some((t) => t.key === here);
  const sheet = h("nav", { class: `tabsheet${open ? " open" : ""}`, id: "tabsheet", "aria-label": tr("More screens") }, more.map(link));
  const press = (ev) => {
    const now = !sheet.classList.contains("open");
    sheet.classList.toggle("open", now);
    ev.currentTarget.setAttribute("aria-expanded", now ? "true" : "false");
    toggled(now);
    const first = now ? sheet.querySelector("a") : null;
    if (first && first.focus) first.focus();
  };
  return h("nav.tabbar", { "aria-label": tr("Screens") }, tabs.filter((t) => PHONE_TABS.includes(t.key)).map(link),
    h("div.tabmorewrap", h("button", { type: "button", class: `tabmore${moreOn ? " on" : ""}`, "aria-expanded": open ? "true" : "false", "aria-controls": "tabsheet", onclick: press },
      icon("more", ""), h("span", tr("More")), dot ? dot() : null), sheet));
}

// ---------------------------------------------------------------- Back (B146)
// A tester in the app's window, which has no browser bar: "I'm finding it
// hard to navigate the software without the button". Every page that isn't
// one of the top tabs (Today, Chain, Account, Wallet, Identity, Transactions,
// Network, Keys, History, Settings; the Certificate's own day, a tab until 14 Nov, and Account's
// old address /awards) starts with "Back": to the page the holder
// came from on this page (app.js go keeps it in the history entry), else
// the page above it. None during setup and on the grant page, which have
// their own steps.
const TABS = ["/", "/chain", "/account", "/wallet", "/identity", "/transactions", "/network", "/keys", "/history", "/alerts", "/settings", "/certificate", "/awards"];
export function backParent(path) {
  const p = String(path || "/");
  if (TABS.includes(p) || /^\/(setup|grant)(\/|$)/.test(p)) return null;
  if (/^\/help\/./.test(p)) return "/help";
  if (/^\/keys\/./.test(p)) return "/keys";
  // a change to the identity, and its own page, under Identity (rc.27)
  if (/^\/identity\/./.test(p)) return "/identity";
  // the 6529 wallet's pages under Wallet (rule version 9)
  if (/^\/wallet\/./.test(p)) return "/wallet";
  // a day's blocks and the network's awards under Chain; Send, Waves and
  // the Transactions page's own screens under Transactions (29 Nov; Send at
  // its old address too), a transfer under Account
  if (/^\/chain\/./.test(p)) return "/chain";
  if (/^\/awards\/network(\/|$)/.test(p)) return "/chain";
  if (p === "/awards/send" || p === "/waves" || /^\/transactions\/./.test(p)) return "/transactions";
  // one due result's own address, under Waves
  if (/^\/waves\/./.test(p)) return "/waves";
  // an action on an asset back to its page, an asset's page to Assets,
  // where it was opened; the other asset screens under Transactions (rule
  // version 12)
  if (/^\/asset\/0x[0-9a-fA-F]{64}\/[a-z]+$/.test(p)) return p.replace(/\/[a-z]+$/, "");
  if (/^\/asset\/0x[0-9a-fA-F]{64}$/.test(p)) return "/asset";
  if (p === "/asset" || /^\/asset\//.test(p)) return "/transactions";
  // the 6529 NFT: an action on a work back to its page; a work's or a
  // collection's page, and one claim, to NFTs; NFTs and the other screens
  // under Transactions (rule version 12)
  if (/^\/nft\/work\/0x[0-9a-fA-F]{64}\/[a-z]+$/.test(p)) return p.replace(/\/[a-z]+$/, "");
  if (/^\/nft\/(work|collection|claim)\/0x[0-9a-fA-F]{64}$/.test(p)) return "/nft";
  if (p === "/nft" || /^\/nft\//.test(p)) return "/transactions";
  // the NFT market's pages under Transactions (market.js)
  if (/^\/market(\/|$)/.test(p)) return "/transactions";
  if (/^\/awards\/./.test(p)) return "/account";
  // provenance notes under Identity, a correction under its notes
  if (p === "/notes") return "/identity";
  if (/^\/notes\/./.test(p)) return "/notes";
  if (/^\/settings\/./.test(p) || p === "/update" || p === "/releases" || p === "/leave") return "/settings";
  if (/^\/leave\/./.test(p)) return "/leave";
  if (/^\/(certificate|card)\/\d+$/.test(p)) return "/history";
  return "/";
}
// The link itself; `back` runs the step back (app.js).
export const backButton = (parent, back) => h("a.goback", { href: parent, onclick: (e) => { if (e && (e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)) return; if (e && e.preventDefault) e.preventDefault(); back(parent); } }, h("span.flip", icon("arrow", "")), tr("Back"));

// Focus the replacement, its caret where it was; true when there was one.
export function focusAgain(root, m) {
  const el = focusFind(root, m);
  if (!el || !el.focus) return false;
  el.focus({ preventScroll: true });
  try { if (m.s != null && el.setSelectionRange) el.setSelectionRange(m.s, m.e); } catch (_) { /* not a text field */ }
  return true;
}

// Reduced motion: the OS's setting or the in-app switch (Settings).
export function reducedMotion() {
  if (store("validator.motion") === "off") return true;
  return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

// A motion frame for screenshots (`?t=0..1`), else null.
export function frameParam() {
  const t = new URLSearchParams(location.search).get("t");
  return t === null || t === "" || isNaN(+t) ? null : Math.max(0, Math.min(1, +t));
}

export const clamp01 = (x) => Math.max(0, Math.min(1, x));
export const phase = (k, a, b) => clamp01((k - a) / (b - a));
export const opClass = (x) => "o" + Math.max(0, Math.min(10, Math.round(x * 10)));

// ---------------------------------------------------------------- a QR code, for a phone
// Where to get Tor bridges, as a code a phone can read (
// on a blocked network the holder opens the address on a phone, and four
// readers asked how to get it there). ISO/IEC 18004: byte mode, error
// correction M, versions 1 to 15 (up to 412 bytes), the mask with the
// lowest penalty (ISO's rule; node-qrcode 1.5.4 rounds the dark share's
// step differently and picks another mask for a few texts); module for
// module what node-qrcode draws with the same mask, in byte mode (round6
// and phone10 tests). Drawn here, so the
// page loads nothing. The address goes in without a scheme, as BRIDGES_AT
// is written: the page names no address off this machine but DB-IP's
// (assets.rs), and phones read "bridges.torproject.org/..." as a web
// address. The Authorize step's link to 6529.io (grant.js draftLink) needs
// versions 10 to 15.
// [EC codewords per block, blocks, data codewords per block, blocks with
// one data codeword more], level M (ISO/IEC 18004 table 9).
const QR_M = [null, [10, 1, 16, 0], [16, 1, 28, 0], [26, 1, 44, 0], [18, 2, 32, 0], [24, 2, 43, 0], [16, 4, 27, 0],
  [18, 4, 31, 0], [22, 2, 38, 2], [22, 3, 36, 2], [26, 4, 43, 1], [30, 1, 50, 4], [22, 6, 36, 2], [22, 8, 37, 1], [24, 4, 40, 5], [24, 5, 41, 5]];
const QR_ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54],
  [6, 32, 58], [6, 34, 62], [6, 26, 46, 66], [6, 26, 48, 70]];
// Data codewords of a version, and the bits its byte-mode header takes (the
// count is 8 bits to version 9, 16 from 10).
const qrData = ([, b1, per, b2]) => b1 * per + b2 * (per + 1);
const qrHead = (v) => 4 + (v < 10 ? 8 : 16);
const GF_EXP = new Array(512), GF_LOG = new Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
const gfMul = (a, b) => (a && b ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0);
// The Reed-Solomon codewords of `data`: its remainder by the generator
// polynomial of degree n.
function rsCodewords(data, n) {
  let g = [1];
  for (let i = 0; i < n; i++) {
    const ng = new Array(g.length + 1).fill(0);
    for (let j = 0; j < g.length; j++) { ng[j] ^= g[j]; ng[j + 1] ^= gfMul(g[j], GF_EXP[i]); }
    g = ng;
  }
  const r = new Array(n).fill(0);
  for (const d of data) {
    const f = d ^ r.shift();
    r.push(0);
    for (let j = 0; j < n; j++) r[j] ^= gfMul(g[j + 1], f);
  }
  return r;
}
// {size, version, mask, rows}: rows[r][c] is 1 for a dark module. Null
// when the text needs more than version 15. o.mask forces a mask (tests).
// The last code drawn, kept: the Authorize step draws the same link on
// every redraw, and a version 10 to 15 code takes tens of milliseconds.
let qrLast = null;
export function qrMatrix(text, o = {}) {
  if (o.mask == null && qrLast && qrLast.text === String(text)) return qrLast.q;
  const q = qrBuild(text, o);
  if (o.mask == null) qrLast = { text: String(text), q };
  return q;
}
function qrBuild(text, o) {
  const bytes = [...new TextEncoder().encode(String(text))];
  const v = QR_M.findIndex((t, i) => t && qrData(t) * 8 >= qrHead(i) + 8 * bytes.length);
  if (v < 1) return null;
  const [ec, b1, per, b2] = QR_M[v];
  const cap = qrData(QR_M[v]) * 8;
  const bits = [];
  const put = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  put(4, 4); put(bytes.length, qrHead(v) - 4);
  for (const b of bytes) put(b, 8);
  put(0, Math.min(4, cap - bits.length));
  while (bits.length % 8) bits.push(0);
  for (let p = 0; bits.length < cap; p ^= 1) put(p ? 0x11 : 0xec, 8);
  const words = [];
  for (let i = 0; i < bits.length; i += 8) words.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  // The blocks, the shorter ones first, each with its own EC codewords;
  // then interleaved, codeword i of every block that has one in turn.
  const data = [], ecc = [];
  for (let b = 0, at = 0; b < b1 + b2; b++) {
    const n = b < b1 ? per : per + 1;
    const d = words.slice(at, at + n);
    at += n;
    data.push(d); ecc.push(rsCodewords(d, ec));
  }
  const stream = [];
  for (let i = 0; i <= per; i++) for (const d of data) if (i < d.length) stream.push(d[i]);
  for (let i = 0; i < ec; i++) for (const e of ecc) stream.push(e[i]);
  const size = 17 + 4 * v;
  const mod = Array.from({ length: size }, () => new Array(size).fill(0));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (r, c, on) => { if (r >= 0 && c >= 0 && r < size && c < size) { mod[r][c] = on ? 1 : 0; fn[r][c] = true; } };
  // The three finders with their light borders, the timing lines, the
  // alignment patterns.
  for (const [r0, c0] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
      const ring = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
      set(r0 + dr, c0 + dc, ring !== 2 && ring !== 4);
    }
  }
  for (let i = 8; i < size - 8; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  const al = QR_ALIGN[v], last = al[al.length - 1];
  for (const r of al) for (const c of al) {
    if ((r === 6 && c === 6) || (r === 6 && c === last) || (r === last && c === 6)) continue;
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) set(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
  }
  // The format bits (level M, the mask), twice, and the dark module.
  const format = (mask) => {
    const d = mask;
    let rem = d;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const fb = ((d << 10) | rem) ^ 0x5412;
    const bit = (i) => (fb >>> i) & 1;
    for (let i = 0; i <= 5; i++) set(i, 8, bit(i));
    set(7, 8, bit(6)); set(8, 8, bit(7)); set(8, 7, bit(8));
    for (let i = 9; i < 15; i++) set(8, 14 - i, bit(i));
    for (let i = 0; i < 8; i++) set(8, size - 1 - i, bit(i));
    for (let i = 8; i < 15; i++) set(size - 15 + i, 8, bit(i));
    set(size - 8, 8, 1);
  };
  format(0);
  // From version 7, the version and its BCH code (18 bits), in the 6 x 3
  // blocks beside the top-right and bottom-left finders.
  if (v >= 7) {
    let rem = v;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const vb = (v << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const on = (vb >>> i) & 1, a = size - 11 + (i % 3), b = Math.floor(i / 3);
      set(a, b, on); set(b, a, on);
    }
  }
  // The codewords, two columns at a time, up and down from the bottom right.
  let k = 0;
  const total = stream.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const up = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert++) for (let j = 0; j < 2; j++) {
      const c = right - j, r = up ? size - 1 - vert : vert;
      if (fn[r][c]) continue;
      mod[r][c] = k < total ? (stream[k >>> 3] >>> (7 - (k & 7))) & 1 : 0;
      k++;
    }
  }
  const MASKS = [(r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (r, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0];
  const masked = (m) => { format(m); return mod.map((row, r) => row.map((x, c) => (!fn[r][c] && MASKS[m](r, c) ? x ^ 1 : x))); };
  // The four penalty rules: runs of five or more, 2 x 2 blocks, finder-like
  // runs, and the dark share's distance from half.
  const penalty = (g) => {
    let p = 0;
    const lines = (get) => {
      for (let a = 0; a < size; a++) {
        let run = 1;
        for (let b = 1; b <= size; b++) {
          if (b < size && get(a, b) === get(a, b - 1)) { run++; continue; }
          if (run >= 5) p += run - 2;
          run = 1;
        }
        for (let b = 0; b + 11 <= size; b++) {
          const t = Array.from({ length: 11 }, (_, i) => get(a, b + i)).join("");
          if (t === "10111010000" || t === "00001011101") p += 40;
        }
      }
    };
    lines((a, b) => g[a][b]);
    lines((a, b) => g[b][a]);
    for (let r = 0; r + 1 < size; r++) for (let c = 0; c + 1 < size; c++) {
      const x = g[r][c];
      if (x === g[r][c + 1] && x === g[r + 1][c] && x === g[r + 1][c + 1]) p += 3;
    }
    const dark = g.reduce((a, row) => a + row.reduce((x, y) => x + y, 0), 0);
    return p + 10 * Math.floor(Math.abs((dark * 100) / (size * size) - 50) / 5);
  };
  let best = null;
  for (let m = 0; m < 8; m++) {
    if (o.mask != null && m !== o.mask) continue;
    const g = masked(m), p = penalty(g);
    if (!best || p < best.p) best = { g, p, m };
  }
  return { size, version: v, mask: best.m, rows: best.g };
}
// The code as an image: dark modules on white with the four-module quiet
// zone, whatever the theme, so a camera reads it.
export function qrCode(text, px = 4, label = text) {
  const q = qrMatrix(text);
  if (!q) return null;
  const n = q.size + 8;
  let d = "";
  q.rows.forEach((row, r) => row.forEach((x, c) => { if (x) d += `M${c + 4} ${r + 4}h1v1h-1z`; }));
  return s("svg", { class: "qr", viewBox: `0 0 ${n} ${n}`, width: n * px, height: n * px, role: "img", "aria-label": tr`QR code of ${label}`, "shape-rendering": "crispEdges" },
    s("rect", { width: n, height: n, fill: "#fff" }), s("path", { d, fill: "#000" }));
}

// Where to get bridges, behind a How? (on the open card
// "an unlisted entrance" raised "is that legal?", and the address's query
// read as an ice cream). What a bridge is, the address by its site's name,
// the code for the phone, and Copy, which copies the whole address. Here
// in lib.js with its QR encoder, so Welcome and Today show one card
// (Today had no encoder to call).
export function bridgesHow() {
  return h("details.how", { "data-key": "how:bridges" }, h("summary", tr("Where to get bridges")),
    h("p.small.dim", tr("A bridge is a way into Tor that isn't on public lists, so networks that block Tor often miss it. Open this address on another network, such as your phone's, and copy the bridges it shows.")),
    h("div.mt8", qrCode(BRIDGES_AT, 4, BRIDGES_SHOWN)),
    h("div.copyrow.mt8", h("span.mono", { title: BRIDGES_AT }, BRIDGES_SHOWN), copyBtn(BRIDGES_AT, "the address")),
    h("p.small.dim.mt8", h("a.howmore", { href: helpHref("privacy", "tor"), "data-nav": "" }, helpTitle("privacy"), " ", icon("arrow", "gi"))));
}
