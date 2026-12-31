import { tr } from "./language.js";
// Transactions (29 Nov 2026): every transaction this page can make on the
// 6529 chain, grouped by what it changes, each with one line that says
// what it does and who signs. By design, the chain has explicit
// transaction types, not general computation, so each type gets its own
// input screen, and one page in the top menu lists them all. Each entry
// opens its screen (send.js, identity.js), which checks the input and the
// draft before any wallet sees it. This page signs and sends nothing.
//
// A family module adds its entries with txEntries (txfamilies.js
// FAMILIES), each shown only while the chain runs the operation it names
// (GET ops, lib.js opsOpen), never by a date: no page reads a rule version
// number for it.

import { h, icon, opsOpen, localDay, relDay, here } from "./lib.js";
import { sendOpen } from "./send.js";
import { hasScreen, resetIdentityFlow } from "./identity.js";
import { escrowEntries, hasEscrowScreen, opsOf } from "./escrow.js";
import { heldEntries, hasHeldScreen, heldRule } from "./held.js";
import { sponsorEntries, hasSponsorScreen } from "./sponsor.js";
import { batchEntries, hasBatchScreen } from "./batch.js";
import { identityHolds, leftInIdentity, identityOf } from "./holdings.js";
import { FAMILIES } from "./txfamilies.js";
import { parseAmount } from "./chain.js";
import { currencyOfId } from "./ids.js";
import { partsNodes, exact } from "./records.js";
import { waitingItems } from "./waiting.js";
import * as HISTORY from "./txhistory.js";

// Send's address (29 Nov; from 0.31.2 under Transactions). /awards/send
// and a sent transfer's /awards/send/0x… still open it (app.js route()).
export const SEND_PATH = "/transactions/send";

// The chain's currency, from the node; the test currency until its read
// arrives, which it is until the switch.
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";

// The groups and their entries, in order. Each entry: its route, glyph,
// name and line; `open` false only for Send while sending isn't open,
// `why` in its line's place. An identity change is listed only where
// identity.js has its screen (`has(screen)`), so nothing here is a
// promise. `o`: { identity, v7, left }. `identity`: this wallet's
// identity (holdings.js identityOf), null for none, undefined while
// unknown: Create an identity only without one, and the changes to an
// identity only when there may be one. `v7`: from rule version 7 an
// identity holds what its wallets hold, so nothing is added to it, and
// `left` (base units, null while unknown), what is left in the identity
// itself, which a wallet of it can take only while there is some.
// Leaving and revoking need a choice made on Identity (which wallet, which
// delegation), so they open Identity, where it is made.
// Paying several people at once comes from batch.js, escrow's entries
// from escrow.js, Claim's from held.js and the fee sponsors' from
// sponsor.js, after Send, each shown where `has` says its
// screen exists and the chain runs its operation: `ops`, what /ops says
// (undefined while unknown: none listed), and `held`, whether the node's
// rule version holds transfers (held.js heldRule).
const anyScreen = (p) => hasScreen(p) || hasEscrowScreen(p) || hasHeldScreen(p) || hasSponsorScreen(p) || hasBatchScreen(p);
export function groups(cur, has = anyScreen, o = {}) {
  const none = o.identity === null;
  const left = !!o.v7 && o.left != null && o.left > 0n;
  const id = (screen, glyph, name, line, when = !none, route = screen) => (when && has(screen) ? { route, glyph, name, line, open: true } : null);
  return [
    { key: "money", label: tr("Money"), entries: [
      { route: SEND_PATH, glyph: "out", name: `Send ${cur}`, line: tr("To another address. Your wallet signs, and it can't be undone."), open: sendOpen(), why: tr`Sending ${cur} opens with the next update.` },
      ...batchEntries(has, o.ops),
      ...escrowEntries(has, o.ops),
      ...heldEntries(has, o.ops, o.held),
      ...sponsorEntries(has, o.ops),
    ] },
    { key: "identity", label: tr("Identity"), entries: [
      id("/identity/create", "plus", tr("Create an identity"), tr("This validator's wallet signs and becomes the identity's first wallet."), none),
      id("/identity/handle", "person", tr("Claim or change a handle"), tr("Names the identity. A wallet in the identity signs.")),
      id("/identity/wallets/add", "wallet", tr("Join an identity"), tr("Two wallets sign: this validator's and one already in the identity."), none),
      id("/identity/wallets/add", "wallet", tr("Add a wallet"), tr("Two wallets sign: one already in the identity, and the new one.")),
      id("/identity/wallets/remove", "x", tr("Leave the identity"), tr("A wallet leaves its identity. Only that wallet signs. Choose the wallet on Identity."), !none, "/identity"),
      id("/identity/delegations/add", "key", tr("Add a delegation"), tr("Lets another address act for your wallets, such as minting. A wallet in the identity signs.")),
      id("/identity/delegations/revoke", "stop", tr("Revoke a delegation"), tr("Ends a delegation. A wallet in the identity signs. Choose the delegation on Identity."), !none, "/identity"),
      id("/identity/fund", "in", tr`Add ${cur} to the identity`, tr("From a wallet to the identity's balance, which pays its fees. That wallet signs."), !none && !o.v7),
      id("/identity/move", "in", tr("Move to a wallet"), tr("Moves what's left in the identity to one of its wallets. A wallet in the identity signs."), left),
      id("/identity/rate", "sparkle", tr("Give REP or NIC"), tr("Rates another identity. A wallet in yours signs.")),
      id("/identity/profile", "cert", tr("Edit identity"), tr("Changes your identity. A wallet in the identity signs.")),
    ].filter(Boolean) },
  ].filter(Boolean);
}

// The groups' order on the page, by key, and their headings: what a person
// comes to do first, money and their identity, then signing together and
// their 6529 wallet, then what the chain holds for them. Proxy TDH sits
// with Identity. A family's group heading is the page's where its key is
// here; a group whose key isn't follows these, in the order its family
// has in FAMILIES, under its family's own heading.
export const GROUP_ORDER = ["money", "identity", "tdh", "rules", "wallet", "assets", "market", "ethereum", "ai", "waves"];
export const GROUP_LABELS = {
  money: "Money",
  identity: "Identity",
  rules: "Shared wallets and signing rules",
  wallet: "Your 6529 wallet",
  assets: "Assets and NFTs",
  market: "Market and pools",
  ethereum: "Ethereum",
  ai: "6529 AI",
  waves: "Waves and decisions",
};
const rank = (k) => { const i = GROUP_ORDER.indexOf(k); return i < 0 ? GROUP_ORDER.length : i; };
// A group shows this many entries, then "More".
export const GROUP_SHOWN = 6;

// Every group, in GROUP_ORDER: groups()'s, and each family's group from
// its txEntries(S, o). A family's group whose key is already here adds its
// entries to that group, after the ones before it, in FAMILIES' order. A
// family's entry shows only while the chain runs its operation
// (opsOpen(S, entry.op)). `o` as groups()';
// a family gets { identity, has, cur, startIdentity, reads }, `reads`
// what its own txReads last gave (familyReadsOf). A family whose hook
// fails adds nothing: one family's fault never takes the page down.
export function pageGroups(S, cur, has = hasScreen, o = {}, families = FAMILIES) {
  const all = groups(cur, has, o);
  const plan = readPlan(S, families);
  for (const f of families) {
    if (typeof f.txEntries !== "function") continue;
    const fo = { identity: o.identity, has, cur, startIdentity: resetIdentityFlow, reads: familyReadsOf(S, f, plan) };
    let g;
    try { g = f.txEntries(S, fo); } catch (_) { continue; }
    if (!g || !Array.isArray(g.entries)) continue;
    const shown = g.entries.filter((e) => e && typeof e.op === "string" && opsOpen(S, e.op)).map((e) => ({ ...e, open: true }));
    const at = all.find((x) => x.key === g.key);
    if (at) at.entries.push(...shown);
    else all.push({ key: g.key, label: Object.prototype.hasOwnProperty.call(GROUP_LABELS, g.key) ? GROUP_LABELS[g.key] : g.label, entries: shown });
  }
  // a stable sort: groups of one rank keep the order they came in
  return all.filter((g) => g.entries.length).map((g, i) => [g, i]).sort((a, b) => rank(a[0].key) - rank(b[0].key) || a[1] - b[1]).map(([g]) => g);
}

// ---------------------------------------------------------------- the families' reads
// Each family's own node reads, for its entries and its waiting items: its
// txReads(S) names them, [{ key, url, every? }], and app.js asks them on
// Transactions only, through its own get (familyReads), so each is one
// keyed read that isn't asked twice at once and stops off the page. A key
// names one answer among every family's ("ethereum.lines"); what varies,
// such as a wallet, goes in it. A key an earlier family took is left out
// and listed (readPlan's clashes), which a page test holds empty. `url` is
// one of this validator's /api/v1/ routes; keys with the same url share
// one read. `every` is how often, in ms: a minute unless longer.
export const FAMILY_READ_MS = 60000;
const KEY = /^[a-z][a-z0-9]*(\.[A-Za-z0-9_-]+)+$/;
const readable = (x) => !!x && typeof x.key === "string" && KEY.test(x.key) && typeof x.url === "string" && x.url.startsWith("/api/v1/");
export function readPlan(S, families = FAMILIES) {
  const reads = [], clashes = [], mine = new Map();
  for (const f of families) {
    if (typeof f.txReads !== "function") continue;
    let xs;
    try { xs = f.txReads(S); } catch (_) { continue; }
    const own = [];
    for (const x of Array.isArray(xs) ? xs : []) {
      if (!readable(x)) continue;
      if (reads.some((r) => r.key === x.key)) { clashes.push(x.key); continue; }
      reads.push({ key: x.key, url: x.url, every: Math.max(FAMILY_READ_MS, Number(x.every) || 0), family: f });
      own.push(x.key);
    }
    mine.set(f, own);
  }
  return { reads, clashes, mine };
}
// What a family's reads last gave, by its own keys: an answer, null where
// the node has no such route (a 404), and no key at all until one answered.
// A read that fails otherwise keeps the answer before it.
export function familyReadsOf(S, family, plan) {
  const out = {};
  for (const k of plan.mine.get(family) || []) if (S.txReads && Object.prototype.hasOwnProperty.call(S.txReads, k)) out[k] = S.txReads[k];
  return out;
}
// app.js's call on Transactions and Waiting for you: each url once,
// through `get(name, path, ms, apply, onErr)`, as often as the most
// frequent key asks, each apart from the others; its answer goes to every
// key that named it, and the page is drawn again (`changed`) only when an
// answer differs from the one before. A read that failed otherwise than
// with a 404 is noted in S.txReadsFailed until one answers, so a page can
// tell "not answered" from "not asked yet" (readsState).
export function familyReads(S, get, changed = () => {}, families = FAMILIES) {
  const R = S.txReads || (S.txReads = {});
  const F = S.txReadsFailed || (S.txReadsFailed = {});
  const put = (keys, v) => {
    let moved = false;
    for (const k of keys) {
      if (F[k]) { delete F[k]; moved = true; }
      const had = Object.prototype.hasOwnProperty.call(R, k), was = JSON.stringify(R[k]);
      R[k] = v;
      if (!had || JSON.stringify(v) !== was) moved = true;
    }
    if (moved) changed();
  };
  const byUrl = new Map();
  for (const r of readPlan(S, families).reads) {
    const u = byUrl.get(r.url) || { keys: [], every: r.every };
    u.keys.push(r.key);
    u.every = Math.min(u.every, r.every);
    byUrl.set(r.url, u);
  }
  for (const [url, u] of byUrl) {
    get(`tx:${url}`, url, u.every, (v) => put(u.keys, v === undefined ? null : v), (e) => {
      if (e && e.status === 404) return put(u.keys, null);
      if (u.keys.some((k) => !F[k])) { for (const k of u.keys) F[k] = true; changed(); }
    });
  }
}
// Where the families' reads are: { asked, pending, failed }, how many of
// their keys have an answer yet (or a 404), and how many of the rest failed
// at their last try.
export function readsState(S, families = FAMILIES) {
  const R = S.txReads || {}, F = S.txReadsFailed || {};
  const keys = readPlan(S, families).reads.map((r) => r.key);
  const open = keys.filter((k) => !Object.prototype.hasOwnProperty.call(R, k));
  return { asked: keys.length, pending: open.filter((k) => !F[k]).length, failed: open.filter((k) => F[k]).length };
}

// One entry: a link to its screen, or, for Send while sending isn't open,
// a quiet line that says when it opens.
function entry(e, S) {
  const inner = [h("span.txp-i", icon(e.glyph, "")), h("span.txp-m", h("b", tr(e.name)), h("span.sub", e.open ? tr(e.line) : e.why))];
  if (!e.open) return h("li", h("div.txp-row.off", { "aria-disabled": "true" }, inner, h("span.chevgap")));
  // a screen that starts empty, its family's `start`, or a new Add a
  // delegation: no unsigned choice from an earlier visit
  const fresh = !S
    ? null
    : typeof e.start === "function"
      ? () => e.start(S)
      : e.route === "/identity/delegations/add"
        ? () => resetIdentityFlow(S)
        : null;
  return h("li", h("a.txp-row", { href: e.route, "data-nav": "", onclick: fresh }, inner, icon("arrow", "g chev")));
}

// A group's list: its first GROUP_SHOWN entries and "More" when it has
// more, which shows the rest ("Fewer" puts them away). The rest are in the
// list, hidden until then, so a link to one is never lost. Which groups
// are open is kept on S.txpOpen while the app is open.
function groupList(g, S, A) {
  const many = g.entries.length > GROUP_SHOWN;
  const open = many && !!(S && S.txpOpen && S.txpOpen[g.key]);
  const rest = g.entries.length - GROUP_SHOWN;
  const toggle = () => { if (!S) return; (S.txpOpen || (S.txpOpen = {}))[g.key] = !open; if (A && typeof A.rerender === "function") A.rerender(); };
  const rows = g.entries.map((e, i) => { const li = entry(e, S); if (many && !open && i >= GROUP_SHOWN) li.setAttribute("hidden", ""); return li; });
  const more = many ? h("li", h("button.txp-more", { type: "button", "aria-expanded": open ? "true" : "false", "aria-controls": `txp-list-${g.key}`, "aria-label": open ? tr`Fewer in ${g.label}` : tr`${rest} more in ${g.label}`, onclick: toggle }, open ? tr("Fewer") : tr("More"))) : null;
  return h("ul.card.txp-list", { id: `txp-list-${g.key}` }, rows, more);
}

// No chain on this computer: every screen here would say so, so the page
// says it once.
function chainNote(S) {
  const c = S.chain;
  const words = c === null ? tr("This release of the validator doesn't run the 6529 chain.")
    : c && (c.state === "off" || c.state === "stopped") ? tr("The 6529 chain isn't running on this computer now.")
      : null;
  return words ? h("p.cap.txp-note", icon("info", "g"), h("span", words)) : null;
}

// ---------------------------------------------------------------- the top
// The top of Transactions, above the groups (3 Dec): what waits for you,
// then what you did.
// - "Waiting for you": one chip for each item the families give
//   (waiting.js waitingItems), its count, its words and a link to where it
//   is done. A change that waits for a date is amber; every other chip is
//   yours.
// - "Recent": this computer's last five transactions, newest first, each
//   its record's sentence, when it was, and where it stands
//   (txhistory.js recentRecords), then All your transactions.
// - Nothing waiting and nothing recent: one line says so, and only once
//   the reads behind both have answered: until then the top says nothing of
//   them, never "nothing" too early.
// The top reads nothing itself, and shows no step as done before its block:
// a row's chip says only what its record's state is.
export const RECENT_SHOWN = 5;
export const NOTHING_WAITS = "Nothing waits for you.";
// A record's state as its chip says it, by records.js's state key: one
// this computer sent that no block holds yet is "Sent. Confirming…"; a
// state this release doesn't know has no chip.
export function stateChip(item) {
  const k = item && item.rec && item.rec.state && item.rec.state.key;
  if (k === "waiting_for_block" || (k === "lost" && item.own === "out")) return { cls: "sent", words: tr("Sent. Confirming…") };
  if (k === "in_block") return { cls: "block", words: tr("In a block") };
  if (k === "final") return { cls: "final", words: tr("Final") };
  if (k === "failed") return { cls: "failed", words: tr("Failed") };
  if (k === "refused" || k === "expired" || k === "replaced") return { cls: "not", words: tr("Not sent") };
  if (k === "lost") return { cls: "not", words: tr("Not on the chain") };
  return null;
}
// A waiting item that waits for a date: one that says so (`tone: "wait"`),
// or whose words carry a date ("change waiting, applies Sat 5 Dec").
const DATED = /\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun) \d{1,2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b/;
export const waitsForDate = (it) => !!it && (it.tone === "wait" || (typeof it.words === "string" && DATED.test(it.words)));
// A page of this app: a path, never another site's.
const ownRoute = (r) => typeof r === "string" && /^\/(?![\/\\])[A-Za-z0-9._~\-\/?=&%]*$/.test(r);
// Whether every family read the top's chips stand on has answered (none
// still pending, none failed at its last try): until then an empty list
// isn't yet "nothing". The same rule as Waiting for you's own "Nothing
// waits for you" (waiting.js), from the one readsState, so the two never
// disagree.
export function readsAnswered(S, families = FAMILIES) {
  const r = readsState(S || {}, families);
  return r.pending === 0 && r.failed === 0;
}
// This computer's recent transactions from All your transactions'
// reads (txhistory.js recentRecords): null while they haven't answered,
// and where this release has no such list (then the top never says
// "nothing").
function recentOf(S) {
  if (typeof HISTORY.recentRecords !== "function") return null;
  try { return HISTORY.recentRecords(S, RECENT_SHOWN); } catch (_) { return null; }
}
const ctxOf = (S) => { try { return typeof HISTORY.recordCtx === "function" ? HISTORY.recordCtx(S) : {}; } catch (_) { return {}; } };
// "Today, 09:41 UTC", "Yesterday, 21:15 UTC", "Tue 1 Dec, 18:30 UTC" (lib.js
// here: UTC unless the page shows this computer's time).
function whenWords(at, S) {
  if (!Number.isFinite(at)) return null;
  const unix = Math.floor(at / 1000);
  const nowUnix = S && typeof S.now === "function" ? S.now() : Date.now() / 1000;
  const day = relDay(localDay(unix), nowUnix);
  return `${day.charAt(0).toUpperCase()}${day.slice(1)}, ${here(unix)}`;
}
// The newest first (one no block holds yet before every other), at most
// RECENT_SHOWN.
function newestFirst(list) {
  const t = (x) => (Number.isFinite(x.at) ? x.at : Infinity);
  return list.filter((x) => x && x.rec && Array.isArray(x.rec.words)).map((x, i) => [x, i]).sort((a, b) => t(b[0]) - t(a[0]) || a[1] - b[1]).map(([x]) => x).slice(0, RECENT_SHOWN);
}
// `o` (tests and other pages): { families, items, known, recent, ctx }, in
// place of what S gives.
export function transactionsTop(S, o = {}) {
  const families = o.families || FAMILIES;
  const items = (o.items !== undefined ? o.items : waitingItems(S, families)).filter((it) => it && Number.isInteger(it.count) && it.count > 0 && typeof it.words === "string");
  const known = o.known !== undefined ? o.known : readsAnswered(S, families);
  const recent = o.recent !== undefined ? o.recent : recentOf(S);
  const rows = Array.isArray(recent) ? newestFirst(recent) : [];
  if (!items.length && !rows.length) return known && Array.isArray(recent) ? h("div.txp-top", h("p.txp-none", tr(NOTHING_WAITS))) : null;
  const ctx = o.ctx || ctxOf(S);
  const chip = (it) => {
    const inner = [h("b", String(it.count)), ` ${it.words} `, h("span.arr", { "aria-hidden": "true" }, "›")];
    const cls = waitsForDate(it) ? "txp-chip.wait" : "txp-chip.you";
    return h("li", ownRoute(it.route) ? h(`a.${cls}`, { href: it.route, "data-nav": "" }, inner) : h(`span.${cls}`, inner));
  };
  const row = (x) => {
    const st = stateChip(x), when = whenWords(x.at, S);
    return h("li", h("span", h("span.txp-what", partsNodes(x.rec.words, ctx)), when ? h("span.txp-when", when) : null), st ? h(`span.txp-state.${st.cls}`, st.words) : null);
  };
  return h("div.txp-top",
    items.length ? h("section", { "aria-labelledby": "txp-waiting" }, h("h2.label", { id: "txp-waiting" }, tr("Waiting for you")), h("ul.txp-chips", items.map(chip))) : null,
    rows.length ? h("section", { "aria-labelledby": "txp-recent" }, h("h2.label", { id: "txp-recent" }, tr("Recent")),
      h("div.card.txp-recent", h("ul", rows.map(row)), h("a.txp-all", { href: HISTORY.HISTORY_PATH, "data-nav": "" }, tr("All your transactions ›")))) : null);
}

// `has`: as groups()'s; `families`: txfamilies.js FAMILIES.
// Use the operation and currency advertised for the next slot. Nothing
// here signs, stores a credential or checks a wallet's ability to pay.
export function standingUnit(chain, listing) {
  if (chain?.state !== "live" || !/^0x[0-9a-f]{64}$/.test(chain.network_id) ||
      !listing || !Array.isArray(listing.ops) || listing.currencyAsset !== chain.currency?.asset_id ||
      chain.currency?.decimals !== 18) return null;
  const unit = currencyOfId(listing.currencyAsset);
  if (!unit || unit !== chain.currency.symbol) return null;
  const matches = listing.ops.filter((op) => op && (op.name === "STANDING_OPEN" || op.opType === 0x0b10));
  const row = matches[0];
  return matches.length === 1 && row.name === "STANDING_OPEN" && row.opType === 0x0b10 &&
    row.opVersion === 1 && row.primaryType === "StandingOpen" && row.principalZero === false ? unit : null;
}

export function paymentBudget(rate, places, days) {
  if (![rate, places, days].every((v) => typeof v === "string" && v.length <= 40))
    return { problem: tr("Check the figures.") };
  const value = parseAmount(rate);
  if (value.problem) return { problem: value.problem };
  if (!/^[1-9]\d?$/.test(places) || Number(places) > 64)
    return { problem: tr("Enter 1 to 64 places.") };
  if (!/^[1-9]\d{0,9}$/.test(days) || Number(days) < 7 || Number(days) > 4294967256)
    return { problem: tr("Enter at least 7 whole days within the calendar.") };
  const daily = value.units * BigInt(places);
  const total = daily * BigInt(days);
  if (total > 21n * 10n ** 27n) return { problem: tr("That deposit exceeds the payment limit.") };
  return { daily, total };
}

function standingPlan(S, listing) {
  const unit = standingUnit(S.chain, listing);
  if (!unit) { delete S.paymentPlan; return null; }
  const key = S.chain.network_id + listing.currencyAsset;
  if (S.paymentPlan?.key !== key) S.paymentPlan = { key, rate: "", places: "1", days: "7" };
  const plan = S.paymentPlan;
  const answer = h("output", { "aria-live": "polite", "aria-atomic": "true" });
  const update = () => {
    const { daily, total, problem } = paymentBudget(plan.rate, plan.places, plan.days);
    answer.textContent = problem || exact(total) + " " + unit + " deposit at " + exact(daily) + " " + unit + " a day.";
  };
  const input = (name, label) => h("label.field", h("span", label), h("input.input", {
    type: "text", id: "standing-" + name + "-" + key, maxlength: 40,
    inputmode: name === "rate" ? "decimal" : "numeric", autocomplete: "off", value: plan[name],
    oninput: (e) => { plan[name] = e.target.value; update(); },
  }));
  update();
  return h("section.card.payplan", h("details", { ontoggle: (e) => { plan.open = e.target.open; }, open: plan.open },
    h("summary", tr("Plan a standing payment")),
    h("p", tr("Set a daily budget for eligible participants. This calculator signs nothing and leaves out fees.")),
    h("div.payfields", input("rate", "Rate per place in " + unit), input("places", "Places (1 to 64)"), input("days", "Days (at least 7)")),
    answer,
    h("p", tr("Opening a payment needs a wallet linked to an identity. You can't open one here."))));
}

export function transactionsPage(S, A, has = anyScreen, families = FAMILIES) {
  // with no app to draw again (a print of the page), /ops isn't asked
  const o = { identity: identityOf(S), v7: identityHolds(S), left: leftInIdentity(S), ops: A ? opsOf(S, A) : null, held: heldRule(S.chain) };
  const cur = curOf(S);
  const head = h("div.txp-head", { "data-answer": "" },
    h("h1.display", tr("Transactions")),
    h("p.lede", tr`You sign each in your wallet. Its fee in ${cur} shows before you sign.`),
    chainNote(S));
  const list = h("div.txp-groups", pageGroups(S, cur, has, o, families).map((g) => h("section.txp-group", { "aria-labelledby": `txp-${g.key}` },
    h("h2.label", { id: `txp-${g.key}` }, tr(g.label)),
    groupList(g, S, A))));
  return { top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", head, transactionsTop(S, { families }), standingPlan(S, o.ops), list)), tab: "transactions", title: tr("Transactions") };
}
