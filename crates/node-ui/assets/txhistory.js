import { tr } from "./language.js";
// All your transactions (/transactions/history), not the validator's own
// History tab (pages.js history): every transaction of this computer's
// wallets, of their identity and of the shared wallets they are in, newest
// first, from the node's own account history
// (GET /api/v1/chain/account/{id}/txs). The node lists a transaction under
// the accounts its header names, so something that names you only in its
// body (a payment held for you, an NFT sent to you, a note about your
// identity) shows where it applies instead, such as Waiting for you.
//
// "This computer's" accounts: the validator's wallet (chain/me, else its
// awards' account), the identity it is in, the shared wallets it is a
// member of (GET id/policy/by-member), and the 6529 wallets kept in this
// browser with the identity each made at sign-up. Each account's list is read on its own and the lists are merged,
// each transaction once. Transactions' top draws the newest of them
// (recentRecords).

import { h, icon, getJson, whenHere, dayDate, localDay } from "./lib.js";
import { txRecord, partsNodes, sentence } from "./records.js";
import { recCtx, accountHref, txHref } from "./explorer.js";
import { myWallet } from "./chainauth.js";
import { identityOf } from "./holdings.js";
import { loadMemory, wlIsPicked } from "./wallet-api.js";
import { ID_API, whole } from "./identity.js";

export const HISTORY_PATH = "/transactions/history";
// Waiting for you's address (waiting.js WAITING_PATH, which imports what
// this file mustn't: Transactions draws from both).
const WAITING = "/transactions/waiting";
// One page of an account's list, and how often its first page is asked:
// here, where the list is looked at, and on Transactions for its top,
// once a minute as every family read there.
export const HISTORY_PAGE = 20;
export const HISTORY_READ_MS = 15000;
export const RECENT_READ_MS = 60000;
// The shared wallets' read is a scan of every account's rules: once a
// minute on the list, every five minutes for Transactions' top.
export const SHARED_READ_MS = 60000;
export const SHARED_RECENT_MS = 300000;

// What an account's list may leave out. A node that took a chain update
// may list the ratings an identity received only from a block on: its
// lists give that block (`ratings_received_from`, in the route's own case,
// as its `as_of`), and say `complete` only where a read reached back no
// further than what they hold. So "No transactions yet." shows only on
// that word, with no more pages and no rows (a 404 is nothing only for a
// wallet, which no rating names); a list read whole that holds nothing
// without that word says only that this validator lists none; and under
// the list, that ratings received up to that block's day may be missing,
// unless the identity has none.
export const fromOf = (v) => {
  const n = v && typeof v === "object" && v.ratings_received_from != null ? Number(v.ratings_received_from) : NaN;
  return Number.isSafeInteger(n) && n > 0 ? n : null;
};
export const completeOf = (v) => !!(v && typeof v === "object" && v.complete === true);
export const laterOf = (a, b) => (a == null ? b : b == null ? a : Math.max(a, b));
export const NO_TXS = "No transactions yet.";
export const noneListed = (who = "you") => tr`This validator lists no transactions for ${who}.`;
// An identity no one has rated, by REP or NIC (the identity read's REP
// and NIC raters both 0): none of its ratings can be missing.
export const unrated = (id) => {
  const none = (x) => !!x && typeof x === "object" && x.raters != null && Number(x.raters) === 0;
  return !!id && typeof id === "object" && none(id.rep) && none(id.nic);
};
// The block's time from its read (GET /api/v1/chain/block/{n}): null when
// it isn't one, or past the last time a date can hold (8.64e15 ms), so
// the line names the block.
const LAST_MS = 8.64e15;
export const blockTimeOf = (v) => {
  const b = v && typeof v === "object" && v.data && typeof v.data === "object" ? v.data : v;
  const t = b && typeof b === "object" ? Number(b.time) : NaN;
  return Number.isFinite(t) && t > 0 && t <= LAST_MS ? t : null;
};
// The day the line names: the block's own day, in the app's date form
// with its year ("Mon 7 Dec 2026" for a block at 09:12 on 7 Dec; lib.js
// dayDate on lib.js localDay, UTC's calendar or this machine's where the
// page shows local time, as the top bar's date is). "Up to" it takes in
// that day's earlier ratings, and "may be missing" says no more than the
// node's field: below that block a list can lack them.
export const blockDay = (ms) => dayDate(localDay(Math.floor(Number(ms) / 1000)), true);
// "Ratings you received up to Mon 7 Dec 2026 may be missing here.", "it"
// on another identity's page; by the block where its time didn't read.
export const mayBeMissing = (n, ms, who = "it") => tr`Ratings ${who} received ${ms != null ? `up to ${blockDay(ms)}` : `before block ${whole(n)}`} may be missing here.`;

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const isAccount = (a) => /^0x([0-9a-f]{40}|[0-9a-f]{64})$/.test(a);
const txh = (S) => S.txh || (S.txh = { acct: {}, shared: undefined, sharedErr: false, loading: false });

// ---------------------------------------------------------------- whose
// This computer's accounts, each once: [{ acct, kind }], kind "wallet",
// "identity" or "shared". The 6529 wallets are read from where the wallet
// pages keep them, else this browser's storage, without making their
// state.
export function accountsOf(S) {
  const X = txh(S), out = [], seen = new Set();
  const add = (a, kind) => { const x = lc(a); if (isAccount(x) && !seen.has(x)) { seen.add(x); out.push({ acct: x, kind }); } };
  add(myWallet(S), "wallet");
  const p = identityOf(S);
  if (typeof p === "string") add(p, "identity");
  for (const a of X.shared || []) add(a, "shared");
  const mem = (wlIsPicked(S) && S.wl.mem) || loadMemory(S);
  for (const w of (mem && mem.wallets) || []) {
    add(w && w.address, "wallet");
    if (w && typeof w.identity === "string") add(w.identity, "identity");
  }
  return out;
}
// An account's newest page answered, or its read failed (the list says
// so): either way nothing more is coming soon, and what did read shows.
const answered = (X, acct) => !!(X.acct[acct] && (X.acct[acct].read || X.acct[acct].err));
// Whether every account is known and each first page answered or failed:
// until then the lists may miss something, and the top says nothing yet.
function settled(S) {
  const X = txh(S);
  if (S.chainMe === undefined && !S.awards) return false;
  if (myWallet(S) && (identityOf(S) === undefined || X.shared === undefined)) return false;
  return accountsOf(S).every(({ acct }) => answered(X, acct));
}

// The record words' context, built on explorer.js recCtx, the one place a
// record's context is made (its unit, names and whatever else it gives,
// such as an asset's), with this computer's accounts added: every one of
// them is "you"; its identity and shared wallets are named so; anyone
// else as the explorer names them where it has read them.
export function recordCtx(S) {
  const base = recCtx(S);
  const own = new Map(accountsOf(S).map((x) => [x.acct, x.kind]));
  return {
    ...base,
    mine: (a, o) => own.has(lc(a)) || base.mine(a, o),
    name: (a) => { const k = own.get(lc(a)); return k === "identity" ? { handle: null, kind: "identity" } : k === "shared" ? { handle: null, kind: "shared" } : base.name(a); },
    href: accountHref,
  };
}

// ---------------------------------------------------------------- the reads
// app.js's reads: the shared wallets the validator's wallet is a member
// of (a scan, so once a minute), and each account's newest page. A 404 is
// an account with nothing on the chain; any other failure keeps what was
// read and is said once on the page. `every`: how often the first pages;
// `sharedEvery`: how often the shared wallets' scan.
export function historyReads(S, get, changed = () => {}, every = HISTORY_READ_MS, sharedEvery = SHARED_READ_MS) {
  const X = txh(S);
  const w = myWallet(S);
  if (w) {
    get("txh:shared", `${ID_API}/policy/by-member/${lc(w)}?at=head`, sharedEvery,
      (v) => { const list = ((v && v.data && v.data.accounts) || []).filter((a) => a && a.kind === "shared" && a.member !== false).map((a) => lc(a.account)); const was = JSON.stringify(X.shared); X.shared = list; X.sharedErr = false; if (JSON.stringify(list) !== was) changed(); },
      (e) => { if (e && e.status === 404) { if (X.shared === undefined) changed(); X.shared = []; } else { X.sharedErr = true; if (X.shared === undefined) { X.shared = []; changed(); } } });
  }
  for (const { acct, kind } of accountsOf(S)) {
    get(`txh:${acct}`, `/api/v1/chain/account/${acct}/txs?limit=${HISTORY_PAGE}`, every,
      (v) => { if (putFirst(X, acct, v)) changed(); },
      (e) => { if (e && e.status === 404) { if (putFirst(X, acct, { transactions: [], more: false, complete: kind === "wallet" })) changed(); } else { const A = X.acct[acct] || (X.acct[acct] = { txs: [], more: false, pages: 0, read: false }); if (!A.err) { A.err = true; changed(); } } });
  }
}
// An account's newest page, over what was read before: the page's rows,
// then the older rows already read that it doesn't hold. True when that
// changed what shows.
function putFirst(X, acct, v) {
  const A = X.acct[acct] || (X.acct[acct] = { txs: [], more: false, pages: 0, read: false });
  const page = (v && Array.isArray(v.transactions) ? v.transactions : []).filter((t) => t && typeof t.id === "string");
  const ids = new Set(page.map((t) => lc(t.id)));
  const was = JSON.stringify([A.txs, A.more, A.read, A.err, A.complete, A.from]);
  A.txs = [...page, ...(A.pages > 1 ? A.txs.filter((t) => !ids.has(lc(t.id))) : [])];
  if (A.pages <= 1) { A.more = !!(v && v.more); A.complete = completeOf(v); }
  // the newest page's block: one the node no longer gives goes with its
  // next answer
  A.from = fromOf(v);
  A.pages = Math.max(A.pages, 1);
  A.read = true;
  A.err = false;
  return JSON.stringify([A.txs, A.more, A.read, A.err, A.complete, A.from]) !== was;
}
// Older: the next page of each account that has more, from the oldest
// row read of it; drawn again when they arrive.
export async function older(S, A, fetchJson = getJson) {
  const X = txh(S);
  if (X.loading) return;
  X.loading = true;
  if (A && A.rerender) A.rerender();
  try {
    await Promise.all(accountsOf(S).map(async ({ acct }) => {
      const L = X.acct[acct];
      if (!L || !L.more || !L.txs.length) return;
      const last = L.txs[L.txs.length - 1];
      const v = await fetchJson(`/api/v1/chain/account/${acct}/txs?limit=${HISTORY_PAGE}&before=${lc(last.id)}`).catch(() => null);
      if (!v) return;
      const have = new Set(L.txs.map((t) => lc(t.id)));
      L.txs = [...L.txs, ...(v.transactions || []).filter((t) => t && typeof t.id === "string" && !have.has(lc(t.id)))];
      L.more = !!v.more;
      L.from = laterOf(L.from, fromOf(v));
      L.pages += 1;
    }));
  } finally {
    X.loading = false;
    if (A && A.rerender) A.rerender();
  }
}

// ---------------------------------------------------------------- one list
// Newer first: one no block holds yet before any in a block, then by
// height and place in the block.
const keyOf = (t) => (t.block ? [Number(t.block.height) || 0, Number(t.block.position) || 0] : [Infinity, 0]);
const newer = (a, b) => { const x = keyOf(a), y = keyOf(b); return x[0] !== y[0] ? y[0] - x[0] : y[1] - x[1]; };
// An identity's read where the page holds one: Identity's (identity.js)
// or Transactions' (holdings.js).
const identityData = (S, acct) => {
  const m = S.idv && S.idv.mine;
  if (m && lc(m.principalId) === acct) return m;
  const d = S.hold && S.hold.identity;
  return d && lc(d.principalId) === acct ? d : null;
};
// Every account's rows as one list, each transaction once, newest first.
// An account with more to read sets how far the list may go: past its
// oldest row read, another account's rows might sit between rows not yet
// read, so they wait for Older. `more`: whether Older has anything.
export function merged(S) {
  const X = txh(S), byId = new Map();
  let edge = null, more = false, complete = true, from = null;
  for (const { acct } of accountsOf(S)) {
    const L = X.acct[acct];
    if (!L || !L.read || L.err || !L.complete || L.more) complete = false;
    if (!L) continue;
    if (!unrated(identityData(S, acct))) from = laterOf(from, L.from == null ? null : L.from);
    for (const t of L.txs) if (!byId.has(lc(t.id))) byId.set(lc(t.id), t);
    if (L.more && L.txs.length) {
      more = true;
      const last = L.txs[L.txs.length - 1];
      if (last.block && (!edge || newer(last, edge) < 0)) edge = last;
    }
  }
  const all = [...byId.values()].sort(newer);
  const rows = edge ? all.filter((t) => newer(t, edge) <= 0) : all;
  // complete: every list said so, with nothing past it; from: the latest
  // block a list gives, up to whose day received ratings may be missing,
  // of an account someone has rated
  return { rows, more: more || rows.length < all.length, complete, from };
}
// That block's time, for the day the page names: read on All your
// transactions only, once an hour (a block's time doesn't change).
export function fromRead(S, get, changed = () => {}) {
  const X = txh(S), n = merged(S).from;
  if (!n) return;
  const put = (t) => { const was = JSON.stringify(X.at); X.at = { n, t }; if (JSON.stringify(X.at) !== was) changed(); };
  get(`txh:block:${n}`, `/api/v1/chain/block/${n}`, 3_600_000, (v) => put(blockTimeOf(v)), () => put(null));
}

// Transactions' top: the newest `n`, or null until every account and its
// newest page are known ([] when they are and hold nothing).
export function recentRecords(S, n = 5) {
  if (!settled(S)) return null;
  const C = recordCtx(S);
  return merged(S).rows.slice(0, n).map((t) => ({ txId: lc(t.id), rec: txRecord(t, C), at: t.block ? Number(t.block.time) : null, href: txHref(t.id), own: t.own || null }));
}

// ---------------------------------------------------------------- the page
function chainWords(S) {
  const c = S.chain;
  return c === null ? tr("This release of the validator doesn't run the 6529 chain.")
    : c && (c.state === "off" || c.state === "stopped") ? tr("The 6529 chain isn't running on this computer now.")
      : null;
}
// One transaction: its sentence, when and where it is, and its record.
function row(t, C) {
  const rec = txRecord(t, C);
  const when = t.block && Number(t.block.time) ? whenHere(Math.floor(Number(t.block.time) / 1000)) : null;
  return h("li",
    h("span.txh-m", h("span.txh-w", partsNodes(rec.words, C)), h("span.sub", [when, rec.state.words].filter(Boolean).join(" · "))),
    h("a.txh-open", { href: txHref(t.id), "data-nav": "", "aria-label": tr`Its record: ${sentence(rec, C)}` }, tr("Record"), icon("arrow", "g")));
}

export function historyPage(S, A) {
  const X = txh(S);
  const wrap = (...kids) => ({ top: { on: "transactions", crumb: tr("All your transactions") }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("div.txp-head", { "data-answer": "" },
    h("h1.display", tr("All your transactions")),
    h("p.lede", tr("What your wallets, your identity and your shared wallets signed, and what was sent to your wallets, newest first."))), kids)), tab: "transactions", title: tr("All your transactions") });
  const off = chainWords(S);
  if (off) return wrap(h("p.cap", off));
  if (S.chain === undefined || !settledAccounts(S)) return wrap(h("p.loading", tr("Reading your transactions…")));
  const accounts = accountsOf(S);
  if (!accounts.length) return wrap(h("p.cap", tr("This validator has no wallet on the 6529 chain yet.")));
  const { rows, more, complete, from } = merged(S);
  const C = recordCtx(S);
  const waiting = accounts.some(({ acct }) => !answered(X, acct));
  const failed = X.sharedErr || accounts.some(({ acct }) => X.acct[acct] && X.acct[acct].err);
  // the block's day once its read answers (by the block where it failed)
  const at = from && X.at && X.at.n === from ? X.at : null;
  return wrap(
    rows.length ? h("ul.card.txh-list", rows.map((t) => row(t, C))) : waiting || failed ? null : h("p.cap", complete ? NO_TXS : noneListed()),
    at ? h("p.cap.mt12", mayBeMissing(from, at.t, "you")) : null,
    waiting ? h("p.loading", tr("Reading your transactions…")) : null,
    failed ? h("p.cap", tr("This validator didn't answer for some of your accounts. It asks again in a few seconds.")) : null,
    more ? h("div.btns.mt16", h("button.btn.btn-ghost.btn-sm", { type: "button", disabled: X.loading, onclick: () => older(S, A) }, X.loading ? tr("Reading…") : tr("Older"))) : null,
    h("p.cap.mt16", tr("Things others did that name you show where they apply, such as "), h("a", { href: WAITING, "data-nav": "" }, tr("Waiting for you")), "."));
}
// Whether the accounts themselves are known: the wallet, then its
// identity and shared wallets (their lists may still be on their way).
function settledAccounts(S) {
  const X = txh(S);
  if (S.chainMe === undefined && !S.awards) return false;
  return !myWallet(S) || (identityOf(S) !== undefined && X.shared !== undefined);
}
