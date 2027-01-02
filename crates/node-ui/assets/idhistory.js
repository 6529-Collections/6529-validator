import { tr } from "./language.js";
// The identity page's History (section 8): the newest transactions of the
// identity and of each of its wallets, as one list, newest first; and the
// changes to its handle and details among them. Anyone viewing an
// identity sees its history: it is on the chain for all to read.
//
// The node lists a transaction under the accounts it names
// (GET /api/v1/chain/account/{id}/txs): the identity's own list holds
// what was signed for the identity, each wallet's its transfers and its
// own rules. The lists are read apart and merged here, each transaction
// once, as All your transactions merges this computer's (txhistory.js).
//
// A change is done as soon as a block holds it: "Done", and on hover
// whether its block is final yet.

import { h, icon, whenHere } from "./lib.js";
import { txRecord, partsNodes, sentence } from "./records.js";
import { txHref, accountHref } from "./explorer.js";
import { HISTORY_PATH, fromOf, completeOf, laterOf, NO_TXS, noneListed, unrated, blockTimeOf, mayBeMissing } from "./txhistory.js";
import { displayHandle, amount } from "./chain.js";
import { short, ID_API } from "./identity.js";

export const SECTION = { id: "history", title: "History" };

// How many rows each list is asked for, and how many the section shows.
export const OWN_PAGE = 20;
export const WALLET_PAGE = 10;
export const SHOWN = 10;

// Done's two hover words.
export const IN_BLOCK = "In a block";
export const IN_FINAL = "In a block, and final";

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const isWallet = (a) => /^0x[0-9a-f]{40}$/.test(lc(a));
const idOf = (ctx) => { const i = ctx && ctx.identity; return i && typeof i === "object" && i.data && typeof i.data === "object" ? i.data : i || {}; };
const principalOf = (ctx) => lc((ctx && ctx.principalId) || idOf(ctx).principalId);
const walletsOf = (ctx) => [...new Set((idOf(ctx).wallets || []).map(lc).filter(isWallet))];
const nowMs = (ctx) => { const n = Number(ctx && ctx.now); return !(n > 0) ? Date.now() : n < 1e12 ? n * 1000 : n; };
// A read's answer: the value, "gone" for a 404 (an account with nothing on
// the chain yet), "failed" for any other error, undefined while it is read.
function answerOf(v) {
  if (v === undefined) return undefined;
  if (v && typeof v === "object" && !Array.isArray(v) && v.error !== undefined) {
    const e = v.error, st = Number(v.status || (e && e.status));
    return st === 404 || /\b404\b|not.?found/i.test(String((e && (e.code || e.message)) || e)) ? "gone" : "failed";
  }
  return v === null ? "gone" : v;
}
const coming = (label) => h("div.idp-coming", h("span", label), h("span.idp-tag", tr("Coming")));

// ---------------------------------------------------------------- the reads
const keyOf = (a) => `txs:${a}`;
export function reads(ctx, data = {}) {
  const p = principalOf(ctx);
  if (!/^0x[0-9a-f]{64}$/.test(p)) return [];
  const first = [
    { key: keyOf(p), url: `/api/v1/chain/account/${p}/txs?limit=${OWN_PAGE}` },
    ...walletsOf(ctx).map((w) => ({ key: keyOf(w), url: `/api/v1/chain/account/${w}/txs?limit=${WALLET_PAGE}` })),
  ];
  // a second round: the identity of each other wallet the shown rows name,
  // so it goes by its handle where it has one
  const own = new Set([p, ...walletsOf(ctx)]), others = new Set();
  for (const t of mergedRows(ctx, data).rows.slice(0, SHOWN)) for (const a of [t.from, t.to]) if (isWallet(a) && !own.has(lc(a))) others.add(lc(a));
  // and each shown rating's and detail's decoded change (the list carries
  // none), then the identity a rating went to, by its handle
  const shown = mergedRows(ctx, data).rows.slice(0, SHOWN);
  const ops = shown.filter((t) => OP_KINDS.includes(lc(t.kind)) && !t.op).map((t) => ({ key: `tx:${lc(t.id)}`, url: `/api/v1/chain/tx/${lc(t.id)}` }));
  const rated = new Set();
  for (const t of shown) { const o = opOf(t, data); if (o && o.target_kind === "identity" && /^0x[0-9a-f]{64}$/.test(lc(o.target)) && lc(o.target) !== p) rated.add(lc(o.target)); }
  // and the block up to whose day its received ratings may be missing,
  // for its day, where someone has rated it
  const from = missFrom(ctx, data);
  return [...first, ...[...others].map((a) => ({ key: `who:${a}`, url: `${ID_API}/identities/by-wallet/${a}?at=head` })), ...ops,
    ...[...rated].map((x) => ({ key: `who:${x}`, url: `${ID_API}/identities/${x}?at=head` })),
    ...(from ? [{ key: "from", url: `/api/v1/chain/block/${from}`, every: 3_600_000 }] : [])];
}
// The block a list gives (txhistory.js fromOf), unless no one rated the
// identity: none of its ratings can be missing then.
const missFrom = (ctx, data) => { const n = mergedRows(ctx, data).from; return n && !unrated(idOf(ctx)) ? n : null; };
// The kinds whose list row says too little without its decoded change: a
// rating (who and how much) and a detail (which one).
export const OP_KINDS = ["0x0701", "0x0131", "0x0103"];
// A row's decoded change: its own, else the one the section read for it.
function opOf(t, data) {
  if (t && t.op && typeof t.op === "object") return t.op;
  const v = (data || {})[`tx:${lc(t && t.id)}`];
  const d = v && typeof v === "object" && v.error === undefined ? (v.op ? v : v.data && v.data.op ? v.data : null) : null;
  return d ? d.op : null;
}
const withOp = (t, data) => { const o = opOf(t, data); return o && !t.op ? { ...t, op: o } : t; };

// ---------------------------------------------------------------- one list
// Newer first: one no block holds yet before any in a block, then by the
// block's time, its height and the place in the block.
const place = (t) => (t.block ? [Number(t.block.time) || 0, Number(t.block.height) || 0, Number(t.block.position) || 0] : [Infinity, 0, 0]);
const newer = (a, b) => { const x = place(a), y = place(b); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return y[i] - x[i]; return 0; };
// Every account's rows as one list, each transaction once. Past the oldest
// row of a list that has more, another list's rows could hide rows not yet
// read, so the list stops there. { rows, failed, reading, more, own,
// complete, from }: complete when every list said so with no more pages
// (a 404 is nothing only for a wallet: the note above txhistory.js
// fromOf), and from, the latest block a list gives before which received
// ratings may be missing.
export function mergedRows(ctx, data) {
  const p = principalOf(ctx), byId = new Map();
  let edge = null, more = false, failed = 0, reading = 0, own = null, ownFailed = false, complete = true, from = null;
  for (const a of [p, ...walletsOf(ctx)]) {
    const v = answerOf((data || {})[keyOf(a)]);
    if (v === undefined) { reading++; complete = false; continue; }
    if (v === "failed") { failed++; complete = false; if (a === p) ownFailed = true; continue; }
    if (v === "gone" ? a === p : !completeOf(v) || v.more) complete = false;
    if (v !== "gone") from = laterOf(from, fromOf(v));
    const txs = v === "gone" ? [] : (Array.isArray(v.transactions) ? v.transactions : []).filter((t) => t && typeof t.id === "string");
    if (a === p) own = { txs, more: v !== "gone" && !!v.more };
    for (const t of txs) if (!byId.has(lc(t.id))) byId.set(lc(t.id), t);
    if (v !== "gone" && v.more && txs.length) {
      more = true;
      const last = txs[txs.length - 1];
      if (last.block && (!edge || newer(last, edge) < 0)) edge = last;
    }
  }
  const all = [...byId.values()].sort(newer);
  const rows = edge ? all.filter((t) => newer(t, edge) <= 0) : all;
  return { rows, failed, ownFailed, reading, more: more || rows.length < all.length, own, complete, from };
}

// ---------------------------------------------------------------- the words
// The record's context (records.js txRecord): the chain's unit, this
// identity's accounts as "you" only on your own identity, the identity by
// its handle.
export function recordCtx(ctx, data = {}) {
  const p = principalOf(ctx), own = new Set([p, ...walletsOf(ctx)]), I = idOf(ctx);
  // other wallets' identities, as the second round read them
  const idOfWallet = new Map(), handles = new Map();
  for (const [k, v] of Object.entries(data || {})) {
    if (!k.startsWith("who:")) continue;
    const d = v && typeof v === "object" && v.data && typeof v.data === "object" ? v.data : null;
    if (d && /^0x[0-9a-f]{64}$/.test(lc(d.principalId))) { idOfWallet.set(k.slice(4), lc(d.principalId)); if (d.handle) handles.set(lc(d.principalId), displayHandle(d.handle)); }
  }
  const handle = typeof I.handle === "string" && I.handle ? displayHandle(I.handle) : null;
  return {
    unit: (ctx && ctx.currency) || "$fake6529",
    mine: (a) => !!(ctx && ctx.mine) && own.has(lc(a)),
    name: (a) => (lc(a) === p ? { handle, kind: "identity" } : handles.has(lc(a)) ? { handle: handles.get(lc(a)), kind: "identity" } : null),
    href: accountHref,
    now: nowMs(ctx),
    timeOf: (ms) => whenHere(Math.floor(Number(ms) / 1000)),
    principal: p, ownWallets: new Set(walletsOf(ctx)), mineView: !!(ctx && ctx.mine), idOfWallet,
  };
}
// Where a list row's record says something untrue: the list carries no
// decoded change, so records.js falls back to words that don't hold for
// every change of the kind. These say what every one of them did.
//   0x0105 "set new signing rules; a looser rule waits before it applies":
//          also a first protection and a lowered limit, which apply at once
//   0x0103 "claimed a handle": also a change of handle, so "set"
//   0x0131 "set a detail": a detail added or changed
//   0x0905 "claimed {its} awards": the amount, where the row carries it
const FIXED = {
  "0x0105": (t, you) => (!isWallet(t.from) ? "changed {its} identity's signing rules" : you ? `set who signs for ${short(t.from)}, its daily limit and its recovery` : `set who signs for its wallet ${short(t.from)}, its daily limit and its recovery`),
  "0x0905": (t, you, C) => (t.amount != null && /^\d+$/.test(String(t.amount)) ? `claimed ${amount(t.amount)}${C.unit ? ` ${C.unit}` : ""}` : null),
  "0x0103": () => "set {its} handle",
  "0x0131": () => "set a detail on {its} identity",
};
const PRONOUN = { its: ["its", "your"] };
// A rating with its decoded change: "rated lanternfish +500 in Memes".
function ratedWords(o) {
  const v = String(o.value == null ? "" : o.value);
  if (!/^-?\d+$/.test(v) || o.target_kind !== "identity" || typeof o.target !== "string") return null;
  const n = BigInt(v), num = `${n > 0n ? "+" : n < 0n ? "-" : ""}${(n < 0n ? -n : n).toLocaleString("en-US")}`;
  const what = o.matter === "nic" ? " NIC" : o.category_name ? ` in ${o.category_name}` : " REP";
  return n === 0n ? ["took back a rating of ", { acct: o.target }] : ["rated ", { acct: o.target }, ` ${num}${what}`];
}
// A row's record, with the fixed words where they apply.
export function rowRecord(t, C) {
  const rec = txRecord(t, C);
  // a handle set, by its name where the change is decoded
  if (lc(t.kind) === "0x0103" && t.op && typeof t.op.handle === "string" && t.op.handle && rec.outcome === "done") {
    const cut = rec.words.indexOf(" "), you = !!(C.mine && C.mine(lc(t.from)));
    if (cut >= 0) return { ...rec, words: [...rec.words.slice(0, cut), " ", tr`set ${you ? "your" : "its"} handle to ${displayHandle(t.op.handle)}`, "."] };
  }
  if (lc(t.kind) === "0x0701" && t.op && rec.outcome === "done") {
    const said = ratedWords(t.op), cut = rec.words.indexOf(" ");
    if (said && cut >= 0) return { ...rec, words: [...rec.words.slice(0, cut), " ", ...said, "."] };
  }
  const fix = FIXED[lc(t.kind)];
  if (!fix || t.op || rec.outcome !== "done") return rec;
  const cut = rec.words.indexOf(" ");
  if (cut < 0) return rec;
  const you = !!(C.mine && C.mine(lc(t.from)));
  const said = fix(t, you, C);
  if (!said) return rec;
  const text = said.replace(/\{its\}/g, () => PRONOUN.its[you ? 1 : 0]);
  return { ...rec, words: [...rec.words.slice(0, cut), " ", text, "."] };
}
// Where it is: Done once a block holds it, with whether that block is
// final on hover; else the state's own words.
export function stateChip(t, rec) {
  if (rec.state && rec.state.done) {
    const fin = rec.state.key === "final" || !!(t.block && t.block.final);
    return h("span.idm-done", { title: fin ? IN_FINAL : IN_BLOCK, "aria-label": tr`Done. ${fin ? IN_FINAL : IN_BLOCK}.` }, icon("checkc", "g"), tr("Done"));
  }
  return h("span.idm-state", rec.state ? rec.state.words : tr("Not known here"));
}
// On another identity's page its own wallets go by its name: each part
// that is one of them stands for the identity.
// Another wallet goes by its identity's name where the node knows it.
function byHandle(rec, C) {
  if (!C.ownWallets) return rec;
  const as = (p) => {
    if (!p || typeof p !== "object") return p;
    const a = String(p.acct || "").toLowerCase();
    if (!C.mineView && C.ownWallets.has(a)) return { ...p, acct: C.principal };
    if (C.idOfWallet && C.idOfWallet.has(a) && !C.ownWallets.has(a)) return { ...p, acct: C.idOfWallet.get(a) };
    return p;
  };
  return { ...rec, words: rec.words.map(as) };
}
// The same words twice in a row in one block (two details set at once,
// neither decoded): shown once.
function onceEach(rows, C) {
  const out = [];
  let last = null;
  for (const t of rows) {
    const k = `${t.block ? t.block.height : "-"}|${sentence(byHandle(rowRecord(t, C), C), C)}`;
    if (k !== last) out.push(t);
    last = k;
  }
  return out;
}
// A handle as a name, without the @ the records put before it.
const AT = /(^|\s)@(?=\w)/g;
const noAt = (nodes) => nodes.map((n) => {
  if (typeof n === "string") return n.replace(AT, "$1");
  if (n && n.tagName === "A" && /^@\w/.test(n.textContent)) n.textContent = n.textContent.slice(1);
  return n;
});
const NO_DEVICE = (rec) => ({ ...rec, words: rec.words.map((w) => (typeof w === "string" ? w.replace(", set by a signed-in device", "") : w)) });
function row(t, C) {
  const rec = NO_DEVICE(byHandle(rowRecord(t, C), C));
  const when = t.block && Number(t.block.time) ? whenHere(Math.floor(Number(t.block.time) / 1000)) : null;
  return h("li.idm-tx",
    h("span.idm-txm", h("span.idm-txw", noAt(partsNodes(rec.words, C))), h("span.idm-txst", when ? h("span.sub", when) : null, stateChip(t, rec))),
    h("a.idm-open", { href: txHref(t.id), "data-nav": "", "aria-label": tr`Its record: ${sentence(rec, C).replace(AT, "$1")}` }, tr("Record"), icon("arrow", "g")));
}

// ---------------------------------------------------------------- the section
export function render(ctx, data) {
  const p = principalOf(ctx);
  if (!/^0x[0-9a-f]{64}$/.test(p)) return null;
  const C = recordCtx(ctx, data);
  const { rows, failed, ownFailed, reading, complete } = mergedRows(ctx, data);
  const accounts = 1 + walletsOf(ctx).length;
  const you = !!(ctx && ctx.mine);
  // the block's day once its read answers, by the block where it failed
  const from = missFrom(ctx, data), at = from ? answerOf((data || {}).from) : undefined;
  const missing = from && at !== undefined ? h("p.cap", mayBeMissing(from, typeof at === "object" ? blockTimeOf(at) : null, you ? "you" : "it")) : null;
  const seeAll = you ? h("a.idm-more", { href: HISTORY_PATH, "data-nav": "" }, tr("All your transactions"), icon("arrow", "g"))
    : null; // another identity's page links to Chain under its name
  if (failed === accounts) return h("div.card.idp-card.idm.idm-history", h("p.cap", tr("This validator didn't answer for these transactions. Try again in a minute.")));
  if (!rows.length && reading) return h("div.card.idp-card.idm.idm-history", h("p.loading", tr("Reading transactions…")));
  // which reads failed, said as they are: the identity's own list, its wallets', or both
  const walletsFailed = failed - (ownFailed ? 1 : 0), whose = you ? "your" : "its";
  const failWords = ownFailed && walletsFailed ? `Some of ${whose} identity's and wallets' transactions couldn't be read.`
    : ownFailed ? `Some of ${whose} identity's transactions couldn't be read.` : walletsFailed ? `Some of ${whose} wallets' transactions couldn't be read.` : null;
  return h("div.card.idp-card.idm.idm-history",
    h("div.idm-block",
      h("h3.idm-sub", tr("Recent transactions")),
      rows.length ? h("ul.idm-txs", onceEach(rows.slice(0, SHOWN).map((t) => withOp(t, data)), C).map((t) => row(t, C)))
        : failed ? null : h("p.small.m0", complete ? NO_TXS : noneListed(you ? "you" : "this identity")),
      missing,
      failWords ? h("p.cap", failWords) : null,
      reading && rows.length ? h("p.loading", tr("Reading more…")) : null,
      seeAll),
    null);
}
