import { tr } from "./language.js";
// The block explorer (rc.19; 14 Nov 2026: "the chain page is the
// natural page for the block by block table — and block explorer etc"):
// search in Chain's Blocks heading, and a page for a block, a transaction
// and an account, under Chain. Every figure is the node's: GET
// /api/v1/chain/find, /chain/block/{height|root}, /chain/tx/{id},
// /chain/account/{account} and its /transfers (node-api chain/explorer.rs).
// Nothing is looked up anywhere else. An account shows as its address, an
// identity by its handle where the node's own identity route gives one
// (else its ID), a key by its 8-digit code, and this computer's own as
// "You". What the node didn't record (a result, a block's votes, when a
// block became final, a day's award) the page says it didn't record, never
// showing it as done or failed (PLAN.md, "Exact, and not"). A transaction,
// and each row of an account's history, is a record in plain words
// (records.js).

import { h, s, icon, dayDate, fmt, plural, short, getJson, copyText, lineOr, UNREAD } from "./lib.js";
import { displayHandle, amount, feeAmount, units, receiptId, parseAmount } from "./chain.js";
import { objectId, currencyOfId } from "./ids.js";
import { keycode } from "./picture.js";
import { explorerApprovals } from "./wallet-words.js";
import { txRecord, transferRecord, returnRecord, partsNodes, isIdentity, exact, exactAt, assetOf, namedIn, recordAccounts, fillOutcomeWords, batchPayments } from "./records.js";
import { DONE, seenBlock, waitNote, memo } from "./txstate.js";
import { providerRecord, providerOf } from "./providers.js";
import { opDetails, noDetails } from "./txdetails.js";
import { modelRecord, modelIdOfTx } from "./models.js";

const DAY_MS = 86400000;
const NB = " ";

// ---------------------------------------------------------------- addresses
// The explorer's pages: /chain/block/{height or 0x root}, /chain/tx/{0x id},
// /chain/account/{0x + 40 or 64 hex} and /chain/find?q=. Their parent is
// Chain (lib.js backParent). Every link is built here, under /chain/ or
// /awards/, so no answer can make one lead anywhere else.
export const blockHref = (x) => (x == null || x === "" ? null : `/chain/block/${String(x).toLowerCase()}`);
export const txHref = (id) => (id ? `/chain/tx/${String(id).toLowerCase()}` : null);
export const accountHref = (a) => (a ? `/chain/account/${String(a).toLowerCase()}` : null);
export const findHref = (q) => `/chain/find?q=${encodeURIComponent(q)}`;

export function explorerOf(p) {
  let m;
  if (p === "/chain/find") return { page: "find", id: null };
  if ((m = /^\/chain\/block\/(\d{1,15})$/.exec(p || ""))) return { page: "block", id: String(Number(m[1])) };
  if ((m = /^\/chain\/block\/(0x[0-9a-fA-F]{64})$/.exec(p || ""))) return { page: "block", id: m[1].toLowerCase() };
  if ((m = /^\/chain\/tx\/(0x[0-9a-fA-F]{64})$/.exec(p || ""))) return { page: "tx", id: m[1].toLowerCase() };
  if ((m = /^\/chain\/account\/(0x(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64}))$/.exec(p || ""))) return { page: "account", id: m[1].toLowerCase() };
  return null;
}
export const isExplorerPath = (p) => explorerOf(p) != null;

// The page's query (app.js keeps it as S.search): /chain/find's q, and
// Chain's proposer filter.
export const queryOf = (S, k) => { try { return new URLSearchParams((S && S.search) || "").get(k); } catch (_) { return null; } };

const chainToday = (c) => (c && c.head ? Math.floor(c.head.time / DAY_MS) : null);
// A day's blocks on Chain, optionally only one account's: today's is /chain.
export function dayBlocksHref(S, d, proposer) {
  const base = d === chainToday(S.chain) ? "/chain" : `/chain/day/${d}`;
  return `${base}${proposer ? `?proposer=${String(proposer).toLowerCase()}` : ""}#blocks`;
}

// ---------------------------------------------------------------- words
const hms = (ms) => new Date(ms).toISOString().slice(11, 19);
const hm = (ms) => new Date(ms).toISOString().slice(11, 16);
const dayOf = (ms) => Math.floor(ms / DAY_MS);
// "7 min 30 s", "45 s", "2 h 5 min"
export function span(ms) {
  const t = Math.max(0, Math.round(ms / 1000));
  if (t < 60) return `${t} s`;
  if (t < 3600) return t % 60 ? `${Math.floor(t / 60)} min ${t % 60} s` : `${t / 60} min`;
  const m = Math.round((t % 3600) / 60);
  return m ? `${Math.floor(t / 3600)} h ${m} min` : `${Math.floor(t / 3600)} h`;
}
const ORD = ["first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth"];
const nth = (i) => ORD[i] || `number ${i + 1}`;
const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
const cur = (S) => (S.chain && S.chain.currency ? S.chain.currency.symbol : "");
// A transfer's unit: its asset's symbol, else the chain's (records.js
// assetOf: a created asset at its own places, called a community asset).
const unitOf = (S, t) => assetOf(t.asset, cur(S)).sym;
const amountOf = (t) => (t.amount != null ? exactAt(t.amount, assetOf(t.asset).d) : "");
// A created asset's own page (assets.js), where its ID is checked and its
// supply shown: an ID is 0x and 64 hex digits.
const assetHref = (id) => (/^0x[0-9a-fA-F]{64}$/.test(String(id || "")) ? `/asset/${String(id).toLowerCase()}` : null);
// A work's name where the page has read it: who made it (nft.js names it
// the same way); null for its short ID.
const workByName = (C, id) => {
  const w = C.work ? C.work(id) : null;
  if (!w || !w.creator) return null;
  const n = C.name ? C.name(w.creator) : null;
  return `A work by ${n && n.handle ? `@${displayHandle(n.handle)}` : `identity ${short(w.creator)}`}`;
};
// A work's and a collection's own pages (nft.js).
const workPath = (id) => `/nft/work/${String(id).toLowerCase()}`;
const collectionPath = (id) => `/nft/collection/${String(id).toLowerCase()}`;
// An amount too small for two decimals (a base fee a unit): its first two
// significant digits.
export function fine(u) {
  const v = units(u);
  if (v === 0n) return "0";
  for (let dp = 2; dp <= 18; dp++) if (v >= 10n ** BigInt(18 - dp + 1)) return amount(u, { dp, mode: "round" });
  return amount(u, { dp: 18 });
}
// A key's share of its account's weight, 0 to 10,000: whole percents, else
// one decimal rounded down (never 100% short of it), two under 1%.
export function share(bp) {
  const n = Number(bp);
  if (!isFinite(n)) return "–";
  if (n % 100 === 0) return `${n / 100}%`;
  return n < 100 ? `${(n / 100).toFixed(2)}%` : `${(Math.floor(n / 10) / 10).toFixed(1)}%`;
}

// ---------------------------------------------------------------- whose
// This computer's account: its awards' account, else the wallet the node
// names for it. The node's own `own` marks win where it gives them.
const youAcct = (S) => (S.awards && S.awards.account) || (S.chainMe && S.chainMe.wallet) || null;
const same = (a, b) => !!a && !!b && String(a).toLowerCase() === String(b).toLowerCase();
export const isMine = (S, acct, own) => own === true || (own == null && same(acct, youAcct(S)));
// An account as the pages link it: "You", or its short form in mono.
function who(S, a, own, o = {}) {
  if (!a) return h("span.exdim", "–");
  const href = accountHref(a);
  if (isMine(S, a, own)) return h("a.exyou", { href, "data-nav": "" }, o.lower ? "you" : tr("You"));
  return h("a.mono", { href, "data-nav": "", title: a }, short(a));
}
// An account in full: "You" and the address, an identity's handle and its
// ID, or the address alone, linked.
function whoFull(S, a, own) {
  if (!a) return unrec("–");
  if (isMine(S, a, own)) return [h("a.exyou", { href: accountHref(a), "data-nav": "" }, tr("You")), " ", h("span.mono.exdim", a)];
  const hd = handleOf(S, a);
  if (hd) return [h("a", { href: accountHref(a), "data-nav": "" }, `@${hd}`), " ", h("span.mono.exdim", a)];
  return h("a.mono", { href: accountHref(a), "data-nav": "" }, a);
}
const ownSide = (t, side) => (t.own === side ? true : null);
const link = (href, kid) => (href ? h("a", { href, "data-nav": "" }, kid) : kid);
const copyLink = (text, what) => h("button.linkbtn.copy", { type: "button", "aria-label": tr`Copy ${what}`, onclick: async (e) => {
  const b = e.currentTarget;
  const ok = await copyText(text);
  b.lastChild.textContent = ok ? tr("Copied") : tr("Select and copy");
} }, icon("copy", ""), h("span", tr("Copy")));
const okMark = (w = "Done") => h("span.exok", icon("check", ""), w);
const badMark = (w = "Failed") => h("span.exbad", icon("stop", ""), w);
const unrec = (w = "Not recorded") => h("span.exdim", w);
// A table's row that can't be read (lib.js lineOr): its first cell, the
// words, and the rest of its `n` cells empty.
const unreadRow = (first, n) => [first, unrec(UNREAD), ...Array(n - 2).fill("")];

// The page's frame: the Chain tab's, with its own title.
function wrap(title, ...kids) {
  return { top: { on: "chain" }, tab: "chain", title, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)) };
}
const loading = (t) => h("p.loading", t);
// A page for what the node doesn't hold: what was asked, plainly. Back to
// Chain is the page's own Back.
function notHere(label, h1, lede) {
  return h("section.exnone", h("div.eyebrow1.mb12", h("span.label", label)), h("div", { "data-answer": "" }, h("h1.h1", h1), lede ? h("p.lede", lede) : null));
}
// The hero of a detail page: the words at the left, the graphic at the right.
function hero(o) {
  const eyebrow = h("div.eyebrow1", h("span.label", o.label), o.tags);
  return h("section.hero.chhero.exhero", h("div.htext.exhead", eyebrow, h("div", { "data-answer": "" }, h("h1.h1", o.h1), o.lede ? h("p.lede", o.lede) : null), o.under || null), o.fig || null);
}
const tag = (words, cls, ic) => h("span", { class: `tag${cls ? " " + cls : ""}` }, ic ? icon(ic, "g") : null, words);
// A section of a detail page: its plain name, a count beside it, a link at its right.
function section(o, ...kids) {
  return h("section", { class: "exsec", id: o.id || null }, h("div.exsec-head", h("h2", o.name, o.count != null ? h("span", fmt(o.count)) : null), o.link || null), kids);
}
// A table in a card, as Chain's block table: its header, then its rows.
// cols: [label, class]; rows: [cells], a row's own class first when it is a
// string or null.
function table(cols, rows, label) {
  // the last column a phone shows keeps the card's padding at its right
  const last = cols.map(([, c]) => !/\bph-hide\b/.test(c || "")).lastIndexOf(true);
  const cls = cols.map(([, c], i) => [c, i === last && i !== cols.length - 1 ? "ph-last" : null].filter(Boolean).join(" ") || null);
  return h("div.card.extable", h("table.table", { "aria-label": label },
    h("thead", h("tr", cols.map(([w], i) => h("th", { class: cls[i], scope: "col" }, w)))),
    h("tbody", rows.map((r) => {
      const own = typeof r[0] === "string" || r[0] === null;
      return h("tr", { class: own ? r[0] : null }, (own ? r.slice(1) : r).map((x, i) => h("td", { class: cls[i] }, x)));
    }))));
}
// A card of names and values (the block's header, a transaction's details).
const dl = (rows, cls) => h("div.card.exdlcard", h(`dl.exdl${cls ? "." + cls : ""}`, rows.filter(Boolean).map(([k, v, small]) => h("div", h("dt", k), h("dd", v, small ? h("small", small) : null)))));
const facts = (...items) => h("dl.chfacts", items.filter(Boolean).map(([k, v, sub]) => h("div", h("dt", k), h("dd", v, sub ? h("span", sub) : null))));
const button = (words, onclick) => h("button.btn.btn-ghost.btn-sm.exmore", { type: "button", onclick }, words);

// The three widths every drawing comes in, as Chain's strip (app.css shows
// one): its words stay at 12 px or more.
const WIDTH = { w: 520, m: 416, n: 300 };

// ---------------------------------------------------------------- reads
const ex = (S) => S.ex || (S.ex = { block: {}, tx: {}, account: {}, transfers: {}, seen: {}, find: {}, names: {}, pool: {}, assets: {}, works: {}, receipts: {}, fill: {} });

// The receipts a 6529 NFT issue or send that ran could have opened, by
// their IDs (chain.js receiptId: the transaction's k-th, from 1 in its
// body's order). A send opens one at most; an issue one an entry of
// counted units that waits and one a numbered unit that waits, so the
// issue's count needs its work's read. None until then, or for a
// transaction that didn't run.
const MOST_MINT_UNITS = 16;
const receiptIdsOf = (X, t) => {
  const o = t && t.op;
  if (!o || !t.id || !t.result || t.result.ok !== true) return [];
  let n = 0;
  if (o.type === "nft_transfer") n = 1;
  else if (o.type === "nft_mint" && Array.isArray(o.mints) && typeof o.work === "string") {
    const w = X.works[o.work.toLowerCase()];
    const numbered = w && w.numbered ? w.numbered[o.class_index] : undefined;
    if (numbered === true) n = Math.min(MOST_MINT_UNITS, o.mints.reduce((sum, m) => sum + Number(m.quantity), 0));
    else if (numbered === false) n = o.mints.length;
  }
  return Array.from({ length: n }, (_, i) => ridOf(t.id, i + 1));
};
// each ID worked out once, as a page is drawn again and again
const RIDS = new Map();
const ridOf = (id, k) => {
  const key = `${id}:${k}`;
  if (!RIDS.has(key)) {
    if (RIDS.size > 4096) RIDS.clear();
    RIDS.set(key, receiptId(id, k));
  }
  return RIDS.get(key);
};

// The slots around a block: eight either side, up to the head's (the
// block route's `around`).
export const AROUND = 8;
const TRANSFERS = 20;
const findUrl = (q) => `/api/v1/chain/find?q=${encodeURIComponent(q)}`;
const TERMINAL = new Set(["final", "failed", "refused", "expired", "replaced"]);

// Back and Forward can return before the next poll. A transaction may
// have lost its block in the meantime. Start the next visit with a fresh
// pair of reads, even when the last visit still has an answer on the way.
export function leaveTransaction(S, last) {
  const E = explorerOf(S.path);
  if (E?.page !== "tx" || !S.ex) return;
  const X = S.ex;
  const t = X.tx[E.id];
  // Remember just one link in this tab. A visit to it reads the
  // transaction again. Never carry over a balance or a payment status.
  if (t?.kind === "0x0b10" || X.opening?.tx === E.id) {
    X.opening = t?.id === E.id && paymentPlanAt(S.chain, X.fundingOps, t) ?
      { network: S.chain.network_id, tx: E.id, payment: objectId(E.id, 0, 0x0b10) } : null;
  }
  delete last["exTx:" + E.id];
  delete last["exPool:" + E.id];
  if (custodyKind(t)) delete last["exCustody:" + custodyKey(t)];
  if (t?.block) delete last["exFill:" + [E.id, t.block.root, t.state].join(":")];
  delete X.tx[E.id];
  delete X.pool[E.id];
  X.custody = {};
  X.fill = {};
  X.visit = {};
}

// app.js's reads for an explorer page: the chain (for what is final and
// today), whose account is this computer's, and the page's own answer,
// again while it can still change. A page is drawn again only when an
// answer differs from the last.
export function explorerReads(S, get) {
  const E = explorerOf(S.path);
  if (!E) return;
  const X = ex(S);
  const keep = (o, k, v) => {
    if (o[k] !== undefined && JSON.stringify(o[k]) === JSON.stringify(v)) return;
    o[k] = v;
    S.chainSeq = (S.chainSeq || 0) + 1;
  };
  const put = (o, k) => (v) => keep(o, k, v);
  const none = (o, k) => (e) => { if (e && (e.status === 404 || e.status === 400)) keep(o, k, null); };
  get("chain", "/api/v1/chain", 10000, put(S, "chain"), (e) => { if (e && e.status === 404) keep(S, "chain", null); });
  get("awards", "/api/v1/awards", 60000, put(S, "awards"), () => {});
  get("chainMe", "/api/v1/chain/me", 60000, put(S, "chainMe"), (e) => { if (e && e.status === 404) keep(S, "chainMe", null); });
  if (E.page === "block") {
    const b = X.block[E.id];
    // a final block whose slots after it are final too changes no more
    const settled = !!b && b.state === "final" && !!b.around && b.around.every((x) => x.final) && b.around.some((x) => x.slot >= b.slot + AROUND);
    get(`exBlock:${E.id}`, `/api/v1/chain/block/${E.id}`, settled ? 300000 : 10000, put(X.block, E.id), none(X.block, E.id));
    if (b) readNames(X, get, keep, (b.transactions || []).flatMap((t) => [t.from, t.to]));
  } else if (E.page === "tx") {
    const t = X.tx[E.id];
    const visit = X.visit;
    const current = (fn) => (value) => {
      if (visit === X.visit) fn(value);
    };
    function replace(row) {
      if (custodyKind(t) && (!row || custodyKey(row) !== custodyKey(t))) X.custody = {};
      keep(X.tx, E.id, row);
    }
    // one neither the chain nor the pool has: again every 30 s, as it may
    // still come (another validator's, not passed on yet)
    const slow = t === null && X.pool[E.id] === null;
    // Failed transactions can leave a block too. Recheck them until final.
    const settled = t && TERMINAL.has(t.state) && (t.state !== "failed" || t.block?.final === true);
    function unavailable() {
      replace(null);
      keep(X.pool, E.id, { status: "unavailable" });
    }
    get(`exTx:${E.id}`, `/api/v1/chain/tx/${E.id}`, settled ? 300000 : slow ? 30000 : 5000,
      current((row) => {
        if (row?.id === E.id) replace(row);
        else unavailable();
      }), current((e) => {
        if (e && (e.status === 400 || e.status === 404)) replace(null);
        else unavailable();
      }));
    // the handles of its signer, its recipient and the identities its
    // record names (records.js namedIn: a merge's identities;
    // recordAccounts: a proxy's holders, a rating's)
    if (t) readNames(X, get, keep, [t.from, t.to, ...namedIn(t), ...recordAccounts(t)]);
    // a created asset's change (rule version 12): the asset, once, for its
    // symbol and places, so the record says which asset and how much
    const aid = t && t.kind !== "transfer" && t.op && typeof t.op.asset === "string" && /^0x[0-9a-fA-F]{64}$/.test(t.op.asset) ? t.op.asset.toLowerCase() : null;
    if (aid) {
      get(`exAsset:${aid}`, `/api/v1/chain/id/assets/${aid}?at=head`, 300000, (v) => {
        const a = v && v.data;
        keep(X.assets, aid, a && typeof a === "object" ? { symbol: a.symbol, decimals: a.decimals, kind: a.kind } : null);
      }, none(X.assets, aid));
    }
    // a 6529 NFT change (rule version 12): its work, once, for who made it,
    // and that identity's name, so the record and the Work row name it
    const wid = t && t.kind !== "transfer" && t.op && typeof t.op.work === "string" && /^0x[0-9a-fA-F]{64}$/.test(t.op.work) ? t.op.work.toLowerCase() : null;
    if (wid) {
      get(`exWork:${wid}`, `/api/v1/chain/id/works/${wid}?at=head`, 300000, (v) => {
        const d = v && v.data;
        const numbered = Object.fromEntries((d && Array.isArray(d.classes) ? d.classes : []).map((c) => [c.classIndex, c.numbering === "NUMBERED"]));
        keep(X.works, wid, d && typeof d === "object" && Array.isArray(d.creators) && d.creators[0] ? { creator: String(d.creators[0]).toLowerCase(), bornMs: d.bornMs, numbered } : null);
      }, none(X.works, wid));
      const w = X.works[wid];
      if (w && w.creator) readNames(X, get, keep, [w.creator]);
    }
    if (t?.kind === "0x0b10" && t.state === "final" && t.result?.ok === true && t.block?.final) {
      get("fundingOps", "/api/v1/chain/id/ops", 10000, put(X, "fundingOps"), () => keep(X, "fundingOps", null));
    } else delete X.fundingPlan;
    if (custodyKind(t) && t.id === E.id && fullId(t.block?.root) && t.result && ["in_block", "final", "failed"].includes(t.state)) {
      const key = custodyKey(t);
      const map = X.custody ||= {};
      const update = (v) => {
        if (map === X.custody) keep(map, key, v?.data || null);
      };
      get("exCustody:" + key, poolUrl(E.id), 5000, update, () => update(null));
    }
    // what an issue or a send left waiting for a claim: each receipt it
    // could have opened, read by its ID, so the record says exactly what
    // still waits (none once claimed or gone back)
    for (const rid of receiptIdsOf(X, t)) {
      get(`exReceipt:${rid}`, `/api/v1/chain/id/receipts/${rid}?at=head`, 60000, (v) => keep(X.receipts, rid, (v && v.data) || null), none(X.receipts, rid));
    }
    // a bid (rule version 14's market) in a block: what it bought at its
    // block's end, from the node's fills read, kept since it last started
    if (t && ["0x140e", "0x1420", "0x1421"].includes(t.kind) && t.block && t.result?.ok === true && ["in_block", "final"].includes(t.state)) {
      const url = t.kind === "0x1420" ? poolUrl(E.id) : fillUrl(E.id);
      const key = `${E.id}:${t.block.root}:${t.state}`;
      get(`exFill:${key}`, url, t.state === "final" ? 300000 : 10000, current((v) => keep(X.fill, key, v?.data || null)), current(() => keep(X.fill, key, null)));
    }
    // an AI provider's change: the provider's record at the head, for the
    // keys a list stopped (providers.js providerRecord)
    const pa = providerOf(t);
    if (pa) get(`exProv:${pa}`, `/api/v1/chain/id/providers/${pa}?at=head`, 60000, (v) => keep(X.prov || (X.prov = {}), pa, (v && v.data) || null), (e) => { if (e && e.status === 404) keep(X.prov || (X.prov = {}), pa, null); });
    // a listing or a withdrawal: the entry at the head, for its number and
    // whether it is listed now (models.js modelRecord)
    const mid = t && t.op ? modelIdOfTx(t) : null;
    if (mid) get(`exModel:${mid}`, `/api/v1/chain/id/models/${mid}?at=head`, 60000, (v) => keep(X.model || (X.model = {}), mid, (v && v.data) || null), (e) => { if (e && e.status === 404) keep(X.model || (X.model = {}), mid, null); });
    // one no block holds yet: whether this validator's pool holds it (the
    // identity routes' tx, which answers for any type), so the page a
    // signing screen links to says so in any tab and after a reload. Only a
    // 404 says the pool doesn't hold it; then it isn't asked again.
    if (t === null && X.pool[E.id] !== null) {
      get(`exPool:${E.id}`, poolUrl(E.id), 5000, current((v) => keep(X.pool, E.id, (v && v.data) || { status: "unknown" })),
        current((e) => keep(X.pool, E.id, e && e.status === 404 ? null : { status: "unanswered" })));
    }
  } else if (E.page === "account") {
    get(`exAcct:${E.id}`, `/api/v1/chain/account/${E.id}`, 15000, put(X.account, E.id), none(X.account, E.id));
    get(`exAcctTx:${E.id}`, `/api/v1/chain/account/${E.id}/transfers?limit=${TRANSFERS}`, 15000, (v) => { firstTransfers(X, E.id, v); keep(X.transfers, E.id, v); }, none(X.transfers, E.id));
    readNames(X, get, keep, [E.id, ...transferRows(X, E.id).map((r) => r.counterparty)]);
    // held transfers that came back unclaimed (backSection)
    if (backShown(S, E.id)) get(`exAcctBack:${E.id}`, `/api/v1/chain/account/${E.id}/txs?limit=${BACK_PAGE}`, 60000, put(X.back || (X.back = {}), E.id), none(X.back || (X.back = {}), E.id));
  } else {
    const q = asked(queryOf(S, "q") || "");
    if (q.kind === "ask") get(`exFind:${q.q}`, findUrl(q.q), 60000, put(X.find, q.q), none(X.find, q.q));
  }
}
// The handles of the identities a page names, from the node's own identity
// route (the chain's state, nothing else): at most NAMES a page, each read again
// every five minutes. One the node doesn't know, or a node without the
// route, leaves the identity named by its ID.
const NAMES = 20;
export const nameUrl = (p) => `/api/v1/chain/id/identities/${p}?at=head`;
export const poolUrl = (id) => `/api/v1/chain/id/tx/${id}`;
export const fillUrl = (id) => `/api/v1/chain/id/fills/${id}`;
function readNames(X, get, keep, accounts) {
  const ids = [...new Set(accounts.filter(isIdentity).map((a) => a.toLowerCase()))].slice(0, NAMES);
  for (const p of ids) {
    get(`exName:${p}`, nameUrl(p), 300000, (v) => keep(X.names, p, nameOf(v && v.data)),
      (e) => { if (e && (e.status === 404 || e.status === 400)) keep(X.names, p, null); });
  }
}
// What records need of the page: the chain's currency, this computer's
// account, the handles read, and where an account links.
// `seen`, `timeOf` and `now` for a transaction's state words (records.js): the
// blocks this tab saw transactions in (txstate.js), the times in UTC, as
// this tab writes them, and the node's time.
export const recCtx = (S) => ({ unit: cur(S), mine: (a, own) => isMine(S, a, own), name: (a) => ex(S).names[String(a).toLowerCase()] || null, href: accountHref, asset: (id) => ex(S).assets[String(id).toLowerCase()] || null, work: (id) => ex(S).works[String(id).toLowerCase()] || null,
  receipts: (t) => { const X = ex(S), ids = receiptIdsOf(X, t); return ids.length ? ids.map((rid) => X.receipts[rid]) : null; }, seen: memo(S), timeOf: (ms) => `${hm(ms)} UTC`, now: pageNow(S) });
// What the identity route says of a 64-digit account: its handle, and
// whether it is an identity (a person's) or a shared wallet; null for
// neither (its kind "other"). Not an identity where the route didn't say so.
export function nameOf(d) {
  if (!d || typeof d !== "object") return null;
  const kind = d.kind === "person" ? "identity" : d.kind === "shared" ? "shared" : null;
  if (!kind) return null;
  return { handle: typeof d.handle === "string" && d.handle ? d.handle : null, kind };
}
const handleOf = (S, a) => { const n = ex(S).names[String(a).toLowerCase()]; return n ? displayHandle(n.handle) : null; };

// Every transfer row read for an account, newest state kept: the first
// page as it refreshes and every older page "Show more" read, so a row the
// first page lets go of stays listed. A first page with nothing after it
// is the whole list; one that shares no row with those held leaves a gap
// between them: the list starts again from either.
// A row's key: its transaction's ID, and for a batch's payment (batch_of)
// its counterparty too, as a batch's rows share its ID.
const rowKey = (t) => (t.batch_of > 1 ? `${t.id}:${t.counterparty}` : t.id);
function seeTransfers(X, id, rows) {
  const m = X.seen[id] || (X.seen[id] = new Map());
  for (const t of rows || []) m.set(rowKey(t), t);
}
export function firstTransfers(X, id, page) {
  const m = X.seen[id], rows = (page && page.transfers) || [];
  if (m && m.size && (!page.more || !rows.some((t) => m.has(rowKey(t))))) {
    X.seen[id] = new Map();
    if (X.olderDone) delete X.olderDone[id];
    if (X.nextOf) delete X.nextOf[id];
  }
  seeTransfers(X, id, rows);
}

// ---------------------------------------------------------------- what the search box takes
const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
// A date the holder typed, as the node reads one (node_api::chain::
// day_of_text): 2026-11-14, 14 Nov, Nov 14, 14 Nov 2026, Nov 14 2026, and
// a weekday before it. Without a year, the latest such day up to `today`.
// A day number, or null.
export function dateOf(text, today) {
  const t = String(text || "").trim().toLowerCase().replace(/,/g, " ").replace(/\s+/g, " ").replace(/^(sun|mon|tue|wed|thu|fri|sat)[a-z]* /, "");
  let y = null, mo = null, d = null, m;
  if ((m = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(t))) { y = +m[1]; mo = +m[2] - 1; d = +m[3]; }
  else if ((m = /^(\d{1,2}) ([a-z]{3,9})(?: (\d{4}))?$/.exec(t))) { d = +m[1]; mo = MONTHS.indexOf(m[2].slice(0, 3)); y = m[3] ? +m[3] : null; }
  else if ((m = /^([a-z]{3,9}) (\d{1,2})(?: (\d{4}))?$/.exec(t))) { d = +m[2]; mo = MONTHS.indexOf(m[1].slice(0, 3)); y = m[3] ? +m[3] : null; }
  else return null;
  if (mo < 0 || mo > 11 || d < 1 || d > 31) return null;
  const at = (yy) => { const x = Date.UTC(yy, mo, d); return new Date(x).getUTCDate() === d ? Math.floor(x / DAY_MS) : null; };
  if (y != null) return at(y);
  const ty = new Date((today == null ? Math.floor(Date.now() / DAY_MS) : today) * DAY_MS).getUTCFullYear();
  const now = at(ty);
  return now != null && (today == null || now <= today) ? now : at(ty - 1);
}

// What a search asks: nothing; a date (the page shows its blocks itself);
// a text the node's find route reads as typed, trimmed (digits, with
// commas, or hex with or without 0x); or one it can't.
export function asked(text, today) {
  const t = String(text || "").trim();
  if (!t) return { kind: "empty" };
  if (/^\d{1,3}(,\d{3})+$/.test(t)) return { kind: "ask", q: t.replace(/,/g, "") };
  if (/^\d{1,20}$/.test(t)) return { kind: "ask", q: t };
  if (/^(0[xX])?[0-9a-fA-F]{4,64}$/.test(t)) return { kind: "ask", q: t.toLowerCase() };
  const d = dateOf(t, today);
  if (d != null) return { kind: "day", day: d };
  return { kind: "bad" };
}
// The hex a prefix search reads, for "Starts with 5eed": with 0x, or with a
// letter a to f, and not a whole ID or address (FindText's rule: 8 hex
// digits are a key code and a prefix both).
function prefixOf(q) {
  const x = q.replace(/^0x/, ""), hex = /^0x/.test(q) || /[a-f]/.test(x);
  return hex && x.length >= 4 && x.length < 64 && x.length !== 40 ? x : null;
}

// The node's time, ms, where the page has it.
const pageNow = (S) => (S && typeof S.now === "function" ? Math.round(S.now() * 1000) : Date.now());
// A transaction's state in a word or two. A match carries no result, so
// it never says Done (txstate.js): the block's words.
const TX_WORD = { final: "Final", in_block: "In a block", failed: "Failed", waiting_for_block: "Not in a block yet", refused: "Not sent", expired: "Expired, not sent", replaced: "Replaced, not sent" };
const BLOCK_WORD = { final: "Final", safe: "Safe", not_final: "Not final yet", off_chain: "Not on the chain" };

// One match: where it opens, and its three parts (what it is, its value, a
// line under it). A kind this release doesn't know: null.
export function matchOf(S, m) {
  // final in green, the rest in grey
  const st = (w, ok) => h("b", { class: ok ? null : "open" }, w);
  switch (m.kind) {
    case "block": {
      const off = m.on_chain === false || m.state === "off_chain";
      return { href: blockHref(off ? m.root : m.height), k: "Block", v: fmt(m.height), num: true,
        sub: [short(m.root, 6, 4), " · ", off ? tr("Not on the chain") : st(BLOCK_WORD[m.state] || "On the chain", m.state === "final")] };
    }
    case "tx":
      return { href: txHref(m.id), k: "Transaction", v: short(m.id, 6, 4),
        sub: m.height == null ? TX_WORD[m.state] || tr("Not in a block yet") : [tr`Block ${fmt(m.height)} · `, m.state === "waiting_for_block" ? tr("Not on the chain") : st(TX_WORD[m.state] || "In a block", m.state === "final")] };
    case "account": {
      const mine = isMine(S, m.account, m.own);
      const what = m.validator ? (m.keys != null ? tr`Validator, ${plural(m.keys, "key")}` : tr("Validator")) : tr("Not a validator");
      return { href: accountHref(m.account), k: AcctWord(S, m.account), v: mine ? "You" : short(m.account), you: mine, sub: mine ? `${short(m.account)} · ${what}` : what };
    }
    case "key":
      return { href: m.account ? `${accountHref(m.account)}#keys` : findHref(m.key_code), k: "Key", v: m.key_code,
        sub: m.account && isMine(S, m.account, m.own) ? tr("Yours") : m.account ? ["Of ", short(m.account)] : tr("Its wallet isn't known") };
    case "day":
      return { href: dayBlocksHref(S, m.day), k: "Day", v: dayDate(m.day), num: true, sub: tr("Its blocks") };
    default:
      return null;
  }
}

// ---------------------------------------------------------------- the search box
// In Chain's Blocks heading, and on /chain/find. As the holder types, what
// the node finds under the box (at most 10), asked once the holder pauses;
// Enter opens the one match, or lists several, or none, on /chain/find. A
// date opens that day's blocks.
const SEARCH_WAIT_MS = 180;
let typing = null;
const searchState = (S) => S.find || (S.find = { q: "", res: {}, sel: -1, open: false, enter: 0 });
const DIDNT = "This validator didn't answer. Try again.";

// Where Enter goes for a text and the node's matches (null: not answered yet).
export function enterTo(S, text, matches) {
  const a = asked(text, chainToday(S.chain));
  if (a.kind === "empty") return null;
  if (a.kind === "day") return dayInChain(S, a.day) ? dayBlocksHref(S, a.day) : findHref(text.trim());
  const one = a.kind === "ask" && matches && matches.length === 1 ? matchOf(S, matches[0]) : null;
  return one ? one.href : findHref(text.trim());
}
// A day the chain has: its first day to today.
const dayInChain = (S, d) => { const c = S.chain, t = chainToday(c); return t != null && d <= t && d >= (c.start_day == null ? 0 : c.start_day); };

function results(S, F) {
  const a = asked(F.q, chainToday(S.chain));
  if (a.kind === "empty") return null;
  if (a.kind === "day") return dayInChain(S, a.day) ? { list: [{ kind: "day", day: a.day }] } : { list: [], note: tr("Not on this chain") };
  if (a.kind === "bad") return { list: [], note: tr("A block number, an ID, a wallet, a key code or a date") };
  const r = F.res[a.q];
  if (r === undefined) return { list: [], note: tr("Searching…") };
  if (r.error) return { list: [], note: DIDNT };
  return { list: r.matches || [], note: tr("Not on this chain"), prefix: prefixOf(a.q) };
}

// What the list says, read out: one live region kept outside the page the
// app redraws (a region drawn already filled is seldom read), its words
// changed only when they change.
let live = null;
export function say(words) {
  if (typeof document === "undefined" || !document.body || !document.createElement) return;
  if (!live || !live.parentNode) {
    live = document.createElement("div");
    live.id = "exlive";
    live.className = "vh";
    live.setAttribute("role", "status");
    live.setAttribute("aria-live", "polite");
    document.body.appendChild(live);
  }
  if (live.textContent !== words) live.textContent = words;
}

export function searchBox(S, A, o = {}) {
  const F = searchState(S);
  const R = F.open ? results(S, F) : null;
  const list = R ? R.list.slice(0, 10).map((m) => matchOf(S, m)).filter(Boolean) : [];
  if (F.sel >= list.length) F.sel = list.length - 1;
  const redraw = () => { if (A) A.rerender(); };
  const go = (href) => {
    F.q = ""; F.open = false; F.sel = -1;
    say("");
    const i = href.indexOf("#");
    if (i >= 0) S.wantHash = href.slice(i + 1);
    // the page it is on already (Enter again on /chain/find): no new step back
    if (href === `${S.path}${S.search || ""}`) { F.q = queryOf(S, "q") || ""; return redraw(); }
    if (A && A.go) A.go(href);
  };
  // the node's answer for a text, kept; one it didn't give, tried again next time
  const ask = (q) => {
    if (F.res[q] !== undefined && !F.res[q].error) return Promise.resolve(F.res[q]);
    return getJson(findUrl(q)).then((v) => (F.res[q] = v), (e) => (F.res[q] = e && (e.status === 404 || e.status === 400) ? { q, matches: [] } : { error: true }));
  };
  const oninput = (e) => {
    F.q = e.target.value;
    F.sel = -1;
    F.open = true;
    if (typing) clearTimeout(typing);
    const a = asked(F.q, chainToday(S.chain));
    if (a.kind === "ask" && (F.res[a.q] === undefined || F.res[a.q].error)) {
      if (F.res[a.q]) delete F.res[a.q];
      // only the text the holder paused on is asked; its answer shows only
      // while it is still the box's text (results() reads it by text)
      typing = setTimeout(() => { typing = null; ask(a.q).then(redraw); }, SEARCH_WAIT_MS);
    }
    redraw();
  };
  const onkeydown = async (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      if (!F.open) { F.open = true; e.preventDefault(); return redraw(); }
      if (!list.length) return;
      e.preventDefault();
      F.sel = e.key === "ArrowDown" ? (F.sel + 1) % list.length : (F.sel <= 0 ? list.length : F.sel) - 1;
      redraw();
    } else if (e.key === "Escape") {
      if (F.open) { e.preventDefault(); F.open = false; F.sel = -1; redraw(); }
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (F.sel >= 0 && list[F.sel]) return go(list[F.sel].href);
      const text = e.target.value;
      const a = asked(text, chainToday(S.chain));
      if (a.kind === "empty") return;
      // an answer that comes back after another Enter, or after the page
      // changed, opens nothing
      const turn = F.enter = (F.enter || 0) + 1, path = S.path;
      const r = a.kind === "ask" ? await ask(a.q) : null;
      if (turn !== F.enter || path !== S.path) return;
      if (r && r.error) { F.open = true; return redraw(); }
      go(enterTo(S, text, r ? r.matches || [] : null));
    }
  };
  const onfocus = () => { if (F.q && !F.open) { F.open = true; redraw(); } };
  // the list closes once the focus leaves the box and its list (a redraw
  // puts the focus back on the box first, so wait a turn)
  const onfocusout = () => setTimeout(() => {
    const doc = typeof document !== "undefined" ? document : null;
    const at = doc ? doc.activeElement : null;
    if (at && at.closest && at.closest(".exsearch")) return;
    F.open = false;
    F.sel = -1;
    say("");
    const d = doc ? doc.getElementById("exdrop") : null;
    if (d) d.remove();
    const i = doc ? doc.getElementById("exq") : null;
    if (i) { i.setAttribute("aria-expanded", "false"); i.removeAttribute("aria-controls"); i.removeAttribute("aria-activedescendant"); }
  }, 0);
  const id = (i) => `exopt${i}`;
  // a press on the list keeps the focus in the box (WebKit gives a link
  // no focus on a click, so the list would close before the click lands)
  say(R ? (list.length ? `${list.length === 1 ? "1 found" : `${list.length} found`}` : R.note) : "");
  const drop = R ? h("div#exdrop.exdrop", { onmousedown: (e) => e.preventDefault() },
    h("div.exdhead", list.length ? [h("span", list.length === 1 ? tr("1 found") : tr`${list.length} found`), R.prefix ? h("span", tr`Starts with ${R.prefix}`) : null] : h("span.exdnote", R.note)),
    list.length ? h("div#exlist", { role: "listbox", "aria-label": tr("Found on the chain") }, list.map((m, i) => h("a", { id: id(i), href: m.href, "data-nav": "", role: "option", tabindex: "-1", "aria-selected": i === F.sel ? "true" : "false", class: i === F.sel ? "sel" : null, onclick: () => { F.q = ""; F.open = false; F.sel = -1; } },
      h("span.k", m.k), h("span", { class: `v${m.num ? " n" : ""}${m.you ? " exyou" : ""}` }, m.v), h("span.m", m.sub)))) : null) : null;
  return h("div", { class: `exsearch${o.wide ? " wide" : ""}`, onfocusout },
    h("label.input.exinput", { for: "exq" }, icon("search", "exsi"),
      h("input#exq", { type: "text", value: F.q, placeholder: tr("Block, transaction, wallet, key or date"), autocomplete: "off", autocapitalize: "off", spellcheck: "false", enterkeyhint: "search",
        role: "combobox", "aria-label": tr("Search the chain"), "aria-autocomplete": "list", "aria-controls": list.length ? "exlist" : null, "aria-expanded": list.length ? "true" : "false",
        "aria-activedescendant": F.sel >= 0 && list[F.sel] ? id(F.sel) : null, oninput, onkeydown, onfocus }),
      h("kbd.ph-hide", { "aria-hidden": "true" }, tr("Enter"))),
    drop);
}

// ---------------------------------------------------------------- the pages
export function explorerPage(S, A) {
  const E = explorerOf(S.path);
  if (E.page !== "find") say("");
  if (S.chain === null) return wrap("Chain", notHere(tr("The 6529 chain"), tr("The 6529 chain isn't here yet."), tr("This release of the validator doesn't run the chain. An update brings it.")));
  if (E.page === "find") return findPage(S, A);
  if (E.page === "block") return blockPage(S, A, E.id);
  if (E.page === "tx") return txPage(S, A, E.id);
  return accountPage(S, A, E.id);
}

// ---------------------------------------------------------------- search's own page
const WHAT = "Search by a block number, a transaction or block ID, a wallet, a key code or a date.";
function findPage(S, A) {
  const text = queryOf(S, "q") || "";
  const F = searchState(S);
  // the box holds what was searched until the holder types again
  if (F.page !== text) { F.page = text; F.q = text; F.open = false; F.sel = -1; }
  const a = asked(text, chainToday(S.chain));
  const r = a.kind === "ask" ? ex(S).find[a.q] : undefined;
  const list = a.kind === "day" ? (dayInChain(S, a.day) ? [{ kind: "day", day: a.day }] : []) : a.kind === "ask" ? (r ? r.matches || [] : r === null ? [] : null) : [];
  const shown = `“${text.trim()}”`;
  let h1, lede = null;
  if (a.kind === "empty") { h1 = tr("Search the chain."); lede = WHAT; }
  else if (list === null) h1 = tr`Searching for ${shown}…`;
  else if (!list.length) { h1 = tr("Not on this chain."); lede = tr`Nothing on it matches ${shown}. ${WHAT}`; }
  else h1 = tr`${list.length === 1 ? "1 match" : `${list.length} matches`} for ${shown}.`;
  const rows = (list || []).map((m) => matchOf(S, m)).filter(Boolean);
  // a match opened empties the box, as from the list under it
  const opened = () => { F.q = ""; F.page = null; };
  const out = rows.length ? h("div.card.exfound", h("ul", rows.map((m) => h("li", h("a", { href: m.href, "data-nav": "", onclick: opened }, h("span.k", m.k), h("span", { class: `v${m.num ? " n" : ""}${m.you ? " exyou" : ""}` }, m.v), h("span.m", m.sub), icon("arrow", "gi")))))) : null;
  return wrap("Search", h("section.exfind", h("div.eyebrow1.mb12", h("span.label", tr("Search"))), h("div", { "data-answer": "" }, h("h1.h1", h1), lede ? h("p.lede", lede) : null), h("div.exfindbox", searchBox(S, A, { wide: true })), out));
}

// ---------------------------------------------------------------- a block
// A transaction's result as a cell: done, failed, or not recorded.
const resultCell = (t) => (t.result == null ? unrec() : t.result.ok ? okMark() : badMark());
const counted = (v) => units(v.w || "0") > 0n;
// A block's proposer is this computer's account by the block's own record;
// one read from today's keys (recorded false) isn't said to be yours then.
const madeByYou = (S, b) => !!b.proposer && b.proposer.recorded !== false && isMine(S, b.proposer.account, b.proposer.own);

// The slots around the block, final, not final yet and to come, each with
// its block or none, this computer's marked, as Chain's strip draws them.
// Without `around` (a block before the day logs) only the block's own slot
// is known: the others are "not recorded", never "no block".
export function aroundSlots(S, b) {
  const c = S.chain;
  // the node gives the slots up to its head with the block, in one read;
  // the chain's own read, taken at another moment, only where it doesn't
  const fin = c && c.finalized ? c.finalized.slot : -1;
  // safe up to GET /chain's safe block (rc.26), never below final
  const safe = Math.max(fin, c && c.safe ? c.safe.slot : -1);
  const head = b.around && b.around.length ? Math.max(b.slot, ...b.around.map((x) => x.slot)) : c && c.head ? Math.max(c.head.slot, b.slot) : b.slot;
  const cells = new Map((b.around || []).map((x) => [x.slot, x]));
  const out = [];
  for (let sl = Math.max(0, b.slot - AROUND); sl <= b.slot + AROUND; sl++) {
    const x = cells.get(sl), me = sl === b.slot, onChain = b.state !== "off_chain";
    const kind = x ? (x.final ? "final" : x.safe ? "safe" : "open") : me && onChain ? (b.state === "final" ? "final" : b.state === "safe" ? "safe" : "open") : sl <= fin ? "final" : sl <= safe ? "safe" : sl <= head ? "open" : "ahead";
    const has = me && onChain ? "block" : sl > head ? "ahead" : !x ? "unrecorded" : x.height != null ? "block" : "none";
    const mine = has === "block" && (me && onChain ? madeByYou(S, b) : !!(x && x.own));
    out.push({ slot: sl, kind, has, height: me && onChain ? b.height : x ? x.height : null, mine, me });
  }
  return out;
}

function slotsSvg(b, slots, size) {
  const narrow = size === "n", W = WIDTH[size], N = slots.length;
  const gap = narrow ? 3 : 5, cw = (W - (N - 1) * gap) / N, y0 = 30, ch = narrow ? 32 : 44;
  const off = b.state === "off_chain";
  const kids = [s("defs", s("pattern", { id: `exHatch${size}`, width: "6", height: "6", patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("line", { x1: "0", y1: "0", x2: "0", y2: "6", class: "ch-hatch-l" })))];
  const xs = slots.map((_, i) => i * (cw + gap));
  slots.forEach((x, i) => {
    const cls = x.has === "block" ? `ch-slot ${x.kind}${x.mine ? " mine made" : ""}` : x.has === "none" ? "ch-slot none" : x.has === "ahead" ? "ch-slot ahead" : "ch-slot unrec";
    kids.push(s("rect", { class: cls, x: xs[i].toFixed(1), y: y0, width: cw.toFixed(1), height: ch, rx: 3, fill: x.has === "unrecorded" ? `url(#exHatch${size})` : null }));
    if (x.me) kids.push(s("rect", { class: `ch-slot this${off ? " off" : ""}`, x: xs[i].toFixed(1), y: y0, width: cw.toFixed(1), height: ch, rx: 3 }));
  });
  const tx = xs[slots.findIndex((x) => x.me)] + cw / 2;
  kids.push(s("path", { class: "ch-head", d: `M${(tx - 5).toFixed(1)} ${y0 - 11} L${(tx + 5).toFixed(1)} ${y0 - 11} L${tx.toFixed(1)} ${y0 - 4} Z` }));
  kids.push(s("text", { class: "ch-t strong", x: tx.toFixed(1), y: y0 - 16, "text-anchor": "middle" }, fmt(b.height)));
  // each run of one kind, bracketed under its slots, its words under it; a
  // line lower where they would meet the run's before (a phone's drawing,
  // with Safe's short run), as Chain's strip does, left out where they
  // would meet both
  const yb = y0 + ch + 8, WORDS = { final: "Final", safe: "Safe", open: "Not final yet", ahead: "To come" };
  let i0 = 0, second = false;
  const prevEnd = [-Infinity, -Infinity];
  for (let i = 1; i <= N; i++) {
    if (i < N && slots[i].kind === slots[i0].kind) continue;
    const k = slots[i0].kind, xa = xs[i0], xb = xs[i - 1] + cw;
    kids.push(s("path", { class: `ch-run ${k}`, d: `M${xa.toFixed(1)} ${yb - 4} V${yb} H${xb.toFixed(1)} V${yb - 4}` }));
    const words = WORDS[k], wide = words.length * 6.8;
    const atEnd = i === N && i0 > 0;
    const x0 = atEnd ? xb - wide : xa;
    const line = x0 + wide > W + 1 ? -1 : prevEnd.findIndex((e) => x0 >= e + 10);
    if (line >= 0) {
      kids.push(s("text", { class: `ch-t ${k}`, x: (atEnd ? xb : xa).toFixed(1), y: yb + 18 + line * LINE2, "text-anchor": atEnd ? "end" : null }, words));
      prevEnd[line] = x0 + wide;
      second = second || line === 1;
    }
    i0 = i;
  }
  const empty = slots.filter((x) => x.has === "none").length, mine = slots.filter((x) => x.mine && !x.me).length;
  const label = `Slots ${fmt(slots[0].slot)} to ${fmt(slots[N - 1].slot)}. Block ${fmt(b.height)} is in slot ${fmt(b.slot)}${off ? ", not on the chain" : b.state === "final" ? ", final" : b.state === "safe" ? ", safe" : ", not final yet"}.${empty ? ` ${plural(empty, "slot")} with no block.` : ""}${mine ? ` ${plural(mine, "block")} of yours.` : ""}`;
  return s("svg", { class: `exfig fig-${size}`, viewBox: `0 -4 ${W} ${yb + 26 + (second ? LINE2 : 0)}`, role: "img", "aria-label": label }, kids);
}

// The second line of the runs' words, below the first, as on Chain's strip.
const LINE2 = 16;

// When something became final, as a fact: its time and how long after, or
// final with no time where the node didn't keep it, or not yet; safe and
// not final yet (rc.26, its block at or below GET /chain's safe block):
// Safe, and when it is expected final.
function finalFact(S, final, finalTime, from, eta, safe) {
  if (final) return finalTime != null ? [tr("Final"), tr`${hms(finalTime)} UTC`, from != null ? tr`${span(finalTime - from)} later` : null] : [tr("Final"), tr("Yes"), tr("Its time wasn't recorded")];
  const c = S.chain;
  const late = !eta && c && c.final_after_ms && c.head && from != null && from + c.final_after_ms < c.head.time;
  if (safe) return [tr("Safe"), tr("Yes"), eta ? tr`Final about ${hm(eta)} UTC` : late ? tr`Final later than the usual ${Math.round(c.final_after_ms / 60000)} min` : tr("Not final yet")];
  return [tr("Final"), tr("Not yet"), eta ? tr`About ${hm(eta)} UTC` : late ? tr`Later than the usual ${Math.round(c.final_after_ms / 60000)} min` : null];
}

// When a block not final yet is expected final: its time and the chain's
// usual wait, while that is still ahead of the newest block.
function blockEta(S, b) {
  const c = S.chain;
  if (!c || !c.final_after_ms || !c.head) return null;
  const at = b.time + c.final_after_ms;
  return at > c.head.time ? at : null;
}

function blockFigure(S, b) {
  const c = S.chain;
  const slots = aroundSlots(S, b);
  const has = (k) => slots.some((x) => x.has === k);
  const off = b.state === "off_chain";
  const legend = h("ul.chlegend", h("li", h("i", { class: `chsw thisone${off ? " off" : ""}` }), off ? tr("This block, not on the chain") : tr("This block")),
    slots.some((x) => x.mine) ? h("li", h("i.chsw.made"), tr("Your block")) : null,
    has("none") ? h("li", h("i.chsw.none"), tr("No block")) : null,
    has("unrecorded") ? h("li", h("i.chsw.unrec"), tr("Not recorded")) : null);
  return h("figure.figure.chfig.hfig", h("div.chcard",
    h("div.rfhead", h("b", tr("Slots around it")), h("span.rfkey", tr`A slot every ${Math.round(((c && c.slot_ms) || 30000) / 1000)} seconds`)),
    ["w", "m", "n"].map((z) => slotsSvg(b, slots, z)), legend,
    facts([tr("Made"), tr`${hms(b.time)} UTC`, dayDate(dayOf(b.time))], off ? [tr("On the chain"), tr("No"), tr("Another block has its height")] : finalFact(S, b.state === "final", b.final_time, b.time, blockEta(S, b), b.state === "safe"))));
}

function blockPage(S, A, id) {
  const X = ex(S), b = X.block[id];
  const num = /^\d+$/.test(id), named = num ? `Block ${fmt(Number(id))}` : "Block";
  if (b === undefined) return wrap(named, loading(tr("Reading the block…")));
  if (b === null) {
    const c = S.chain, ahead = num && c && c.head && Number(id) > c.head.height;
    const lede = ahead ? [tr("The newest block is "), link(blockHref(c.head.height), fmt(c.head.height)), "."] : num ? tr("This validator holds no block at that height.") : tr`This validator holds no block with root ${short(id, 6, 4)}.`;
    return wrap(named, notHere(tr("Block"), ahead ? tr`Block ${fmt(Number(id))} isn't made yet.` : tr("Not on this chain."), lede));
  }
  const p = b.proposer;
  const txs = b.transactions || [];
  const live = b.votes ? b.votes.filter(counted) : [];
  const mineIn = live.some((v) => isMine(S, v.account, v.own));
  const off = b.state === "off_chain";
  const holds = !txs.length ? "It holds no transactions" : `It holds ${plural(txs.length, txs.every((t) => t.kind === "transfer") ? "transfer" : "transaction")}`;
  // a block from before this validator's records: its key is the block's
  // own, its account the one that key has today
  const by = !p ? "The chain's first block, which no key made."
    : p.recorded === false && p.account ? [p.key_code ? `Made by key ${p.key_code}, held today by ` : "Made by a key held today by ", who(S, p.account, p.own, { lower: true }), "."]
    : p.backup && p.account ? ["Made by the backup, ", who(S, p.account, p.own, { lower: true }), ": the key whose turn it was made no block in time."]
    : p.account ? ["Made by ", who(S, p.account, p.own, { lower: true }), "."] : p.key_code ? `Made by key ${p.key_code}.` : "Made by a key this validator can't name.";
  const lede = [by, " ", off ? tr("The chain has another block at its height. ") : null,
    b.votes ? tr`${holds} and carried ${live.length ? plural(live.length, "vote") : "no votes"}${!mineIn ? "" : live.length === 1 ? ", yours" : ", yours among them"}.` : `${holds}. This validator didn't record its votes.`];
  const tags = off ? tag("Not on the chain", "partial") : b.state === "final" ? tag("Final", "final", "check") : b.state === "safe" ? tag("Safe") : tag("Not final yet");
  const d = b.day != null ? b.day : dayOf(b.time);
  const quiet = (words, href) => h("a.btn.btn-quiet", { href, "data-nav": "" }, h("span", words), icon("arrow", ""));
  const steps = h("div.btns.exsteps",
    b.parent ? h("a.btn.btn-ghost.btn-sm", { href: blockHref(b.parent.height), "data-nav": "", "aria-label": tr`The block before, ${fmt(b.parent.height)}` }, icon("left", ""), h("span", fmt(b.parent.height))) : null,
    b.next ? h("a.btn.btn-ghost.btn-sm", { href: blockHref(b.next.height), "data-nav": "", "aria-label": tr`The block after, ${fmt(b.next.height)}` }, h("span", fmt(b.next.height)), icon("right", "")) : null,
    off && b.chain_block ? quiet(tr`The chain's block ${fmt(b.chain_block.height)}`, blockHref(b.chain_block.height)) : quiet(tr`All blocks of ${dayDate(d)}`, dayBlocksHref(S, d)));
  const top = hero({ label: tr("Block"), tags, h1: fmt(b.height), lede, under: steps, fig: blockFigure(S, b) });
  return wrap(`Block ${fmt(b.height)}`, top, h("div.exgrid", h("div", blockTransactions(S, b), blockVotes(S, A, b)), h("aside", blockDetails(S, b))));
}

function blockTransactions(S, b) {
  const txs = b.transactions || [], off = b.state === "off_chain";
  if (!txs.length) return section({ name: "Transactions", count: 0 }, h("p.cap.exempty", tr("This block holds no transactions.")));
  // each row its record: what it did in a sentence, its fee and its result
  const C = recCtx(S);
  return section({ name: "Transactions", count: txs.length }, table(
    [[tr("Transaction")], [tr("What happened")], [tr("Fee"), "num ph-hide"], [tr("Result"), "num"]],
    txs.map((t) => [t.own ? "mine" : null,
      h("a.mono", { href: txHref(t.id), "data-nav": "" }, short(t.id, 6, 4)), h("span.exrec", partsNodes(txRecord(t, C).words, C)),
      t.fee != null ? feeAmount(t.fee) : unrec("–"), off ? unrec("Not counted") : resultCell(t)]),
    "The block's transactions, in its order"));
}

const VOTES_SHOWN = 8;
function blockVotes(S, A, b) {
  if (!b.votes) return section({ name: "Votes carried" }, h("p.cap.exempty", tr`Not recorded. This validator records votes from the day it was updated to ${"rc.18"}.`));
  // heaviest first; a vote with weight 0 is for another block, last
  const w = (v) => units(v.w || "0");
  const list = b.votes.slice().sort((x, y) => (w(x) === w(y) ? 0 : w(x) > w(y) ? -1 : 1));
  if (!list.length) return section({ name: "Votes carried", count: 0 }, h("p.cap.exempty", tr("It carried no votes.")));
  const X = ex(S), every = X.allVotes === b.root;
  // the block each vote is for: the chain's newest at the slot voted in
  const forCell = (v) => (!counted(v) ? h("span.exdim", tr("Another block")) : v.height != null ? link(blockHref(v.height), fmt(v.height)) : h("span.exdim", tr`Slot ${fmt(v.slot)}`));
  const shown = every ? list : list.slice(0, VOTES_SHOWN);
  return section({ name: "Votes carried", count: list.filter(counted).length }, table(
    [[tr("Validator")], [tr("Key")], [tr("For block"), "num"], ["TDH", "num ph-hide"]],
    shown.map((v) => [isMine(S, v.account, v.own) && counted(v) ? "mine" : null, who(S, v.account, v.own), v.key_code ? keycode(v.key_code) : unrec(), forCell(v), fmt(Number(w(v)))]),
    "The votes this block carried first, heaviest first"),
  list.length > shown.length ? button(tr("Show all votes"), () => { X.allVotes = b.root; if (A) A.rerender(); }) : null,
  b.votes_recorded === "part" ? h("p.cap.exnote", tr("Some of its votes weren't recorded: these are the ones this validator could place.")) : null);
}

// A block's metered resources (as GET /chain's base fees name them): its
// words, the unit, and the base fee's "a unit". Bytes that are the block's
// size say their base fee on the size's row.
const RESOURCE = { ru: ["Computation", "units", `a${NB}unit`], bytes: ["Bytes", "bytes", `a${NB}byte`] };
function sizeRows(b) {
  const res = b.resources || [];
  const bytes = res.find((x) => x.kind === "bytes" && x.used === b.body_bytes);
  const row = (x) => { const R = RESOURCE[x.kind] || [`Resource ${x.resource}`, "units", `a${NB}unit`]; return [R[0], `${fmt(x.used)} ${R[1]}`, `Base fee ${fine(x.per_unit)} ${R[2]}`]; };
  return [["Size", plural(b.body_bytes, "byte"), bytes ? `Base fee ${fine(bytes.per_unit)} a${NB}byte` : null], ...res.filter((x) => x !== bytes).map(row)];
}
function blockDetails(S, b) {
  const p = b.proposer, r = b.roots || {};
  const root = (x, what) => (x ? [h("span.mono", short(x)), copyLink(x, what)] : unrec());
  const d = b.day != null ? b.day : dayOf(b.time);
  // the node's sum, null when any result isn't recorded
  const fees = b.state === "off_chain" && (b.transactions || []).length ? unrec("Not counted") : b.fees == null ? unrec() : `${feeAmount(b.fees)} ${b.currency || cur(S)}`;
  return section({ name: "Block" }, dl([
    [tr("Slot"), fmt(b.slot)],
    [tr("Day"), link(`/awards/network/${d}`, dayDate(d)), tr`Paid with the day's${NB}awards`],
    p ? [tr("Made with key"), p.key_code ? keycode(p.key_code) : unrec()] : null,
    [tr("Parent"), b.parent ? [link(blockHref(b.parent.height), fmt(b.parent.height)), h("small.mono", short(b.parent.root))] : tr("None, the first block")],
    [tr("Root"), root(b.root, "the block's root")],
    [tr("State"), root(r.state, "the state root")],
    [tr("Body"), root(r.body, "the body root")],
    [tr("Results"), root(r.results, "the results root")],
    ...sizeRows(b),
    [tr("Fees"), fees],
    [tr("Rules"), tr`Version ${b.rule_version}`],
  ]));
}

// ---------------------------------------------------------------- a transaction
// Done, final or not, is the record's (records.js state.done).
const TX_TAG = {
  final: ["Final", "final", "check"], in_block: ["In a block", "", null], failed: ["Failed", "urgent", null], waiting_for_block: ["Waiting for a block", "", null],
  refused: ["Not sent", "", null], expired: ["Expired, not sent", "", null], replaced: ["Replaced, not sent", "", null],
};
// A transaction that never reached a block and never will: why, plainly.
const NEVER = { refused: "This validator refused it.", expired: "No block took it before it expired.", replaced: "Another transaction from the same sender took its place." };

function flowSvg(S, t, size) {
  const narrow = size === "n", W = WIDTH[size];
  const failed = t.state === "failed" || (t.result && !t.result.ok);
  const arrow = t.result && t.result.ok ? "exf-arrow" : failed ? "exf-arrow failed" : "exf-arrow wait";
  const name = (a, own) => (!a ? { you: false, t: "–" } : isMine(S, a, own) ? { you: true, t: "You" } : { you: false, t: handleOf(S, a) ? `@${handleOf(S, a)}` : short(a) });
  const from = name(t.from, ownSide(t, "out")), to = name(t.to, ownSide(t, "in"));
  const amt = amountOf(t);
  const feeT = t.fee != null ? `Fee ${feeAmount(t.fee)}` : NEVER[t.state] ? "No fee" : t.block && t.state !== "waiting_for_block" ? "Fee not recorded" : `Fee at most ${feeAmount(t.max_fee, true)}`;
  const box = (x, y, w, bh, label, n) => [s("rect", { class: `exf-box${n.you ? " you" : ""}`, x, y, width: w, height: bh, rx: 10 }),
    s("text", { class: "exf-k", x: x + 14, y: y + 22 }, label), s("text", { class: n.you ? "exf-you" : "exf-v", x: x + 14, y: y + (narrow ? 43 : 46) }, n.t)];
  // about 9 px a character at 15 px; a long amount (all its 18 decimals)
  // goes under the arrow, at the right, and smaller where it would still not fit
  const fits = (px) => amt.length * 9 <= px;
  const amtCls = (px) => `exf-amt${failed ? " failed" : ""}${fits(px) ? "" : " sm"}`;
  const label = `${amt} ${unitOf(S, t)} from ${from.you ? "you" : from.t} to ${to.you ? "you" : to.t}.${failed ? " It failed: the amount didn't move." : t.block && t.state === "waiting_for_block" ? " It isn't on the chain yet." : !t.result && t.block ? " Its result wasn't recorded." : ""} ${feeT}.`;
  if (narrow) {
    const bh = 56, y2 = bh + 60, ax = 28;
    return s("svg", { class: `exfig fig-${size}`, viewBox: `0 0 ${W} ${y2 + bh + 2}`, role: "img", "aria-label": label },
      box(0, 0, W, bh, "From", from),
      s("path", { class: arrow, d: `M${ax} ${bh + 8} V${y2 - 10} M${ax - 7} ${y2 - 17} L${ax} ${y2 - 10} L${ax + 7} ${y2 - 17}` }),
      s("text", { class: amtCls(W - ax - 22), x: ax + 18, y: bh + 36 }, amt),
      failed ? s("text", { class: "exf-feet bad", x: ax + 18, y: bh + 54 }, "Not moved") : null,
      // the label ends at the right edge, its dashed line just before it
      s("path", { class: "exf-fee", d: `M${(W - 10 - feeT.length * 6.9).toFixed(1)} ${bh} V${bh + 22}` }), s("text", { class: "exf-feet", x: W, y: bh + 20, "text-anchor": "end" }, feeT),
      box(0, y2, W, bh, "To", to));
  }
  const bw = size === "m" ? 150 : 188, bh = 64, y = 14, gx = W - bw, mid = y + bh / 2, fx = 22;
  return s("svg", { class: `exfig fig-${size}`, viewBox: `0 0 ${W} ${y + bh + 32}`, role: "img", "aria-label": label },
    box(0, y, bw, bh, "From", from), box(gx, y, bw, bh, "To", to),
    s("path", { class: arrow, d: `M${bw + 10} ${mid} H${gx - 12} M${gx - 19} ${mid - 7} L${gx - 12} ${mid} L${gx - 19} ${mid + 7}` }),
    fits(gx - bw - 24) ? s("text", { class: amtCls(gx - bw - 24), x: (bw + gx) / 2, y: mid - 12, "text-anchor": "middle" }, amt)
      : s("text", { class: amtCls(W - 170), x: W, y: y + bh + 24, "text-anchor": "end" }, amt),
    failed ? s("text", { class: "exf-feet bad", x: (bw + gx) / 2, y: mid + 22, "text-anchor": "middle" }, "Not moved") : null,
    s("path", { class: "exf-fee", d: `M${fx} ${y + bh} V${y + bh + 26}` }), s("text", { class: "exf-feet", x: fx + 10, y: y + bh + 24 }, feeT));
}

// The validator records a fee in whole base units. Keep the exact decimal
// behind the short amount. A copy contains digits and the decimal point only.
function feeDetail(rec) {
  if (!rec.fee.paid) return unrec(rec.fee.words);
  if (!rec.fee.exact) return rec.fee.words;
  return h("details.why", h("summary", rec.fee.words, " · Exact fee"),
    h("div", h("span.mono", rec.fee.exact), " ", copyLink(rec.fee.exact, "the exact fee")));
}

// A transaction describes a request at one block, never today's balance.
// Keep proof material, conditions and claim secrets out of the details.
const workNotes = {
  "0x1108": "The founder stepped down. Check the latest Champion record for current roles.",
  "0x110a": "A runner preference is not a current appointment.",
  "0x110b": "Registration alone does not show current service.",
  "0x110c": "Registration alone does not show current authority.",
  "0x1427": "Check the current terms and effective date before selling.",
  "0x1431": "Check the latest version of the work to see its current appearance.",
  "0x1432": "This defines how the work can change.",
  "0x1433": "Registration does not verify that a script is safe to run.",
  "0x1437": "The record describes conservation work. It does not prove who holds the original.",
  "0x1438": "The contribution is historical. Check the current currency and balance before using it.",
  "0x1439": "Check the current balance before drawing again.",
  "0x143a": "A signed statement records a claim. It does not verify that claim.",
  "0x143b": "Check whether another statement has replaced it.",
  "0x143c": "Changing visibility does not verify a statement.",
  "0x143d": "Check the current catalogue for later changes.",
  "0x143e": "Check the edition for current item numbers.",
  "0x144b": "Check the resulting items before using this recipe again.",
  "0x144c": "Check the work for the rules on adding items.",
  "0x144d": "Declaring a recipe does not run it.",
  "0x144e": "A reference does not grant permission to reuse a work.",
};

function paymentFacts(t, rec) {
  if (!rec.payment) return [];
  if (rec.type === "unknown") return [[tr("Request"), tr("This validator couldn't read the request details.")]];
  if (rec.never && !t.block) return [];
  if (rec.state.key === "lost" || !t.block || rec.state.note && !rec.state.done && t.state !== "failed")
    return [[tr("Next step"), tr("Wait for this transaction to return before trying again.")]];
  if (!rec.state.done) {
    const reason = String(t.result?.code || "").toLowerCase();
    const next = {
      "0x2b08": "Check which wallet can claim this payment.",
      "0x2b09": "Check whether someone has already claimed or returned the payment.",
      "0x2b0a": "Check the secret privately. Do not share it.",
      "0x2b0b": "Wait for the deadline and the final block that covers it.",
      "0x2b14": "Check the payment dates and whether it has stopped.",
      "0x2b15": "That place was taken. Check for a free place.",
      "0x2b16": "Check your existing participation before joining again.",
      "0x2b17": "Check the payment requirements before applying again.",
      "0x2b18": "Check the storage proof against the current record.",
      "0x2b19": "Wait until the next proof is due.",
      "0x2b28": "This storage record is closed.",
      "0x2b29": "Wait for the day to settle.",
      "0x2b2a": "This payment uses a retired currency.",
    }[reason];
    return [[tr("Next step"), t.state === "failed" && t.result?.ok === false && typeof next === "string" ?
      next : tr("Check the result before trying again.")]];
  }
  const o = t.op;
  const ref = (label, id) => [label, h("span.mono", id)];
  const units = (n) => {
    const currency = currencyOfId(o.assetId);
    return currency ? exact(n) + " " + currency : BigInt(n).toLocaleString("en-US") + " base units";
  };
  if (Object.prototype.hasOwnProperty.call(workNotes, rec.type)) {
    const rows = [o.champion ? ref(tr("Champion"), o.champion) : o.attId ? ref(tr("Statement"), o.attId) : ref(tr("Work"), o.workId)];
    if (o.enabled != null) rows.push([tr("Setting requested"), o.enabled ? tr("On") : tr("Off")]);
    if (o.classIndex != null) rows.push([tr("Class"), String(o.classIndex)]);
    if (o.amount != null) rows.push([tr("Recorded amount"), units(o.amount)]);
    rows.push([tr("What this means"), workNotes[rec.type]]);
    return rows;
  }
  switch (rec.type) {
    case "0x0906":
      return [ref(tr("Spender"), o.spender), [tr("Original limit"), units(o.amount), tr("Only the unused amount can be drawn. The owner's wallet balance stays separate.")],
        [tr("Expiry"), new Date(Number(o.expiresAt)).toISOString().replace("T", " ").replace("Z", " UTC"),
          tr("A first signing policy does not cancel an earlier allowance. Check current permissions before relying on it.")]];
    case "0x0907":
      return [ref(tr("Spender"), o.spender), ref(tr("Asset"), o.assetId), [tr("Effect"), tr("Revoking permission does not undo earlier payments.")]];
    case "0x0908":
      return [ref(tr("Allowance owner"), o.owner), [tr("Amount used"), units(o.amount), tr("This record does not show the remaining limit.")]];
    case "0x1006":
    case "0x1008":
      return [[tr("Amount"), units(o.amount), tr("This change is not the current bond balance.")]];
    case "0x1007":
      return [[tr("Next step"), tr("Check the provider status before withdrawing the bond.")]];
    case "0x1011":
      return [ref(tr("Channel"), o.channelId), ["Top-up", units(o.amount)]];
    case "0x1016":
      return [ref(tr("Payment record"), o.objectId), [tr("Keys added"), String(o.addKeys.length)], [tr("Keys removed"), String(o.removeKeys.length)]];
    case "0x1018":
      return [[tr("Funds"), units(o.funds)], [tr("Reserve"), units(o.reserve)], [tr("Total added"), units(BigInt(o.funds) + BigInt(o.reserve))]];
    case "0x1019":
    case "0x101a":
      return [ref(tr("Deposit"), o.depositId), [tr("Next step"), rec.type === "0x1019" ?
        tr("Check the waiting period before withdrawing. Starting the wait does not move funds.") : tr("Check the receiving wallet for the amount paid.")]];
    case "0x1412":
      return [ref(tr("Work"), o.workId), [tr("Class"), String(o.classIndex), tr("Closing an edition stops new issues.")]];
    case "0x1414":
      return [[tr("Receipts named"), String(o.receiptIds.length), tr("Check the destination after the block is final.")]];
    case "0x1416":
      return [ref(tr("Item"), o.objectId), ref(tr("Proposed controller"), o.newController),
        [tr("Next step"), tr("The offer needs acceptance before control changes.")]];
    case "0x1417":
      return [ref(tr("Item"), o.objectId), [tr("Control"), tr("Check the current record to see who controls it now.")]];
    case "0x1434":
      return [[tr("File size"), plural(o.size, "byte")], [tr("Part number"), String(o.index + 1),
        tr("One part does not confirm that the whole file is available.")], ref(tr("File root"), o.merkleRoot)];
    case "0x1440":
    case "0x1441":
      return [ref(tr("Work"), o.workId), ref(tr("Permission for"), (o.entry || o).grantee),
        [tr("Quantity"), (o.entry || o).quantity, tr("Check the current holder and permission before relying on it.")]];
    case "0x1442":
      return [ref(tr("Work"), o.workId), [tr("Restricted quantity"), o.quantity, tr("Check the current restriction before moving the item.")]];
    case "0x1443":
      return [ref(tr("Restriction"), o.holdId), [tr("Release"), tr("Check the item for any remaining restrictions.")]];
    case "0x1404":
      return [ref(tr("Asset"), o.assetId), [tr("Supply limit"), BigInt(o.newCap).toLocaleString("en-US") + " base units"]];
    case "0x0b06":
      return [[tr("Amount locked"), units(o.amount)], ref(tr("Asset"), o.assetId),
        ref(tr("Original recipient"), "0x" + o.recipient.slice(-40)),
        [tr("Claim deadline"), new Date(Number(o.timeoutMs)).toISOString().replace("T", " ").replace("Z", " UTC"),
          tr("Check the latest payment record before claiming.")]];
    case "0x0b07":
    case "0x0b08":
      return [ref(tr("Locked payment"), o.lockId), [tr("Delivery"), tr("Check the destination balance. A claim or return can still need a wallet confirmation.")]];
    case "0x0b10": {
      const daily = BigInt(o.rate) * BigInt(o.seats);
      const days = BigInt(o.deposit) / daily;
      return [[tr("Opening deposit"), units(o.deposit), tr("This is the starting amount, not the balance today.")],
        [tr("Daily budget"), units(daily), units(o.rate) + " \u00d7 " + plural(o.seats, "place")],
        [tr("Initial funding"), days + " full days", tr("Each payment depends on eligibility.")], ref(tr("Asset"), o.assetId),
        ref(tr("Payment ID"), objectId(t.id, 0, 0x0b10))];
    }
    case "0x0b11": {
      // A successful top-up must use the currency of its own block.
      const unit = currencyOfId(t.fee_asset);
      return [ref(tr("Payment ID"), o.standingId), [tr("Added"), unit ? exact(o.amount) + " " + unit : units(o.amount),
        unit ? tr("The transaction fee is separate.") : tr("Check the asset on the opening record.")]];
    }
    case "0x0b12":
      return [ref(tr("Payment ID"), o.standingId), [tr("Notice"), tr("The payment can continue until its stop date. Check the final balance.")]];
    case "0x0b13":
      return [ref(tr("Payment ID"), o.standingId), [tr("Eligibility"), o.act === 4 ?
        tr("A check can remove someone who no longer qualifies.") : tr("Participation does not guarantee payment.")]];
    case "0x0b14":
      return [[tr("Proof"), tr("This records the proof, not a payment.")]];
    case "0x0b16":
      return [[tr("Payments named"), String(o.standingIds.length), tr("Check each record to see which payments ended for you.")]];
    case "0x0b17":
      return [[tr("Size"), plural(Number(o.storeBytes), "byte")], [tr("Check every"), plural(o.auditDays, "day")]];
    case "0x0b18":
      return [ref(tr("Storage ID"), o.storeId), o.storeBytes === "0" ?
        [tr("Removal"), tr("Check the storage record to see when removal takes effect.")] : [tr("New size"), plural(Number(o.storeBytes), "byte")]];
    default: return [];
  }
}

// A claim lists what someone asked for. A successful batch can skip
// individual items. Day zero requests a place rather than a calendar day.
function standingRequests(S, t, rec) {
  const kind = rec.type;
  if (!["0x0b11", "0x0b12", "0x0b13", "0x0b15", "0x0b16"].includes(kind) ||
      !fullId(t.id) || !fullId(t.block?.root) || !countInt(t.block.height) ||
      typeof t.block.final !== "boolean") return null;
  const failed = t.state === "failed" && t.result?.ok === false &&
    /^0x[0-9A-F]{4}$/.test(t.result.code) && t.result.code !== "0x0000";
  if (!rec.state.done && !failed) return null;
  const open = ex(S).opening;
  const matching = (id) => open && fullId(open.network) && S.chain?.network_id === open.network &&
    open.payment === id && fullId(open.tx) && open.tx !== t.id;
  const opening = (id) => matching(id) ? h("a.payment-source", { href: txHref(open.tx), "data-nav": "" }, tr("View the opening payment")) : null;
  const details = (id) => h("details.why.payment-id", h("summary", h("span", tr("Payment ID "), h("span.n", short(id, 4, 4)))), h("span.mono", id));
  if (kind === "0x0b16") {
    const rows = t.op.standingIds.map((id, index) => ["Request " + (index + 1), details(id), opening(id)]);
    return section({ name: "Payments named in this request" }, dl(rows, "wide"));
  }
  if (kind !== "0x0b15") {
    const match = t.op.standingId;
    return matching(match) ? section({ name: "Related payment" }, dl([
      [tr("Opening terms"), opening(match), tr("This request names the same payment you viewed earlier.")],
    ], "wide")) : null;
  }
  const items = t.op.items;
  const rows = items.map(({ standingId, day }, index) => {
    const n = Number(day);
    const when = n === 0 ? tr("For a place") : n <= 100000000 ? dayDate(n, true) + " UTC" : "Day " + fmt(n);
    const id = standingId.toLowerCase();
    return ["Request " + (index + 1), [when, details(id)], opening(id)];
  });
  const note = !t.block.final ? tr("Wait for this block to be final before checking your wallet.") :
    failed ? tr("Check the refusal before making another claim.") :
    tr("Check the receiving wallet for the amount paid. Some requests can be skipped.");
  return section({ name: "What was requested" }, h("p", note), dl(rows, "wide"));
}

function receiptFacts(t, rec, rules) {
  const claim = rec.type === "0x0b15";
  const missingClaim = t.kind === "0x0b15" && !t.op;
  const network = rec.network;
  const list = [];
  if (missingClaim) list.push([tr("Claim details"), tr("The validator could not read the claim. The amount and fee source are unknown.")]);
  if (claim && rec.state.done) {
    const fee = rec.fee.exact && t.fee_paid_by === null && t.fee !== "0";
    if (rec.fee.paid && t.fee_paid_by === undefined) list.push([tr("Fee source"), tr("Not recorded by this validator.")]);
    list.push([tr("Standing claim"), fee ? tr("The fee came from the claim.") : tr("The claim went through."),
      tr("This record doesn't include the amount received.")]);
  }
  if (claim && t.state === "failed") list.push([tr("Standing claim"), tr("Check the refusal and your eligibility. No payment is confirmed.")]);
  if (rec.incomplete) list.push([tr("Proposal"), tr("This record doesn't identify the proposed change.")]);
  if (network) {
    if (t.state === "failed" && t.block && t.result?.ok === false && t.result.code === "0x2208") {
      list.push([tr("Proposal"), tr("The proposal was already closed."), tr("Check the proposal status to see how it ended.")]);
    } else if (rec.type === "0x0108") {
      const action = t.op.action;
      if (action.type !== "main_stage_set" || action.decision === undefined) {
        list.push([tr("Action"), tr("This record names the action only."), tr("Read the full proposal to check the change.")]);
      } else if (action.decision === null) {
        list.push([tr("Action"), tr("The proposal asks to clear the Main Stage.")]);
      }
    } else {
      list.push([tr("Outcome"), tr("Check the proposal status to see whether the change took effect.")]);
    }
  }
  if ((claim || network || missingClaim) && Number.isInteger(rules) && rules > 0 && rules < 19) {
    list.push([tr("Availability"), tr("The current chain rules don't allow this action.")]);
  }
  return list;
}
// The explorer and the order screens read transactions separately from
// clearing. A reused transaction ID alone cannot identify a fork.
function sameMarketBlock(t, f) {
  return !!t?.block && t.result?.ok === true && ["final", "in_block"].includes(t.state) &&
    t.id === f?.txId && t.state === f.status && f.final === (t.state === "final") &&
    quantity(t.fee) && f.opType === Number(t.kind) && f.result?.code === "0x0000" &&
    f.height === t.block.height && marketWord(f.block) && f.block === t.block.root &&
    t.block.position === f.position && t.fee === f.result.feePaid &&
    (t.kind === "0x140e" || (Number.isSafeInteger(t.computation) &&
      t.computation > 0 && t.computation === f.result.ruUsed));
}

const marketWord = (v) => typeof v === "string" && /^0x[0-9a-f]{64}$/.test(v);
const marketWallet = (v) => typeof v === "string" && !/^0x0+$/.test(v) && /^0x[0-9a-f]{40}$/.test(v);
const quantity = (v) => typeof v === "string" && /^(0|[1-9][0-9]{0,38})$/.test(v);

// Only the node's matched, successful v1 row can identify a child. The
// child is an escrow identifier, not a second transaction or fee.
function marketRow(t, f) {
  const r = f?.row;
  if (!sameMarketBlock(t, f) || r?.id !== t.id || r.opVersion !== 1 || r.opType !== f.opType ||
      r.block?.root !== f.block || r.block.height !== f.height || r.block.position !== f.position ||
      r.result?.ok !== true || r.state !== f.status || r.fee !== t.fee || r.from !== t.from ||
      !marketWallet(r.signer?.address) || r.signer.keyType !== 1 ||
      (r.principal === null ? r.signer.address !== t.from :
        !marketWord(r.principal) || BigInt(r.principal) === 0n || r.principal !== t.from)) return null;
  return r.op;
}

function clearedBid(t, f) {
  if (!sameMarketBlock(t, f)) return null;
  const o = f.outcome;
  if (o === null) return f;
  const batch = t.kind === "0x1421";
  const body = batch ? marketRow(t, f) : t.op;
  if (batch && (body?.fills?.length !== 1 || !Array.isArray(body.fills) ||
      f.fillId !== objectId(t.id, 0, 0x1421))) return null;
  const bid = batch ? body.fills[0] : body;
  if (!batch && (bid?.type !== "order_fill" || bid.buyer !== t.from)) return null;
  return checkedBid(f, o, bid, batch ? f.row.signer.address : t.from, batch, body);
}

function checkedBid(f, o, bid, buyer, batch, body) {
  if (!bid || !marketWallet(o?.buyer) || o.buyer !== buyer || !marketWord(o.order) ||
      o.order !== (batch ? bid?.orderRef : bid?.order) || !marketWord(o.item) ||
      ![bid.quantity, bid.limit, o.units, o.paid, o.price, o.back].every(quantity) ||
      (batch && (!quantity(body.maxTotal) || BigInt(body.maxTotal) < BigInt(bid.limit))) ||
      BigInt(o.units) > BigInt(bid.quantity) || (o.units !== "0") !== o.bought ||
      BigInt(o.paid) !== BigInt(o.price) * BigInt(o.units) ||
      BigInt(o.paid) + BigInt(o.back) !== BigInt(bid.limit) || !Array.isArray(o.from)) return null;
  let n = 0n;
  for (const sale of o.from) {
    if (!marketWord(sale?.order) || !marketWallet(sale.seller) || sale.seller === o.buyer || !quantity(sale.units) || sale.units === "0") return null;
    n += BigInt(sale.units);
  }
  return n === BigInt(o.units) ? f : null;
}

// Match by signed ordinal, never by the number or order of successful bids.
// A skipped attempt and a missing index entry are indistinguishable here.
function batchFacts(t, f, op, stage, C) {
  const rows = f.fillOutcomes;
  const n = op.fills.length;
  if (n > 16 || !["1", "2"].includes(op.mode) || !quantity(op.maxTotal) ||
      !Array.isArray(rows) || rows.length !== n || f.outcome !== null || f.fillId != null) return null;
  const facts = [["Batch", op.mode === "1" ? "All or nothing" : "Best effort"],
    ["Maximum outlay", `${exact(op.maxTotal)} ${C.unit}`, "The network fee is separate."]];
  const seen = new Set();
  let held = 0n;
  for (let i = 0; i < n; i++) {
    const bid = op.fills[i], proof = rows[i];
    if (!marketWord(bid?.orderRef) || seen.has(bid.orderRef) || !quantity(bid.limit) ||
        !quantity(bid.quantity) || bid.quantity === "0" || proof?.index !== i ||
        proof.fillId !== objectId(t.id, i, 0x1421)) return null;
    seen.add(bid.orderRef);
    facts.push([tr`Bid ${i + 1} of ${n}`, h("span.mono", bid.orderRef)]);
    if (proof.outcome === null) {
      facts.push([tr("Settlement"), tr("No clearing record here. No purchase, refund or skipped bid confirmed.")]);
      continue;
    }
    if (!checkedBid(f, proof.outcome, bid, f.row.signer.address, true, op)) return null;
    held += BigInt(bid.limit);
    if (held > BigInt(op.maxTotal)) return null;
    facts.push(...saleFacts(proof.outcome, stage, C));
  }
  return facts;
}

function marketRows(t, f, C) {
  if (!["0x140d", "0x140e", "0x1420", "0x1421"].includes(t.kind)) return [];
  const cancel = t.kind === "0x140d" || t.kind === "0x1420";
  const label = cancel ? tr("Cancellation") : tr("Settlement");
  if (!["in_block", "final"].includes(t.state) || t.result?.ok !== true) {
    const reason = t.state === "replaced" ? tr("Another transaction used this number.")
      : t.state === "failed" ? tr("This attempt failed. Check the fee above.")
        : tr("No result on the current chain.");
    return [[label, tr`${reason} No sale or release is confirmed here.`]];
  }
  const stage = t.state === "final" ? "Final." : "In this block. It can still change.";
  if (t.kind === "0x140d") {
    const rows = [[label, tr`${stage} Cancelling a listing is separate from returning a buyer's bid. Check the bid's own record.`]];
    const entries = t.op?.type === "order_cancel" && t.op.orders;
    if (Array.isArray(entries) && entries.length > 0 && entries.length <= 16 &&
        entries.every((e) => e?.form === "stored" && marketWord(e.order)) &&
        new Set(entries.map((e) => e.order)).size === entries.length) {
      rows.push([tr("Stored listings"), tr("A wallet can clear an expired listing or one invalidated by its maker's counter. The signer may not be the seller.")]);
      for (const e of entries) rows.push([tr("Listing cancelled"), h("span.mono", e.order)]);
    }
    return rows;
  }
  if (t.kind === "0x1420") {
    const op = marketRow(t, f);
    if (!marketWord(op?.maker) || !/^0x0{24}/.test(op.maker) || BigInt(op.maker) === 0n ||
        (f.row.principal === null && op.maker.slice(-40) !== t.from.slice(2)) ||
        !quantity(op.counter) || BigInt(op.counter) >= (1n << 64n) - 1n) return [[label, tr("Cancellation details unavailable. No release confirmed.")]];
    return [[label, tr`${stage} The seller's order counter changed from ${op.counter} to ${BigInt(op.counter) + 1n}.`],
      [tr("Maker wallet"), h("span.mono", "0x" + op.maker.slice(-40))],
      [tr("Locked items"), tr("The counter change does not unlock items. Check the listing for a separate cancellation or expiry.")]];
  }
  if (t.kind === "0x1421") {
    const op = marketRow(t, f);
    if (Array.isArray(op?.fills) && op.fills.length > 1) {
      return batchFacts(t, f, op, stage, C) || [[label, tr("No matching sale result for this batch.")]];
    }
  }
  const result = clearedBid(t, f);
  if (!result?.outcome) return [[label, tr("No matching sale result here. A bid alone confirms neither a purchase nor a refund.")]];
  return saleFacts(result.outcome, stage, C);
}

function saleFacts(o, stage, C) {
  const label = tr("Settlement");
  const money = (v) => `${exact(v)} ${C.unit}`;
  const sellers = o.from.flatMap((sale) => [["Seller", h("span.mono", sale.seller)],
    ["Listing filled", h("span.mono", sale.order)], ["Units sold", sale.units]]);
  return [[label, tr`${stage} ${o.bought ? "Units went to the buyer at settlement." : "No units changed hands."} This does not show the current owner.`],
    [tr("Buyer"), h("span.mono", o.buyer)], [tr("Listing requested"), h("span.mono", o.order)],
    [tr("Units bought"), o.units], [tr("Purchase price"), money(o.paid), tr("The transaction fee is separate. This is not the seller's net payment.")],
    [tr("Bid returned"), money(o.back)], ...sellers];
}


// The opening record tells us the daily cost. Current spare funds, a
// scheduled stop and claim eligibility require a separate account read.
export function paymentPlanAt(chain, listing, t) {
  const data = listing?.data, unit = currencyOfId(t?.op?.assetId);
  if (!unit || t.kind !== "0x0b10" || t.state !== "final" || !fullId(t.id) ||
      !fullId(t.block?.root) || !t.block.final || chain?.state !== "live" ||
      chain.currency?.symbol !== unit || chain.currency?.decimals !== 18 ||
      !fullId(chain.network_id) || listing?.read?.network !== chain.network_id ||
      !Array.isArray(data?.ops) || !(Number.isInteger(data.ruleVersion) && data.ruleVersion >= 19) ||
      data.ruleVersion !== chain.rule_version || data.currencyAsset !== chain.currency.asset_id ||
      data.currencyAsset !== t.op.assetId || t.fee_asset !== data.currencyAsset) return null;
  const rec = txRecord(t);
  if (!rec.state.done || rec.type !== t.kind) return null;
  function listed(code, name, primaryType) {
    const rows = data.ops.filter((op) => op && (op.name === name || op.opType === code));
    const item = rows[0];
    return rows.length === 1 && item.opType === code && item.opVersion === 1 && item.name === name &&
      item.primaryType === primaryType && item.principalZero === false;
  }
  if (!listed(0x0b10, "STANDING_OPEN", "StandingOpen") || !listed(0x0b11, "STANDING_TOPUP", "StandingTopup")) return null;
  return { unit, daily: BigInt(t.op.rate) * BigInt(t.op.seats),
    stop: listed(0x0b12, "STANDING_STOP", "StandingStop"), claim: listed(0x0b15, "STANDING_CLAIM", "StandingClaim") };
}

export function paymentDays(daily, text) {
  if (typeof text !== "string" || text.length > 40 || daily <= 0n) return { problem: tr("Check the amount.") };
  const n = parseAmount(text);
  if (n.problem) return n;
  if (n.units > 21n * 10n ** 27n) return { problem: tr("The amount exceeds the payment limit.") };
  return { amount: n.units, days: n.units / daily, remainder: n.units % daily };
}

function reviewFunding(S, t) {
  const X = ex(S);
  const plan = paymentPlanAt(S.chain, X.fundingOps, t);
  if (!plan) { delete X.fundingPlan; return null; }
  const { unit, daily } = plan;
  const key = [S.chain.network_id, t.id, t.block.root, S.chain.rule_version, t.op.assetId].join("-");
  if (X.fundingPlan?.key !== key) X.fundingPlan = { key, open: false, text: "" };
  const model = X.fundingPlan;
  const answer = h("output", { "aria-live": "polite", "aria-atomic": "true" });
  const update = () => {
    const n = paymentDays(daily, model.text);
    answer.textContent = n.problem || n.days.toLocaleString("en-US") + (n.days === 1n ? " full day" : " full days") +
      (n.remainder ? " and " + exact(n.remainder) + " " + unit + " toward day " + (n.days + 1n).toLocaleString("en-US") : "");
  };
  update();
  return h("section.card.payplan", h("details.why", { open: model.open, ontoggle: (e) => { model.open = e.target.open; } },
    h("summary", tr("Plan a top-up")),
    h("p", exact(daily) + " " + unit + " per day"),
    h("div.payfields", h("label.field", h("span", "Amount to add in " + unit), h("input.input", {
      type: "text", maxlength: 40, inputmode: "decimal", autocomplete: "off", id: "topup-" + key, value: model.text,
      oninput: (e) => { model.text = e.target.value; update(); },
    }))), answer,
    h("p", tr("Fees and the existing balance are excluded.")),
    h("p", tr("Only the original identity and wallet can add funds while the payment is active and no stop is pending.")),
    h("p", tr("Read-only estimate. You cannot send funds here."))),
    plan.stop ? h("details.why", h("summary", tr("When would payments stop?")),
      h("p", tr("Stopping can take several days. The stop date and any return to the original wallet depend on current funding and storage."))) : null,
    plan.claim ? h("details.why", h("summary", tr("What can I claim?")),
      h("p", [
        "A place can cover several days. You don’t request a specific day.",
        "Only the current UTC day can qualify. Available places are limited.",
        "Today and the previous six UTC days can qualify. A draw decides who can receive a payment.",
        "Only the previous seven UTC days can qualify. The daily budget is shared.",
      ][t.op.mode - 1]),
      h("p", tr("Claims depend on membership and eligible days. Open a claim in this tab to check whether it names this payment."))) : null);
}


// Read the limited custody fields only when the chain and transaction reads
// agree on the same occurrence. Each block has its own cache entry.
const custodyFields = {
  0x1464: ["ATTESTOR_SET_CREATE", ["threshold"]],
  0x1465: ["CUSTODY_ATTEST", ["approvalsUntilMs", "auditMs", "classIndex", "count", "reportHash", "serial", "validUntilMs", "workId"]],
  0x1466: ["SEAL_OPEN", ["classIndex", "workId"]],
};
const custodyKind = (t) => /^0x146[456]$/.test(t?.kind);
// Finality can change on both reads together. Keep the same fold and
// focus when it does. Check the two finality flags on every display.
const custodyKey = (t) => [t.id, t.block?.root, t.block?.position].join(":");
const fullId = (x) => typeof x === "string" && /^0x[0-9a-f]{64}$/.test(x) && !/^0x0+$/.test(x);
const countInt = (x) => Number.isSafeInteger(x) && x >= 0;
const digitsOnly = (x) => typeof x === "string" && /^(0|[1-9][0-9]{0,38})$/.test(x);

export function custodyFieldsOf(t, d, id) {
  const b = t?.block, r = d?.row, a = r?.block, k = r?.signer;
  const pair = custodyFields[r?.opType], o = r?.op;
  if (!custodyKind(t) || !pair || !k || !b || !a || !o || !r.result || !d.result || !t.result ||
      !fullId(id) || id !== t.id || r.id !== id || d.txId !== id || r.kind !== t.kind ||
      r.opType !== Number(t.kind) || d.opType !== r.opType || r.opVersion !== 1 || r.name !== pair[0]) return null;
  if (!fullId(b.root) || b.root !== a.root || b.root !== d.block ||
      !countInt(b.height) || a.height !== b.height || d.height !== b.height ||
      !countInt(b.position) || a.position !== b.position || d.position !== b.position ||
      !countInt(b.of) || b.of !== a.of || b.position >= b.of || !countInt(b.time) || a.time !== b.time ||
      typeof b.final !== "boolean" || b.final !== a.final || b.final !== d.final ||
      typeof b.safe !== "boolean" || a.safe !== b.safe) return null;
  const code = t.result.code, ok = code === "0x0000";
  if (!/^0x[0-9A-F]{4}$/.test(code) || r.result.code !== code || d.result.code !== code.toLowerCase() ||
      t.result.ok !== ok || r.result.ok !== ok || !countInt(t.result.detail) ||
      t.result.detail !== r.result.detail || t.result.detail !== d.result.detail ||
      t.state !== (ok ? b.final ? "final" : "in_block" : "failed") || d.status !== t.state || r.state !== t.state ||
      !digitsOnly(t.fee) || t.fee === "0" || !digitsOnly(t.max_fee) || BigInt(t.fee) > BigInt(t.max_fee) ||
      BigInt(t.max_fee) >= 1n << 128n || r.fee !== t.fee || d.result.feePaid !== t.fee || t.max_fee !== r.maxFee ||
      !countInt(t.computation) || !t.computation || d.result.ruUsed !== t.computation ||
      !fullId(t.from) || t.from !== r.from || t.from !== r.principal || !countInt(t.nonce) || r.nonce !== String(t.nonce) ||
      k.keyType !== 1 || !fullId(k.keyId) || !/^0x[0-9a-f]{40}$/.test(k.address) ||
      k.keyId !== "0x" + "0".repeat(24) + k.address.slice(2)) return null;
  if (Object.keys(o).length !== pair[1].length || !pair[1].every((field) =>
    Object.prototype.hasOwnProperty.call(o, field) && (["workId", "reportHash"].includes(field) ?
      fullId(o[field]) : digitsOnly(o[field]) && BigInt(o[field]) < (1n << 64n)))) return null;
  if (o.threshold != null && (o.threshold === "0" || BigInt(o.threshold) > 16n)) return null;
  if (o.classIndex != null && BigInt(o.classIndex) > 255n) return null;
  return { ok, signer: k.address, op: o };
}

function custodyView(X, t, id) {
  if (t.state === "waiting_for_block" || !t.block)
    return notHere(tr("Custody request"), tr("Waiting for a block"), tr("An earlier result may have changed. Check again before trying to send anything."));
  if (!t.result) return notHere(tr("Custody request"), tr("Result unavailable"), tr("The block does not include a record of what happened here."));
  const d = X.custody?.[custodyKey(t)];
  const v = custodyFieldsOf(t, d, id);
  if (!v) return d === undefined ? loading(tr("Checking the receipt…")) :
    notHere(tr("Custody request"), tr("Receipt unavailable"), tr("This validator could not match both records. Wait for them to agree before trying again."));
  const o = v.op, unit = currencyOfId(t.fee_asset);
  const facts = [];
  const identity = (label, value) => [label, h("span.mono", value)];
  let title, note;
  if (t.kind === "0x1464") {
    title = v.ok ? tr("Group created") : tr("Group creation refused");
    if (v.ok) note = "A report needs " + plural(Number(o.threshold), "approval") + ".";
    facts.push([tr("Approvals requested"), o.threshold]);
  } else {
    facts.push(identity("Work ID", o.workId), [tr("Class"), o.classIndex]);
    if (t.kind === "0x1465") {
      title = v.ok ? tr("Custody report recorded") : tr("Custody report refused");
      if (v.ok) note = tr("A report alone cannot verify who holds the physical item.");
      const date = (ms) => Number(ms) <= 8640000000000000 ? new Date(Number(ms)).toISOString().replace("T", " ").replace("Z", " UTC") : "Time unavailable";
      facts.push([tr("Serial"), o.serial], [tr("Count reported"), o.count], ["Audit time", date(o.auditMs)],
        ["Valid until", date(o.validUntilMs)], ["Approval deadline", date(o.approvalsUntilMs)], identity("Report hash", o.reportHash));
    } else {
      title = v.ok ? tr("Seal opened") : tr("Seal opening refused");
      if (v.ok) note = tr("This record does not confirm delivery.");
    }
  }
  const state = t.block.final ? "Final" : "Not final";
  const fee = BigInt(t.fee).toLocaleString("en-US");
  const technical = h("details.why", h("summary", tr("Technical details")),
    dl([[tr("Result code"), h("span.mono", t.result.code)],
      [tr("Exact fee in base units"), h("span.mono", t.fee)],
      [tr("Computation"), plural(t.computation, "unit")],
      identity("Transaction ID", id), identity("Block ID", t.block.root)], "wide"));
  return h("div", hero({ label: tr("Custody request"), tags: tag(state, t.block.final ? "final" : "partial"),
    h1: title,
    lede: [note, t.block.final ? "" : "This block can change. Wait for it to be final."].filter(Boolean).join(" ") }),
    section({ name: v.ok ? "Details" : "Request details" }, dl([
      [tr("Fee paid"), unit ? exact(t.fee) + " " + unit : [fee, " ", h("span.baseunit", tr("base units"))], unit ? null : tr("The receipt does not name the currency.")],
      ...facts, identity("Signing wallet", v.signer), identity("Identity", t.from),
      [tr("Block"), link(blockHref(t.block.height), fmt(t.block.height))],
    ], "wide"), technical));
}

function championFacts(t, rec) {
  if (!["0x1136", "0x1137"].includes(t.kind) || !t.block || rec.state.key === "lost" || !t.result) return [];
  const o = t.op, release = t.kind === "0x1137";
  if (!fullId(o?.champion) || o.type !== (release ? "champion_release" : "champion_list")) return [];
  if (release) return [[tr("Release"), rec.state.done ? tr("Check the current champion record before relying on this release.") :
    tr("This request alone does not confirm a release.")]];
  if (![o.term, o.step].every(countInt)) return [];
  return [[tr("Key creation"), tr("One step alone cannot confirm a finished key.")]];
}

function txPage(S, A, id) {
  const t = ex(S).tx[id];
  if (t === undefined) return wrap("Transaction", loading(tr("Reading the transaction…")));
  if (t === null) {
    const p = ex(S).pool[id];
    // unread yet, or a block holds it and the chain's read hasn't caught up
    if (p === undefined || (p && ["in_block", "final", "failed"].includes(p.status))) return wrap("Transaction", loading(tr("Reading the transaction…")));
    if (p && p.status === "pending") return wrap("Transaction", waitingPage(id, seenBlock(memo(S), id) ? waitNote(seenBlock(memo(S), id).until, pageNow(S), (ms) => `${hm(ms)} UTC`) : null));
    // the pool's route didn't answer (a 503, a timeout): not "not here"
    if (p) return wrap("Transaction", notHere(tr("Transaction"), tr("This validator didn't answer."), tr("This page asks it again every few seconds.")));
    return wrap("Transaction", notHere(tr("Transaction"), tr("Not on this chain."), tr`No transaction here has ID ${short(id, 6, 4)}. Transfers waiting to go into a block show only on the computer that sent them.`));
  }
  if (custodyKind(t)) return wrap("Transaction", custodyView(ex(S), t, id));
  // the record: what it did in plain words, who signed, its fee and where it is
  // a bid carries what the node's fills read said of it, where it was read
  // (a page state made before the fills read has no map for it)
  const f = (ex(S).fill || {})[`${id}:${t.block?.root}:${t.state}`];
  const tx = t.kind === "0x140e" ? { ...t, fill: clearedBid(t, f) } : t;
  const C = { ...recCtx(S), redraw: A && A.rerender ? () => A.rerender() : null }, rec = txRecord(tx, C);
  const outcome = fillOutcomeWords(tx, C);
  const transfer = t.kind === "transfer" && t.amount != null && !!t.to;
  const blk = t.block || null, never = NEVER[t.state] || null;
  // in a block, yet waiting for one: only a block off the chain holds it
  const lost = !!blk && t.state === "waiting_for_block";
  // whether it waits in the pool the node knows only for its own (the send book)
  const waits = t.own === "out";
  const settled = !!blk && !lost && (blk.final || t.state === "final");
  // a block that held it and wasn't kept (txstate.js): waiting for a later
  // block, or past its expiry, to look for it first; and the block this
  // page saw it in, where the node's row no longer names one
  const after = !rec.state.done && !!rec.state.note;
  const was = after && !blk ? seenBlock(C.seen, t.id) : null;
  const k = rec.state.done ? [DONE, "final", "check"] : after ? [rec.state.words, "", null] : lost && !waits ? ["Not on the chain", "partial", null] : TX_TAG[t.state] || [rec.state.words, "", null];
  const failed = t.state === "failed" || (t.result && !t.result.ok);
  const at = blk ? `on ${dayDate(dayOf(blk.time))} at ${hm(blk.time)} UTC` : null;
  const remark = after ? ` ${rec.state.note}`
    : lost ? (waits ? tr(" Only a block off the chain holds it, so it isn't on the chain yet.") : tr(" Only a block off the chain holds it."))
    : failed && blk && (rec.network || rec.payment || rec.type === "0x0b15") ? tr(" The request failed.")
    : failed && blk ? (transfer ? tr(" It failed: the amount didn't move and its fee was charged.") : tr(" It failed: nothing changed and its fee was charged."))
    : blk && !t.result ? tr(" Its result wasn't recorded here.")
    : never ? tr(" It was never in a block.")
    : !blk ? tr(" It isn't in a block yet.")
    : rec.state.note ? ` ${rec.state.note}.` : null;
  // a transfer leads with its amount and says the record under it; any other
  // type leads with the record itself
  const h1 = transfer ? [h("span.examt", amountOf(t)), h("span.unit", unitOf(S, t))] : partsNodes(rec.words, C);
  const lede = transfer ? [...partsNodes(rec.words.slice(0, -1), C), at ? `, ${at}.` : ".", remark]
    : [at ? `In a block made ${at}.` : null, remark].filter(Boolean).map((x, i) => (i === 0 ? x.trim() : x));
  const appr = explorerApprovals(t.signers);
  const idLine = h("div.exid", h("span.label", "ID"), h("span.mono.ph-hide", short(t.id, 8, 6)), h("span.mono.ph-show", short(t.id, 6, 4)), copyLink(t.id, "the transaction's ID"));
  const fact = lost ? ["On the chain", waits ? "Not yet" : "No", waits ? "Waiting for a block" : null] : blk ? finalFact(S, settled, t.final_time, blk.time, t.final_eta, !!blk.safe) : null;
  const blkLink = () => (blk ? link(blockHref(lost ? blk.root : blk.height), fmt(blk.height)) : null);
  const fig = h("figure.figure.chfig.hfig", h("div.chcard", h("div.rfhead", h("b", transfer ? tr`Transfer of ${unitOf(S, t)}` : rec.label)), transfer ? ["w", "m", "n"].map((z) => flowSvg(S, t, z)) : null,
    facts(blk ? [lost ? tr("In a block off the chain") : tr("In block"), blkLink(), tr`${hms(blk.time)} UTC`] : was ? [tr("In a block off the chain"), link(blockHref(was.root), fmt(was.height)), null] : [tr("In block"), never ? tr("Never") : tr("Not yet"), never ? k[0] : tr("Waiting for a block")], was ? [tr("On the chain"), tr("No"), null] : fact)));
  const top = hero({ label: rec.label, tags: tag(k[0], k[1], k[2]), h1, lede: lede.length ? lede : null, under: idLine, fig });
  // the result in the chain's own words, where its block's execution recorded
  // it; a refusal in the record's words (the node's say "transfer")
  const notFinal = blk && !settled ? `In block ${fmt(blk.height)}, ${blk.safe ? "safe, " : ""}not final yet.` : null;
  const uncertainClaim = (rec.payment || rec.type === "0x0b15") && t.result && rec.outcome === "asked" && !lost;
  const res = uncertainClaim ? [unrec("Result unclear"), "Check the transaction and its block together."]
    : lost ? [unrec("Not counted"), "The block that holds it isn't on the chain, so its run there didn't count."]
    : t.result ? (t.result.ok ? [okMark(), [t.result.words || (transfer ? "The amount moved." : null), notFinal ? ` ${notFinal}` : null]] : [badMark(), [rec.refusal, notFinal ? ` ${notFinal}` : null]])
    : blk ? [unrec(), "This validator read the block from its stored bytes, which hold no results."]
    : never ? [unrec(k[0]), rec.refusal || never] : [unrec("Not in a block yet"), null];
  const pos = blk ? (blk.of > 1 ? `The ${nth(blk.position)} of its ${plural(blk.of, "transaction")}` : "Its only transaction") : null;
  const details = section({ name: "Details" }, dl([
    [tr("Result"), res[0], res[1]],
    [tr("Signed"), partsNodes(rec.signer, { ...C, full: true, lower: true })],
    ["ID", h("span.mono", t.id)],
    [tr("Fee"), feeDetail(rec), rec.fee.most],
    ...receiptFacts(t, rec, S.chain?.rule_version),
    ...championFacts(t, rec),
    ...paymentFacts(t, rec),
    rec.fee.by ? [tr("Fee paid by"), partsNodes(rec.fee.by.who, { ...C, full: true }), rec.fee.by.words] : null,
    rec.held ? [tr("Held"), rec.held] : null,
    // a batch's payments, each its recipient, amount and whether it waits for its claim
    ...batchPayments(t, C).map((p, i) => [`Payment ${i + 1}`, partsNodes([p.who], { ...C, full: true }), [p.amount, p.held ? `. ${p.held}` : ""]]),
    rec.made ? [rec.made.label, h("a", { href: rec.made.href, "data-nav": "" }, rec.made.words), h("span.mono", short(rec.made.id))] : null,
    // the page it made, where its family's record names one (records.js pageLink)
    rec.link ? [rec.link.label, h("a", { href: rec.link.href, "data-nav": "" }, rec.link.words)] : null,
    t.computation != null ? [tr("Computation"), plural(t.computation, "unit"),
      t.kind === "0x1421" ? tr("Work and fees cover the whole transaction, including attempted bids.") : null] : null,
    transfer ? ["To", whoFull(S, t.to, ownSide(t, "in"))] : null,
    ...(rec.payment ? [] : linkRows(t, C)),
    outcome ? [tr("Outcome"), outcome] : null,
    ...marketRows(t, f, C),
    [tr("Block"), blk ? blkLink() : was ? link(blockHref(was.root), fmt(was.height)) : never ? tr("Never") : tr("Not yet"), lost || was ? tr("Off the chain") : pos],
    appr && appr.approved ? [tr("Approved with"), appr.approved] : null,
    appr && appr.added ? [tr("New signers"), appr.added] : null,
  ], "wide"));
  // an AI provider's change: the listing or the serving keys it set
  const pa = providerOf(t);
  const mid = modelIdOfTx(t);
  const ai = mid ? modelRecord(S, A, t, (ex(S).model || {})[mid]) : pa ? providerRecord(S, A, t, (ex(S).prov || {})[pa]) : null;
  // the details of the change: each of the op's own values under a plain name
  // (txdetails.js), where the node read them and no section above draws them;
  // not for an operation with its own screen and no plain words here yet
  // (txdetails.js OWN_SCREEN), nor for one whose screens are elsewhere
  // (txdetails.js ON_6529IO)
  const vals = (["0x1136", "0x1137"].includes(t.kind) && !championFacts(t, rec).length) || rec.payment || pa || mid || rec.type === "unknown" || rec.incomplete || noDetails(t) ? [] : opDetails(t, C);
  return wrap(rec.label, top, ai, reviewFunding(S, t), standingRequests(S, t, rec), details, vals.length ? section({ name: "Details of the change" }, dl(vals, "wide")) : null);
}

// What a transaction made or acted on, by its operation's fields (`op`,
// chain-tx's tx_ops): each entry names the field that holds an object's
// ID, the Details row's label, the object's own page, and its name as the
// page knows it. Each family adds its own entry. A row shows where the
// field holds an ID; a transfer's asset has its own row (linkRows).
const COMMUNITY = "A community asset: anyone with an identity can make one with any symbol. Check its ID.";
export const OP_LINKS = [
  // created assets (rule version 12): a create's own symbol, an issue's or
  // a burn's as the page read the asset
  { field: "asset", label: "Asset", href: assetHref, name: (t, C, id) => (t.op.symbol || (C.asset && C.asset(id) || {}).symbol || null), note: () => COMMUNITY },
  // the 6529 NFT (rule version 12): the collection a create made or a
  // work joins, and the work a create made or any other change acted on
  { field: "collection", label: "Collection", href: collectionPath, name: () => null, note: (t) => (t.op.type === "collection_create" ? "Its controller's works can join it." : null) },
  { field: "work", label: "Work", href: workPath, name: (t, C, id) => workByName(C, id), note: (t) => (t.op.type === "work_create" ? "A draft until each creator accepts it." : null) },
  // the 6529 NFT market (rule version 14): the listing a create made or a
  // bid named, on its own page (market.js buyPath)
  { field: "order", label: "Listing", href: (id) => `/market/buy/${id}`, name: () => null, note: (t) => (t.op.type === "order_create" ? "The page a buyer opens it on." : null) },
];
// The Details rows of what a transaction moved, made or acted on, each
// linked to its own page with its whole ID: a transfer's asset other than
// the currency, then each OP_LINKS field the operation holds.
function linkRows(t, C) {
  const rows = [];
  const a = t.kind === "transfer" && t.asset ? assetOf(t.asset) : null;
  if (a && !a.currency) rows.push([tr("Asset"), link(assetHref(a.id), a.named === false ? short(a.id) : a.sym), [h("span.mono", a.id), a.note ? [h("br"), COMMUNITY] : null]]);
  const o = t.op && typeof t.op === "object" ? t.op : null;
  // a batch payment pays only in the chain's currency (rule version 18), so
  // its asset is no object of its own to open
  if (o && t.kind !== "transfer" && o.type !== "batch_transfer") {
    for (const L of OP_LINKS) {
      const id = typeof o[L.field] === "string" && /^0x[0-9a-fA-F]{64}$/.test(o[L.field]) ? o[L.field].toLowerCase() : null;
      if (!id) continue;
      const note = L.note ? L.note(t, C, id) : null;
      rows.push([L.label, link(L.href(id), L.name(t, C, id) || short(id)), [h("span.mono", id), note ? [h("br"), note] : null]]);
    }
  }
  return rows;
}

// One this validator's pool holds, no block yet: what the node can say of
// it before its block (its ID alone), and that the page shows what it did
// once a block takes it. The page reads it again every 5 seconds.
// `note`: where this page saw it in a block that wasn't kept, that said.
function waitingPage(id, note) {
  const idLine = h("div.exid", h("span.label", "ID"), h("span.mono.ph-hide", short(id, 8, 6)), h("span.mono.ph-show", short(id, 6, 4)), copyLink(id, "the transaction's ID"));
  const fig = h("figure.figure.chfig.hfig", h("div.chcard", h("div.rfhead", h("b", tr("Transaction"))), facts([tr("In block"), tr("Not yet"), tr("Waiting for a block")])));
  return hero({ label: tr("Transaction"), tags: tag("Waiting for a block"), h1: tr("Waiting for a block."),
    lede: note ? tr`${note} This validator has it. Once a block takes it, this page shows what it did.` : tr("This validator has it. Once a block takes it, this page shows what it did."), under: idLine, fig });
}

// ---------------------------------------------------------------- an account
function holdsSvg(S, v, size) {
  const W = WIDTH[size];
  const av = units(v.available), vest = units(v.vesting), tot = av + vest;
  const aw = vest === 0n ? W : Math.max(6, Math.min(W - 9, Number((BigInt(W) * 1000n * av) / tot) / 1000));
  const unit = v.currency || cur(S);
  // vesting only where there is any: a holder's bar is its balance alone
  return s("svg", { class: `exfig fig-${size}`, viewBox: `0 0 ${W} ${vest > 0n ? 62 : 38}`, role: "img", "aria-label": vest > 0n ? tr`Balance ${amount(v.available)}, vesting ${amount(v.vesting)} ${unit}.` : tr`Balance ${amount(v.available)} ${unit}, nothing vesting.` },
    s("text", { class: "exb-t", x: 0, y: 12 }, "Balance"), s("text", { class: "exb-n", x: 0, y: 32 }, amount(v.available)),
    vest > 0n ? [s("text", { class: "exb-t", x: W, y: 12, "text-anchor": "end" }, "Vesting"), s("text", { class: "exb-n", x: W, y: 32, "text-anchor": "end" }, amount(v.vesting))] : null,
    vest > 0n ? (av > 0n ? [s("rect", { class: "exb-av", x: 0, y: 44, width: aw.toFixed(1), height: 16, rx: 3 }), s("rect", { class: "exb-vest", x: (aw + 3).toFixed(1), y: 44.6, width: (W - aw - 3.6).toFixed(1), height: 14.8, rx: 3 })]
      : s("rect", { class: "exb-vest", x: 0.6, y: 44.6, width: W - 1.2, height: 14.8, rx: 3 })) : null);
}

// The last seven days, each as the node holds it: paid, today's not paid
// yet, paid with a later day's lump, not recorded (before its ledger), or
// nothing paid.
export function earnedDays(v, today, first) {
  const by = new Map((v.days || []).map((x) => [x.day, x]));
  const lump = new Map();
  for (const x of v.days || []) if (x.paid_for && x.paid_for.first_day != null && x.paid_for.first_day < x.paid_for.last_day) for (let d = x.paid_for.first_day; d < x.paid_for.last_day; d++) lump.set(d, x.paid_for.last_day);
  const out = [];
  for (let d = today - 6; d <= today; d++) {
    const x = by.get(d);
    const state = first != null && d < first ? "before" : x && x.award ? "paid" : d === today ? "open" : lump.has(d) ? "lump" : !x || x.awards_recorded === false ? "unrecorded" : d === today - 1 ? "unsettled" : "none";
    out.push({ day: d, state, total: x && x.award ? units(x.award.total) : null, with: lump.get(d) || null });
  }
  return out;
}
function earnedSvg(list, size) {
  const narrow = size === "n", W = WIDTH[size];
  const gap = narrow ? 8 : 14, cw = (W - gap * (list.length - 1)) / list.length, top = 18, base = top + 72;
  const max = list.reduce((m, x) => (x.total != null && x.total > m ? x.total : m), 0n);
  const lastPaid = list.map((x) => x.total != null && x.total > 0n).lastIndexOf(true);
  const kids = [s("defs", s("pattern", { id: `exEHatch${size}`, width: "6", height: "6", patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("line", { x1: "0", y1: "0", x2: "0", y2: "6", class: "ch-hatch-l" }))),
    s("line", { class: "exd-base", x1: 0, y1: base, x2: W, y2: base })];
  list.forEach((x, i) => {
    const X0 = i * (cw + gap), cx = X0 + cw / 2;
    if (x.state === "before" || x.state === "unsettled") return;
    if (x.state === "open" || x.state === "unrecorded") {
      kids.push(s("rect", { class: `exd-open${x.state === "unrecorded" ? " unrec" : ""}`, x: X0.toFixed(1), y: top + 14, width: cw.toFixed(1), height: base - top - 14, rx: 3, fill: x.state === "unrecorded" ? `url(#exEHatch${size})` : null }));
      if (x.state === "open" && !narrow) kids.push(s("text", { class: "exd-t", x: cx.toFixed(1), y: top + 8, "text-anchor": "middle" }, "Not paid"));
    } else if (x.state === "lump") {
      kids.push(s("path", { class: "exd-lump", d: `M${(X0 + 2).toFixed(1)} ${base - 3} H${(X0 + cw - 2).toFixed(1)}` }));
    } else if (x.state === "paid" && max > 0n) {
      const hgt = Math.max(2, Number((BigInt(base - top) * 1000n * x.total) / max) / 1000);
      kids.push(s("rect", { class: `exd-col${i === lastPaid ? " last" : ""}`, x: X0.toFixed(1), y: (base - hgt).toFixed(1), width: cw.toFixed(1), height: hgt.toFixed(1), rx: 3 }));
      if (i === lastPaid) kids.push(s("text", { class: "exd-n", x: cx.toFixed(1), y: (base - hgt - 6).toFixed(1), "text-anchor": "middle" }, amount(x.total.toString(), { dp: 0, mode: "round" })));
    }
    kids.push(s("text", { class: "exd-t", x: cx.toFixed(1), y: base + 18, "text-anchor": "middle" }, dayDate(x.day).slice(0, 3)));
  });
  const words = (x) => (x.state === "paid" ? amount(x.total.toString()) : x.state === "open" ? "today not paid yet" : x.state === "unsettled" ? "nothing yet" : x.state === "lump" ? `paid with ${dayDate(x.with)}` : x.state === "unrecorded" ? "not recorded" : x.state === "before" ? "before the chain" : "nothing");
  return s("svg", { class: `exfig fig-${size}`, viewBox: `0 0 ${W} 114`, role: "img", "aria-label": tr`Earned each day from ${dayDate(list[0].day)}: ${list.map(words).join(", ")}.` }, kids);
}

// An account's last transfers read, oldest to newest: what each moved in
// or out, the ones that moved nothing (failed, or not known to) a mark on
// the line. Where its days aren't read whole.
export const LAST_MOVES = 12;
function lastMovesSvg(rows, size) {
  const W = WIDTH[size], narrow = size === "n", list = rows.slice(0, LAST_MOVES).reverse();
  const gap = narrow ? 4 : 8, cw = (W - gap * (LAST_MOVES - 1)) / LAST_MOVES, x0 = (LAST_MOVES - list.length) * (cw + gap), mid = 44, half = 36;
  const max = list.reduce((m, t) => (moved(t) && units(t.amount) > m ? units(t.amount) : m), 0n);
  const hgt = (u) => (max === 0n ? 0 : Math.max(2, Number((BigInt(half) * 1000n * u) / max) / 1000));
  const kids = [s("line", { class: "exd-base", x1: 0, y1: mid, x2: W, y2: mid })];
  list.forEach((t, i) => {
    const X0 = x0 + i * (cw + gap);
    if (!moved(t)) return kids.push(s("rect", { class: "exd-open", x: X0.toFixed(1), y: mid - 3, width: cw.toFixed(1), height: 6, rx: 2 }));
    const y = units(t.amount), hh = hgt(y);
    kids.push(s("rect", { class: t.dir === "in" ? "exm-in" : "exm-out", x: X0.toFixed(1), y: (t.dir === "in" ? mid - hh : mid).toFixed(1), width: cw.toFixed(1), height: hh.toFixed(1), rx: 2 }));
  });
  // which way time runs: the oldest's time under the left end, the newest's under the right
  const when = (t) => (dayOf(t.time) === dayOf(list[list.length - 1].time) ? `${hm(t.time)} UTC` : `${dayDate(dayOf(t.time)).slice(4)} ${hm(t.time)}`);
  if (list.length > 1) kids.push(s("text", { class: "exd-t", x: x0.toFixed(1), y: mid + half + 18 }, when(list[0])), s("text", { class: "exd-t", x: W, y: mid + half + 18, "text-anchor": "end" }, when(list[list.length - 1])));
  const words = (t) => `${moved(t) ? (t.dir === "in" ? "in" : "out") : "nothing moved"} ${amount(t.amount)} on ${dayDate(dayOf(t.time))}`;
  return s("svg", { class: `exfig fig-${size}`, viewBox: `0 0 ${W} ${mid + half + 24}`, role: "img", "aria-label": tr`Its last ${plural(list.length, "transfer")}, oldest first: ${list.map(words).join("; ")}.` }, kids);
}

// What moved in and out of an account each of its last seven days, from
// its transfers read: the days they cover whole (with more to read, the
// oldest row's day may hold more, so only the days after it), at least two
// of them; null otherwise. Only transfers whose result is known count; a
// failed one moved nothing.
export function movedDays(rows, more, today) {
  if (today == null || !rows.length) return null;
  const first = Math.max(today - 6, more ? dayOf(rows[rows.length - 1].time) + 1 : today - 6);
  if (today - first + 1 < 2) return null;
  const out = Array.from({ length: today - first + 1 }, (_, i) => ({ day: first + i, in: 0n, out: 0n }));
  let any = false;
  for (const t of rows) {
    const i = dayOf(t.time) - first;
    if (i < 0 || i >= out.length || !moved(t)) continue;
    out[i][t.dir === "in" ? "in" : "out"] += units(t.amount);
    any = true;
  }
  return any ? out : null;
}
// A transfer that moved its amount, as far as the node recorded.
const moved = (t) => (t.state === "final" || t.state === "in_block") && t.result_recorded !== false;
function movedSvg(list, size) {
  const W = WIDTH[size], narrow = size === "n";
  // a week's width of columns, the days read at its right
  const gap = narrow ? 8 : 14, cw = (W - gap * 6) / 7, x0 = (7 - list.length) * (cw + gap), mid = 52, half = 36;
  const max = list.reduce((m, x) => (x.in > m ? x.in : x.out > m ? x.out : m), 0n);
  const hgt = (u) => (u === 0n || max === 0n ? 0 : Math.max(2, Number((BigInt(half) * 1000n * u) / max) / 1000));
  const kids = [s("line", { class: "exd-base", x1: 0, y1: mid, x2: W, y2: mid })];
  list.forEach((x, i) => {
    const X0 = x0 + i * (cw + gap), cx = X0 + cw / 2;
    if (x.in > 0n) kids.push(s("rect", { class: "exm-in", x: X0.toFixed(1), y: (mid - hgt(x.in)).toFixed(1), width: cw.toFixed(1), height: hgt(x.in).toFixed(1), rx: 3 }));
    if (x.out > 0n) kids.push(s("rect", { class: "exm-out", x: X0.toFixed(1), y: mid, width: cw.toFixed(1), height: hgt(x.out).toFixed(1), rx: 3 }));
    kids.push(s("text", { class: "exd-t", x: cx.toFixed(1), y: mid + half + 18, "text-anchor": "middle" }, dayDate(x.day).slice(0, 3)));
  });
  const words = (x) => `${dayDate(x.day)} in ${amount(x.in.toString())}, out ${amount(x.out.toString())}`;
  return s("svg", { class: `exfig fig-${size}`, viewBox: `0 0 ${W} ${mid + half + 24}`, role: "img", "aria-label": tr`In and out each day: ${list.map(words).join("; ")}.` }, kids);
}

// The account's days on the chain's lists of validators, in a sentence.
export function listWords(V) {
  const days = ((V && V.days) || []).slice().sort((a, b) => a.day - b.day);
  if (!days.length) return null;
  const on = days.filter((x) => x.on), off = days.filter((x) => !x.on);
  const from = dayDate(days[0].day);
  const keep = "The chain keeps its lists for about a week.";
  if (!off.length) return tr`On the list of validators every day from ${from}. ${keep}`;
  if (!on.length) return tr`Not on the list of validators on any day from ${from}. ${keep}`;
  return `On the list of validators ${on.length} of the ${days.length} days from ${from}; not on ${off.length === 1 ? dayDate(off[0].day) : `${off.length} of them`}. ${keep}`;
}

// Since when the account has validated without a break, back from today,
// where the node's index doesn't say: each day on the chain's list (the
// days it keeps), or paid (its award, or a later day's lump). A day off the
// list, or a recorded day it wasn't paid, ends the run; a day the node
// didn't record ends what is known, so it validated at least that long.
export function validatingSince(v, today) {
  const list = new Map(((v.validator && v.validator.days) || []).map((x) => [x.day, x.on]));
  const rows = new Map((v.days || []).map((x) => [x.day, x]));
  const lump = new Set();
  for (const x of v.days || []) if (x.paid_for && x.paid_for.first_day != null) for (let d = x.paid_for.first_day; d < x.paid_for.last_day; d++) lump.add(d);
  const known = (d) => {
    if (list.has(d)) return list.get(d);
    const x = rows.get(d);
    if (!x || x.awards_recorded === false) return null;
    return (!!x.award && units(x.award.total) > 0n) || lump.has(d);
  };
  if (known(today) !== true) return null;
  let d = today;
  while (known(d - 1) === true) d--;
  return { day: d, days: today - d + 1, atLeast: known(d - 1) === null };
}

// The fixed wording (29 Nov): an address is a wallet; a 64-digit account
// is an identity or a shared wallet, as the node's identity route says it
// is (nameOf, as records.js reads it), and an ID while it doesn't say.
// "Account" names none of them.
const acctWord = (S, id) => {
  if (!isIdentity(id)) return "wallet";
  const n = S ? ex(S).names[String(id).toLowerCase()] : null;
  return n && n.kind === "identity" ? tr("identity") : n && n.kind === "shared" ? "shared wallet" : "ID";
};
const AcctWord = (S, id) => { const w = acctWord(S, id); return w === "ID" ? w : w.charAt(0).toUpperCase() + w.slice(1); };

function accountPage(S, A, id) {
  const X = ex(S), v = X.account[id];
  const w = acctWord(S, id), W = AcctWord(S, id);
  const named = `${W} ${short(id)}`;
  if (v === undefined) return wrap(named, loading(tr`Reading the ${w}…`));
  if (v === null) return wrap(named, notHere(W, tr("Not on this chain."), tr`This validator knows no ${w} ${short(id)}.`));
  const today = chainToday(S.chain);
  const own = isMine(S, v.account, v.own);
  const V = v.validator;
  // on today's list: a key with weight on it, not one its authorization
  // only names
  const listed = (v.keys || []).filter((k) => lineOr(() => units(k.weight) > 0n, () => false));
  const onToday = !!(V && V.on_list);
  const since = !onToday ? null : V.since_day != null ? { day: V.since_day, days: today - V.since_day + 1, atLeast: false } : validatingSince(v, today);
  const sinceW = !since ? "validating" : since.atLeast ? `validating for ${plural(since.days, "day")} or more` : `validating since ${dayDate(since.day)}`;
  const keysW = listed.length ? `, with ${plural(listed.length, "key")} on today's list` : "";
  const lede = onToday ? (own ? tr`Your ${w}, ${sinceW}${keysW}.` : `${cap(sinceW)}${keysW}.`)
    : V && V.authorized ? `${own ? `Your ${w}. ` : ""}Its keys are authorized, but it isn't on today's list of validators.`
    : own ? tr`Your ${w}. It isn't a validator.` : tr("It isn't a validator.");
  const faults = (v.faults || []).length;
  const tags = [onToday ? tag("Validator", "final") : V && V.authorized ? tag("Not on today's list") : null, own ? tag("You", "you") : null,
    faults ? h("a.tag.urgent", { href: "#faults", "data-nav": "" }, plural(faults, "fault")) : null];
  // what can't be read is left out or said so, never the whole page
  // (lib.js lineOr)
  const total = lineOr(() => amount((units(v.available) + units(v.vesting)).toString()), () => "–");
  const idLine = h("div.exid", h("span.mono.ph-hide", v.account), h("span.mono.ph-show", short(v.account, 8, 8)), copyLink(v.account, `the ${w}`));
  const top = hero({ label: W, tags, h1: [total, h("span.unit", v.currency || cur(S))], lede, under: idLine, fig: lineOr(() => accountFigure(S, v, today), () => null) });
  return wrap(own ? `Your ${w}` : named, top, awardsSection(S, A, v, today), keysSection(S, v), faultsSection(S, v), transfersSection(S, A, id), backSection(S, A, id, own));
}

function accountFigure(S, v, today) {
  const unit = v.currency || cur(S), X = ex(S);
  const earns = (v.days || []).some((x) => x.award || x.blocks || x.paid_for);
  const list = today != null && earns ? earnedDays(v, today, S.chain ? S.chain.start_day : null) : null;
  const page = X.transfers[v.account];
  const rows = !list && page ? transferRows(X, v.account) : [];
  const moves = rows.length ? movedDays(rows, page.more, today) : null;
  // the node's sums from its ledger, from its first day (null: every day)
  const T = v.totals, todayRow = (v.days || []).find((x) => x.day === today);
  return h("figure.figure.chfig.hfig", h("div.chcard",
    h("div.rfhead", h("b", tr("What it holds")), h("span.rfkey", v.as_of && v.as_of.final === false ? [tag("Not final", "partial exnf"), " ", unit] : unit)),
    ["w", "m", "n"].map((z) => holdsSvg(S, v, z)),
    list ? [h("div.excard-sep"), h("div.rfhead", h("b", tr("Earned each day")), h("span.rfkey", tr("Paid the day after"))), ["w", "m", "n"].map((z) => earnedSvg(list, z)),
      facts([T.from_day != null ? [h("span.ph-hide", tr`Earned since ${dayDate(T.from_day)}`), h("span.ph-show", tr`Earned since ${dayDate(T.from_day).slice(4)}`)] : tr("Earned in all"), amount(T.earned)], [tr("Blocks made"), fmt(T.blocks), todayRow && todayRow.blocks != null ? tr`${fmt(todayRow.blocks)} today` : null])] : null,
    rows.length ? [h("div.excard-sep"), h("div.rfhead", h("b", moves ? tr("In and out each day") : tr`Its last ${plural(Math.min(rows.length, LAST_MOVES), "transfer")}`), h("ul.chlegend.exmlegend", h("li", h("i.chsw.exm-in"), "In"), h("li", h("i.chsw.exm-out"), tr("Out")))),
      ["w", "m", "n"].map((z) => (moves ? movedSvg(moves, z) : lastMovesSvg(rows, z)))] : null));
}

// A week of days at first; all 30 a press away.
const DAYS_SHOWN = 7;
function awardsSection(S, A, v, today) {
  const days = (v.days || []).slice().sort((a, b) => b.day - a.day);
  // an account that made no block and was paid nothing: no table of noughts
  if (!days.some((x) => x.award || x.blocks || x.paid_for)) return null;
  const acct = v.account;
  // a figure paid for several days shows on its last; the others say so
  const withDay = new Map();
  for (const x of days) if (x.paid_for && x.paid_for.first_day != null && x.paid_for.first_day < x.paid_for.last_day) for (let d = x.paid_for.first_day; d < x.paid_for.last_day; d++) withDay.set(d, x.paid_for.last_day);
  const earned = (x) => (x.award ? amount(x.award.total) : x.day === today ? unrec("Not paid yet") : withDay.has(x.day) ? unrec(`Paid with ${dayDate(withDay.get(x.day))}`)
    : x.awards_recorded === false ? unrec() : unrec("–"));
  const X = ex(S), every = X.allDays === acct;
  const shown = every ? days : days.slice(0, DAYS_SHOWN);
  return section({ name: "Awards by day", link: h("a.exlink", { href: "/awards/network", "data-nav": "" }, tr("Network awards"), icon("arrow", "gi")) }, table(
    [[tr("Day")], [tr("Blocks"), "num"], [tr("For blocks"), "num ph-hide"], [tr("For votes"), "num ph-hide"], [tr("Earned"), "num"]],
    shown.map((x) => lineOr(() => [link(`/awards/network/${x.day}`, dayDate(x.day)),
      x.blocks == null ? unrec("–") : x.blocks > 0 ? link(dayBlocksHref(S, x.day, acct), fmt(x.blocks)) : "0",
      x.award ? amount(x.award.blocks_part) : "", x.award ? amount(x.award.votes_part) : "", earned(x)], () => unreadRow(link(`/awards/network/${x.day}`, dayDate(x.day)), 5))),
    `The ${acctWord(S, v.account)}'s awards by day, newest first`),
  days.length > shown.length ? button(tr`Show all ${days.length} days`, () => { X.allDays = acct; if (A) A.rerender(); }) : null);
}

// An account's transfers as read: every row seen, newest first.
const transferRows = (X, id) => [...((X.seen[id] && X.seen[id].values()) || [])].sort((a, b) => b.time - a.time || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
// A record's state in a cell: final and failed marked, the rest in words.
function stateCell(rec) {
  if (rec.state.done) return rec.state.note ? [okMark(DONE), h("br"), h("span.cap", rec.state.note)] : okMark(DONE);
  if (rec.state.key === "final") return okMark("Final");
  if (rec.state.key === "failed") return badMark("Failed");
  return unrec(rec.state.words);
}
function transfersSection(S, A, id) {
  const X = ex(S), page = X.transfers[id];
  if (page === undefined) return section({ name: "Transfers" }, h("p.cap.exempty", tr("Reading the transfers…")));
  const rows = transferRows(X, id);
  const more = X.olderDone && X.olderDone[id] !== undefined ? X.olderDone[id] : !!(page && page.more);
  if (!rows.length && !more) return section({ name: "Transfers", count: 0 }, h("p.cap.exempty", tr("No transfers sent or received.")));
  // where the next page starts: where the node says its last page ended
  // (it leaves other assets' transfers out, so that may be past the last
  // row), else the last row
  const nextOf = X.nextOf && X.nextOf[id] !== undefined ? X.nextOf[id] : page && page.next;
  const showMore = async () => {
    try {
      const from = nextOf || (rows.length ? rows[rows.length - 1].id : null);
      if (!from) return;
      const nx = await getJson(`/api/v1/chain/account/${id}/transfers?limit=${TRANSFERS}&before=${from}`);
      seeTransfers(X, id, nx.transfers);
      (X.olderDone || (X.olderDone = {}))[id] = !!nx.more;
      (X.nextOf || (X.nextOf = {}))[id] = nx.next || null;
    } catch (_) { /* the button stays */ }
    if (A) A.rerender();
  };
  // each row its record: what happened in a sentence, why it failed or
  // wasn't sent under it, its block, its fee and where it is
  const C = recCtx(S), acct = (X.account[id] && X.account[id].account) || id;
  const own = X.account[id] ? X.account[id].own : null;
  const ctx = { ...C, mine: (a, o) => (same(a, acct) ? isMine(S, a, own) : C.mine(a, o)) };
  // none of the currency's among the newest, others' on top: say so, and page on
  if (!rows.length) return section({ name: "Transfers" }, h("p.cap.exempty", tr`No ${cur(S)} transfers among the newest. Older ones may follow.`), button(tr("Show more"), showMore));
  return section({ name: "Transfers", count: more ? null : rows.length }, table(
    [[tr("When (UTC)")], [tr("What happened")], [tr("Block"), "ph-hide"], [tr("Fee"), "num ph-hide"], [tr("State"), "num"]],
    rows.map((t, i) => lineOr(() => {
      const rec = transferRecord(t, acct, ctx);
      // a batch's one fee on its first row (its rows come together), "–" on the rest
      const feeHere = !(t.batch_of > 1) || !rows.slice(0, i).some((r) => r.id === t.id);
      const why = rec.refusal || rec.note || rec.held || (rec.fee.by ? tr`Fee paid by ${short(rec.fee.by.who[0].acct)}.` : null);
      return [h("a.exwhen", { href: txHref(t.id), "data-nav": "" }, [h("span.ph-hide", `${dayDate(dayOf(t.time))}, ${hm(t.time)}`), h("span.ph-show", `${dayDate(dayOf(t.time)).slice(4)} ${hm(t.time)}`)]),
        h("span.exrec", partsNodes(rec.words, ctx), why ? h("small", why) : null),
        t.height != null ? link(blockHref(t.height), fmt(t.height)) : unrec(rec.never ? "Never" : "Not yet"),
        // the fee its sender paid: this account's own, or none of its
        t.dir === "in" || t.fee == null || !feeHere ? unrec("–") : feeAmount(t.fee), stateCell(rec)];
    }, () => unreadRow(lineOr(() => h("a.exwhen", { href: txHref(t.id), "data-nav": "" }, `${dayDate(dayOf(t.time))}, ${hm(t.time)}`), () => unrec("–")), 5))),
    `The ${acctWord(S, id)}'s transfers, newest first`),
  more ? button(tr("Show more"), showMore) : null);
}

// ---------------------------------------------------------------- came back unclaimed
// Held transfers an address sent that came back to it unclaimed (P61 "Held
// transfers from addresses", rule version 11). No transaction returns one,
// so they come in the account's /txs list as its `returns`, not in its
// /transfers rows; records.js returnRecord says each. The account's full
// history (the node's /txs page, later) takes these rows in, and this
// section goes.
const BACK_PAGE = 100;
// From held transfers' rule version (held.js HELD_FROM), and for an address:
// a 64-digit account sends nothing that waits.
const backShown = (S, id) => !isIdentity(id) && Number(S.chain && S.chain.rule_version) >= 11;
const lastTx = (page) => { const t = page && Array.isArray(page.transactions) ? page.transactions : []; return t.length ? t[t.length - 1].id : null; };
function backSection(S, A, id, own) {
  if (!backShown(S, id)) return null;
  const X = ex(S), page = (X.back || {})[id];
  const name = own ? "Came back to you" : "Came back unclaimed";
  if (page === undefined) return section({ name }, h("p.cap.exempty", tr("Reading what came back…")));
  if (page === null) return section({ name }, h("p.cap.exempty", tr("This validator doesn't say which held transfers came back, so none show here.")));
  const older = (X.backOlder || (X.backOlder = {}))[id];
  const rows = [...(page.returns || []), ...(older ? older.returns : [])];
  const more = older ? older.more : !!page.more;
  const showMore = async () => {
    const before = older ? older.before : lastTx(page);
    try {
      const nx = await getJson(`/api/v1/chain/account/${id}/txs?limit=${BACK_PAGE}&before=${before}`);
      X.backOlder[id] = { returns: [...(older ? older.returns : []), ...(nx.returns || [])], more: !!nx.more, before: lastTx(nx) || before };
    } catch (_) { /* the button stays */ }
    if (A) A.rerender();
  };
  const C = recCtx(S);
  if (!rows.length) {
    return section({ name, count: more ? null : 0 }, h("p.cap.exempty", more ? tr("None among its latest transactions.") : tr("No transfer it sent came back unclaimed.")), more ? button(tr("Show older"), showMore) : null);
  }
  return section({ name, count: more ? null : rows.length }, table(
    [[tr("When (UTC)")], [tr("What happened")], [tr("Block"), "ph-hide"]],
    rows.map((r) => {
      const rec = returnRecord(r, C);
      return [h("span.exwhen", [h("span.ph-hide", `${dayDate(dayOf(r.at))}, ${hm(r.at)}`), h("span.ph-show", `${dayDate(dayOf(r.at)).slice(4)} ${hm(r.at)}`)]),
        h("span.exrec", partsNodes(rec.words, C), h("small", link(txHref(rec.tx), tr("The transfer it was")))),
        link(blockHref(r.height), fmt(r.height))];
    }),
    `Held transfers the ${acctWord(S, id)} sent that came back unclaimed, newest first`),
  more ? button(tr("Show older"), showMore) : null);
}

function keysSection(S, v) {
  const keys = v.keys || [];
  if (!keys.length) return null;
  const lw = listWords(v.validator);
  return section({ name: "Keys", count: keys.length, id: "keys" }, table(
    [[tr("Key")], [tr("On today's list"), "ph-hide"], [tr("Share"), "num"], [tr("Blocks today"), "num"], [tr("Votes today"), "num"]],
    // this computer's key by the name it gave it; the account's others on other computers
    keys.map((k) => [k.own ? "mine" : null, [k.key_code ? keycode(k.key_code) : unrec("Code not known"), k.own ? h("span.exdim.exthis", k.name || tr("This computer")) : v.own ? h("span.exdim.exthis", tr("Another computer")) : null],
      lineOr(() => (units(k.weight) > 0n ? okMark("Yes") : unrec("No")), () => unrec(UNREAD)), share(k.share), fmt(k.blocks), fmt(k.votes)]),
    `The ${acctWord(S, v.account)}'s keys`), lw ? h("p.cap.exnote", lw) : null);
}

const FAULT = { double_vote: "Two different votes for one epoch", surround_vote: "A vote around an earlier one", double_proposal: "Two blocks for one slot" };
function faultsSection(S, v) {
  const f = v.faults || [];
  if (!f.length) return null;
  return section({ name: "Faults", count: f.length, id: "faults" }, table(
    [[tr("Day")], [tr("Key"), "ph-hide"], [tr("Fault")], [tr("Evidence"), "num"]],
    f.map((x) => [link(dayBlocksHref(S, x.day), dayDate(x.day)), x.key ? keycode(x.key) : unrec(), FAULT[x.kind] || x.kind, link(blockHref(x.evidence_height), fmt(x.evidence_height))]),
    `Faults the chain recorded against the ${acctWord(S, v.account)}`),
  h("p.cap.exnote", tr`A copy of a key on a second computer can sign twice. The chain's current rules record it but don't exclude the ${acctWord(S, v.account)}.`));
}
