import { displayHandle } from "./chain.js";
import { tr } from "./language.js";
// The identity page's Collected and created (section 6): what the
// identity holds, summed across its wallets (NFTs on the 6529 chain and
// the chain's other assets), and what it made (works and collections).
// A summary with counts and the first few pieces, each linking to its own
// page. Anyone viewing an identity sees it.
//
// The chain holds no title or picture for a work, only its files' code,
// so a work is named here as the NFT pages name it: when it was made and
// its short ID. Memes cards are Ethereum NFTs, which this node doesn't
// count; what the node doesn't serve yet is shown as coming.

import { h, fmt } from "./lib.js";
import { ID_API, dayWords, short } from "./identity.js";
import { workPath, collectionPath } from "./nft.js";
import { assetText } from "./assets.js";

export const SECTION = { id: "collection", title: "Collected and created" };
// What the node doesn't serve yet, as one Coming row.
export const COMING = "Memes and other Ethereum NFTs: wallet by wallet and the full gallery";
// The chain keeps no name for a work or a collection: they live in the
// works' description files, which validators don't share yet.
export const COMING_NAMES = "Names of works and collections, shared between validators";

// The pieces each list shows before "and {n} more".
export const TOP = 3;
const HEAD = "?at=head";

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const isWallet = (a) => /^0x[0-9a-f]{40}$/.test(lc(a));
const isId = (a) => /^0x[0-9a-f]{64}$/.test(lc(a));
const idOf = (ctx) => { const i = ctx && ctx.identity; return i && typeof i === "object" && i.data && typeof i.data === "object" ? i.data : i || {}; };
const principalOf = (ctx) => lc((ctx && ctx.principalId) || idOf(ctx).principalId);
const walletsOf = (ctx) => [...new Set((idOf(ctx).wallets || []).map(lc).filter(isWallet))];
// A read's answer: its data, "gone" for a 404 (nothing there), "failed"
// for any other error, undefined while it is read.
function answerOf(v) {
  if (v === undefined) return undefined;
  if (v && typeof v === "object" && !Array.isArray(v) && v.error !== undefined) {
    const e = v.error, st = Number(v.status || (e && e.status));
    return st === 404 || /\b404\b|not.?found/i.test(String((e && (e.code || e.message)) || e)) ? "gone" : "failed";
  }
  if (v === null) return "gone";
  return v && typeof v === "object" && "data" in v ? v.data : v;
}
const listIn = (d, key) => (Array.isArray(d) ? d : d && typeof d === "object" && Array.isArray(d[key]) ? d[key] : []);
const coming = (label) => h("div.idp-coming", h("span", label), h("span.idp-tag", tr("Coming")));
const big = (x) => { try { return BigInt(String(x == null ? "0" : x)); } catch (_) { return 0n; } };
const count = (n, one, many) => `${fmt(Number(n))} ${Number(n) === 1 ? one : many}`;

// ---------------------------------------------------------------- the reads
export function reads(ctx, data = {}) {
  const p = principalOf(ctx);
  if (!isId(p)) return [];
  // the shown held works the identity didn't make: each one's own record, for its title
  const made = new Set(listIn(answerOf(data.works) || [], "works").map((w) => lc(w.workId)));
  const held = heldWorks(perWallet(ctx, data, "nfts", "holdings").rows).works.slice(0, TOP).filter((w) => !made.has(w.workId));
  return [
    ...held.map((w) => ({ key: `work:${w.workId}`, url: `${ID_API}/works/${w.workId}${HEAD}` })),
    ...[...new Set(held.map((w) => answerOf(data[`work:${w.workId}`])).filter((d) => d && typeof d === "object" && isId(d.maker) && lc(d.maker) !== p).map((d) => lc(d.maker)))]
      .map((m) => ({ key: `who:${m}`, url: `${ID_API}/identities/${m}${HEAD}` })),
    { key: "works", url: `${ID_API}/works/by-identity/${p}${HEAD}&limit=200` },
    { key: "collections", url: `${ID_API}/collections/by-identity/${p}${HEAD}&limit=200` },
    ...walletsOf(ctx).flatMap((w) => [
      { key: `nfts:${w}`, url: `${ID_API}/holdings/by-wallet/${w}${HEAD}&limit=1000` },
      { key: `assets:${w}`, url: `${ID_API}/assets/by-wallet/${w}${HEAD}&limit=100` },
    ]),
  ];
}

// ---------------------------------------------------------------- what it holds
// Every wallet's lists of one kind, summed: { rows, failed, reading }.
function perWallet(ctx, data, kind, key) {
  const out = { rows: [], failed: 0, reading: 0 };
  for (const w of walletsOf(ctx)) {
    const v = answerOf((data || {})[`${kind}:${w}`]);
    if (v === undefined) out.reading++;
    else if (v === "failed") out.failed++;
    else if (v !== "gone") out.rows.push(...listIn(v, key));
  }
  return out;
}
// NFT units across the wallets, by work: [{ workId, units }], most first,
// and the total units.
export function heldWorks(rows) {
  const by = new Map(), since = new Map();
  for (const r of rows) {
    const id = lc(r && r.workId);
    if (!isId(id)) continue;
    by.set(id, (by.get(id) || 0n) + big(r.quantity));
    const at = Number(r.avgAcquiredMs);
    if (at > 0 && (!since.has(id) || at < since.get(id))) since.set(id, at);
  }
  const works = [...by].filter(([, n]) => n > 0n).map(([workId, units]) => ({ workId, units, since: since.get(workId) || null }))
    .sort((a, b) => (a.units === b.units ? a.workId.localeCompare(b.workId) : a.units > b.units ? -1 : 1));
  return { works, units: works.reduce((s, w) => s + w.units, 0n) };
}
// Assets across the wallets, by asset: [{ assetId, amount, symbol, decimals }].
export function heldAssets(rows) {
  const by = new Map();
  for (const r of rows) {
    const id = lc(r && r.assetId);
    // the chain's own currency (kind 1, reads.rs asset_kind_name) is the
    // wallet's balance, never an "other asset"
    if (!isId(id) || Number(r.kind) === 1) continue;
    const was = by.get(id);
    by.set(id, { assetId: id, symbol: (r.symbol || (was && was.symbol) || ""), decimals: Number(r.decimals) || 0, amount: (was ? was.amount : 0n) + big(r.amount) });
  }
  return [...by.values()].filter((a) => a.amount > 0n).sort((a, b) => a.symbol.localeCompare(b.symbol) || a.assetId.localeCompare(b.assetId));
}
const more = (n) => (n > 0 ? h("li.idm-more-n", `and ${fmt(n)} more`) : null);
// A work by its title where the record carries one; the chain holds none,
// so most read as untitled, never as a hex ID.
// Who made it, by handle where the page read one; this identity by its own.
const whoName = (ctx, data, p) => {
  if (!isId(p)) return null;
  if (lc(p) === principalOf(ctx)) { const hd = displayHandle(idOf(ctx).handle); return hd || null; }
  const v = answerOf((data || {})[`who:${lc(p)}`]);
  return v && typeof v === "object" && v.handle ? displayHandle(v.handle) : null;
};
// Lines from what the reads serve (maker, day, editions), made distinct:
// where two would read the same, each gets its edition count.
const distinct = (items, line, extra) => {
  const base = items.map(line), n = new Map();
  for (const b of base) n.set(b, (n.get(b) || 0) + 1);
  return base.map((b, i) => (n.get(b) > 1 ? `${b}${extra(items[i])}` : b));
};
const editions = (w) => (Number(w && w.classCount) > 0 ? ` · ${count(Number(w.classCount), "edition", "editions")}` : "");
const unitWords = (n) => `${n.toLocaleString("en-US")} ${n === 1n ? "NFT" : "NFTs"}`;

function holds(ctx, data) {
  const you = !!(ctx && ctx.mine);
  const nft = perWallet(ctx, data, "nfts", "holdings");
  const ast = perWallet(ctx, data, "assets", "assets");
  const { works, units } = heldWorks(nft.rows);
  // a held work's title, where the identity's own works list carries one
  const wv = answerOf((data || {}).works);
  const titles = new Map((wv && typeof wv === "object" ? listIn(wv, "works") : []).map((w) => [lc(w.workId), w]));
  for (const [k, v] of Object.entries(data || {})) {
    const d = k.startsWith("work:") ? answerOf(v) : null;
    if (d && typeof d === "object" && !titles.has(k.slice(5))) titles.set(k.slice(5), d);
  }
  // its title where a read gives one, else when it was made where that is known
  const heldName = (w, since) => {
    if (w && Number(w.bornMs) > 0) { const by = whoName(ctx, data, w.maker); return `A work${by ? ` by ${by}` : ""}, made ${dayWords(Number(w.bornMs))}`; }
    return since ? `A work, held since ${dayWords(since)}` : "A work";
  };
  const shownHeld = works.slice(0, TOP);
  const heldLines = distinct(shownHeld, (w) => `${heldName(titles.get(w.workId), w.since)} · ${unitWords(w.units)}`, (w) => editions(titles.get(w.workId)));
  const assets = heldAssets(ast.rows);
  const nftLine = nft.failed && !works.length ? h("p.cap", tr("This validator didn't answer for its NFTs. Try again in a minute."))
    : nft.reading && !works.length ? h("p.loading", tr("Reading its NFTs…"))
      : works.length ? h("p.idm-count", tr`${unitWords(units)} on the 6529 chain, from ${count(works.length, "work", "works")}`)
        : h("p.small.m0", tr("No NFTs on the 6529 chain yet."));
  const assetLine = ast.failed && !assets.length ? h("p.cap", tr("This validator didn't answer for its assets. Try again in a minute."))
    : ast.reading && !assets.length ? h("p.loading", tr("Reading its assets…"))
      : assets.length ? h("p.idm-count", count(assets.length, "asset", "assets"))
        : h("p.small.m0", tr("No other assets yet."));
  return [h("div.idm-block.idm-holds",
    h("h3.idm-sub", you ? tr("What you hold") : tr("What it holds")),
    h("div.idm-group", h("span.idm-label", tr("NFTs on the 6529 chain")), nftLine,
      works.length ? h("ul.idm-list", works.slice(0, TOP).map((w) => h("li",
        h("a", { href: workPath(w.workId), "data-nav": "" }, heldLines[shownHeld.indexOf(w)]))), more(works.length - TOP)) : null,
      nft.failed && works.length ? h("p.cap", tr`Some of ${you ? "your" : "its"} wallets' NFTs couldn't be read.`) : null)),
  h("div.idm-block.idm-assets", h("h3.idm-sub", tr("Other assets")),
    h("div.idm-group", assetLine,
      assets.length ? h("ul.idm-list", assets.slice(0, TOP).map((a) => h("li",
        h("a", { href: `/asset/${a.assetId}`, "data-nav": "" }, `${assetText(a.amount.toString(), a.decimals)} ${a.symbol || short(a.assetId)}`))), more(assets.length - TOP)) : null,
      ast.failed && assets.length ? h("p.cap", tr`Some of ${you ? "your" : "its"} wallets' assets couldn't be read.`) : null))];
}

// ---------------------------------------------------------------- what it made
// Works this identity made or is a creator of (the node's list also holds
// the ones it only controls), newest first; drafts are counted apart.
export function madeWorks(p, list) {
  return list.filter((w) => w && (lc(w.maker) === p || (Array.isArray(w.creators) && w.creators.some((c) => lc(c) === p))))
    .sort((a, b) => (Number(b.bornMs) || 0) - (Number(a.bornMs) || 0));
}
export const madeCollections = (p, list) => list.filter((c) => c && lc(c.creator) === p).sort((a, b) => (Number(b.bornMs) || 0) - (Number(a.bornMs) || 0));

function made(ctx, data) {
  const p = principalOf(ctx), you = !!(ctx && ctx.mine);
  const wv = answerOf((data || {}).works), cv = answerOf((data || {}).collections);
  const works = wv && typeof wv === "object" ? madeWorks(p, listIn(wv, "works")) : [];
  const cols = cv && typeof cv === "object" ? madeCollections(p, listIn(cv, "collections")) : [];
  const drafts = works.filter((w) => w.status === "DRAFT").length;
  const workLine = wv === undefined ? h("p.loading", tr("Reading its works…"))
    : wv === "failed" ? h("p.cap", tr("This validator didn't answer for its works. Try again in a minute."))
      : works.length ? h("p.idm-count", `${count(works.length, "work", "works")}${drafts ? `, ${fmt(drafts)} still ${drafts === 1 ? "a draft" : "drafts"}` : ""}`)
        : h("p.small.m0", tr("No works yet."));
  const colLine = cv === undefined ? h("p.loading", tr("Reading its collections…"))
    : cv === "failed" ? h("p.cap", tr("This validator didn't answer for its collections. Try again in a minute."))
      : cols.length ? h("p.idm-count", count(cols.length, "collection", "collections"))
        : h("p.small.m0", tr("No collections yet."));
  const workName = (w) => `${w.status === "DRAFT" ? "A draft work" : "A work"}${Number(w.bornMs) > 0 ? `, ${w.status === "DRAFT" ? "proposed" : "made"} ${dayWords(Number(w.bornMs))}` : ""}`;
  const by = (c) => whoName(ctx, data, c.creator);
  const colName = (c) => `A collection${by(c) ? ` by ${by(c)}` : ""}${Number(c.bornMs) > 0 ? `, started ${dayWords(Number(c.bornMs))}` : ""} · ${count(Number(c.workCount) || 0, "work", "works")}`;
  const madeShown = works.slice(0, TOP), madeLines = distinct(madeShown, workName, editions);
  return h("div.idm-block.idm-made",
    h("h3.idm-sub", you ? tr("What you made") : tr("What it made")),
    h("div.idm-group", h("span.idm-label", tr("Works")), workLine,
      works.length ? h("ul.idm-list", madeShown.map((w, i) => h("li", h("a", { href: workPath(w.workId), "data-nav": "" }, madeLines[i]))), more(works.length - TOP)) : null),
    h("div.idm-group", h("span.idm-label", tr("Collections")), colLine,
      cols.length ? h("ul.idm-list", cols.slice(0, TOP).map((c) => h("li", h("a", { href: collectionPath(c.collectionId), "data-nav": "" }, colName(c)))), more(cols.length - TOP)) : null));
}

// ---------------------------------------------------------------- the section
export function render(ctx, data) {
  if (!isId(principalOf(ctx))) return null;
  const you = !!(ctx && ctx.mine);
  return h("div.card.idp-card.idm.idm-collection", holds(ctx, data), made(ctx, data),
    h("div.idm-wide", coming(COMING), coming(COMING_NAMES)));
}
