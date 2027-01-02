import { tr } from "./language.js";
// The identity page's first section, who this is: its banner and picture,
// its name and level, its classification, a few words and its details,
// since when it is on the chain, the ways to change them, and the level
// ring with its wallets.
//
// An identity's picture, banner, About, website and statements are in its
// profile document, which the chain names (`profile.docCid`). This node
// reads it from its own store or fetches it from IPFS, checks it against
// that CID and the chain, and gives it to the page with the pictures it
// names, each checked against its own CID and drawn from this node's
// picture route (`media/`). Without a checked picture, the picture is two
// colours drawn from the identity's ID, the same on every node, and the
// banner the document's two colours when both are colours, else the ID's
// (`looks`). Nothing is fetched from 6529.io or any other server.

import { h, s, icon, btn, dayDate, plural } from "./lib.js";
import * as D from "./statements.js";
import { ID_API, overLimit, ringFigure, detailRows, detailsOpen, accountPath, claimOf, claimWhy, LATER_HANDLE, DETAIL_PATH, DETAIL_REMOVE_PATH, DETAIL_MISSING, DETAIL_MISMATCH, DETAIL_KEPT, DETAIL_SWEPT, pendingSlots, whole } from "./identity.js";
import { displayHandle, rulesV7, amount } from "./chain.js";
import { opsOpen, walletCap } from "./lib.js";
import { RELEASE_PATH, EXTRAS_OP } from "./idextras.js";
import { addrsWhole, coming, dataOf, isFailed, lc, same, shortAddr, ORDER } from "./idpage.js";
import { partsOf } from "./idwallets.js";
import { validatorMark, markGlyph, MARK_NAME, runsWords, valsUrl, validatorSince } from "./idvalidators.js";
import { raterReads, repRaters, ratersWords } from "./idstanding.js";

export const SECTION = { id: "who", title: "Who this is", bare: true };

const DAY_MS = 86_400_000;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
// "1 Nov 2026"
export const dateWords = (ms) => { const d = new Date(Number(ms)); return `${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
// A profile document's id as the document routes take it (CIDv1, raw, sha2-256).
const DOC_ID = /^0x01551220[0-9a-f]{64}$/;
const HASH = /^0x[0-9a-f]{64}$/;
// The most details of another identity this page asks this computer's
// store for.
const MOST_DOCS = 16;

// ---------------------------------------------------------------- reads
export function reads(ctx, data) {
  const id = ctx.identity;
  const out = [];
  // the identity's account: what its wallets hold, as Wallets and money reads it
  out.push({ key: "account", url: `/api/v1/chain/account/${lc(ctx.principalId)}`, every: 15000 });
  // the block it was made in, for its date
  if (Number.isInteger(Number(id.createdHeight)) && id.createdHeight != null) out.push({ key: "since", url: `/api/v1/chain/block/${Number(id.createdHeight)}`, every: 3_600_000 });
  // its profile document, the one the chain names, held here or fetched
  // and checked; read again soon while it or a picture is on its way
  const cid = lc(id.profile && id.profile.docCid);
  if (DOC_ID.test(cid)) out.push({ key: "doc", url: docUrl(cid, ctx.principalId), own: true, every: docComing(data.doc) ? 5000 : 600_000 });
  // a version 1 document may be the import's own: the import's last height
  // tells (isImported)
  if (DOC_ID.test(cid) && id.profile.version === 1) out.push({ key: "membership", url: `${ID_API}/membership?at=head`, every: 600_000 });
  // another identity's details (this validator's own come with Identity's
  // reads, identity.js), and the words of each this computer holds
  if (!ctx.mine) {
    out.push({ key: "stmts", url: `${ID_API}/identities/${ctx.principalId}/statements?at=head`, every: 60_000 });
    const rows = stmtRows(data.stmts);
    for (const r of (rows || []).slice(0, MOST_DOCS)) out.push({ key: `w:${lc(r.contentHash)}`, url: `${ID_API}/docs/${lc(r.contentHash)}`, own: true, every: 600_000 });
  }
  out.push(...figureReads(ctx, data));
  return out;
}
const stmtRows = (a) => { const d = a && !isFailed(a) ? dataOf(a) : null; return d && Array.isArray(d.statements) ? d.statements.filter((r) => r && HASH.test(lc(r.contentHash))) : null; };

// ---------------------------------------------------------------- the header's figures
// The reads behind the header's figures and its line under the name: the
// TDH of the figure's own day and the day before (GET identities/{p}/tdh),
// its validators as the chain holds them (Validators reads the same), and
// the pages of REP ratings its raters are counted from (idstanding.js).
export function figureReads(ctx, data) {
  const lv = ctx.identity && ctx.identity.level;
  const day = lv && lv.tdhDay != null ? Number(lv.tdhDay) : NaN;
  return [
    ...(Number.isInteger(day) && day >= 0 ? [{ key: "tdh", url: `${ID_API}/identities/${lc(ctx.principalId)}/tdh?day=${day}&at=head`, every: 600_000 }] : []),
    { key: "vals", url: valsUrl(ctx.principalId), every: 300000 },
    ...raterReads(ctx, data || {}),
  ];
}
// The day's TDH change under the figure, as 6529.io says it: "+61,420 on
// Thu 10 Dec". Only for the figure's own day, and only where the node has
// both days' TDH; else no line.
export function tdhChange(lv, a) {
  if (!lv || lv.tdhDay == null || !a || isFailed(a)) return null;
  const d = dataOf(a);
  if (!d || d.change == null || d.day == null || Number(d.day) !== Number(lv.tdhDay)) return null;
  let c;
  try { c = BigInt(String(d.change)); } catch (_) { return null; }
  return `${c < 0n ? "" : "+"}${whole(c)} on ${dayDate(Number(d.day))}`;
}
// The line under the name, in 6529.io's order: its classification, since
// when it is on the chain, and since when it runs a validator (the earliest
// day the chain named one of its keys still named), each where the page
// knows it, with SUBLINE_DOT between them.
export const SUBLINE_DOT = "•";
export const chainSince = (ms) => `On the chain since ${dateWords(ms)}`;
export const validatorSinceWords = (day) => tr`Validator on record since ${dateWords(Number(day) * DAY_MS)}`;
// The picture carries no validator mark, as 6529.io's picture carries
// none; the ring keeps its dots and "This validator".
export const PFP_MARK = false;

// ---------------------------------------------------------------- the profile document
// ProfileDoc.v1 (P37 4.2): schema string, principal, version, prev, nonce,
// then its fields, (key, value) strings in key order, then the signature.
// Each string and byte run is a 4-byte big-endian length, then its bytes.
// Returns { key: value }, or null when the bytes don't read as one.
export function profileFields(bytes) {
  try {
    const b = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes || []);
    let at = 0;
    const take = (n) => { if (at + n > b.length) throw new Error("short"); const x = b.subarray(at, at + n); at += n; return x; };
    const u32 = () => { const x = take(4); return ((x[0] << 24) >>> 0) + (x[1] << 16) + (x[2] << 8) + x[3]; };
    const text = (most) => { const n = u32(); if (n > most) throw new Error("long"); return new TextDecoder("utf-8", { fatal: true }).decode(take(n)); };
    if (text(64) !== "6529.ProfileDoc.v1") return null;
    take(32); u32();
    const prev = u32(); if (prev > 64) return null; take(prev);
    take(32);
    const n = u32(); if (n > 256) return null;
    const out = {};
    for (let i = 0; i < n; i++) { const k = text(128); out[k] = text(65_536); }
    return out;
  } catch (_) { return null; }
}
// The document's fields from the node's answer `{ kind: "profile", doc }`.
export function docFields(a) {
  const d = a && !isFailed(a) ? dataOf(a) : null;
  if (!d || d.kind !== "profile" || typeof d.doc !== "string") return null;
  try { return profileFields(D.fromBase64(d.doc)); } catch (_) { return null; }
}
// The read of an identity's document: its CID, as the chain names it, and
// the identity, so the node fetches only what the chain names for it.
export const docUrl = (cid, principalId) => `${ID_API}/docs/${lc(cid)}?principal=${lc(principalId)}`;
// The pictures the answer names: { picture, banner }, each { cid, state,
// source } or null.
export function docImages(a) {
  const d = a && !isFailed(a) ? dataOf(a) : null;
  return d && d.images && typeof d.images === "object" ? d.images : null;
}
// While the document, or a picture it names, is on its way to this node.
export function docComing(a) {
  if (a === undefined || a === null) return false;
  if (isFailed(a)) return a.status === 404 && a.code === "fetching";
  const im = docImages(a) || {};
  return [im.picture, im.banner].some((x) => !!x && x.state === "fetching");
}
// What the page says of the document and its picture, or null: while the
// document isn't here, where this computer fetches none (fetching off, or
// no gateway: nothing is coming), when it is kept out, and when its picture
// is.
export const DOC_NOT_YET = "These details aren't on this computer yet.";
export const DOC_NOT_FETCHED = "This computer doesn't fetch identities' details.";
export const DOC_NOT_SHOWN = "These details aren't shown.";
export const PICTURE_NOT_SHOWN = "This picture isn't shown.";
export function docLine(id, a, look) {
  if (!DOC_ID.test(lc(id && id.profile && id.profile.docCid)) || a === undefined || a === null) return null;
  if (isFailed(a)) return a.status === 410 ? DOC_NOT_SHOWN : a.status === 404 ? (a.code === "off" ? DOC_NOT_FETCHED : DOC_NOT_YET) : null;
  return look && look.picture.blocked ? PICTURE_NOT_SHOWN : null;
}
// 6529.io's classifications, in words.
const CLASSES = { GOVERNMENT_NAME: "Government name", PSEUDONYM: "Pseudonym", ORGANIZATION: "Organization", AI: "AI", BOT: "Bot", PARODY: "Parody", COLLAB: "Collaboration" };
export const classWords = (c) => (c ? CLASSES[c] || String(c).toLowerCase().replace(/_/g, " ").replace(/^./, (x) => x.toUpperCase()) : null);

// ---------------------------------------------------------------- the colours
// Two colours from the identity's ID: the same on every node.
export function idColours(principalId) {
  const x = lc(principalId).replace(/^0x/, "").padEnd(16, "0");
  const a = parseInt(x.slice(0, 4), 16) % 360;
  const b = (a + 50 + (parseInt(x.slice(4, 8), 16) % 140)) % 360;
  return [`hsl(${a}, 58%, 46%)`, `hsl(${b}, 62%, 34%)`];
}
const COLOUR = /^#[0-9a-fA-F]{6}$/;
// The banner's colours: the document's two when both are colours, else the ID's.
export function bannerColours(principalId, f) {
  return f && COLOUR.test(f.banner1 || "") && COLOUR.test(f.banner2 || "") ? [f.banner1, f.banner2] : idColours(principalId);
}
// The picture and the banner, as the spec's table has them, in one place:
// a picture or banner image the node holds and checked (state "ready"),
// from this node's picture route; else the picture in the ID's two
// colours, and the banner in the document's two colours when both are
// colours, else the ID's, under its image when it has one. A blocked
// picture is said so (docLine).
export const MEDIA_API = `${ID_API}/media`;
export function looks(principalId, f, images) {
  const im = images || {};
  const src = (x) => (x && x.state === "ready" && DOC_ID.test(lc(x.cid)) ? `${MEDIA_API}/${lc(x.cid)}` : null);
  const blocked = (x) => !!x && x.state === "blocked";
  return {
    picture: { src: src(im.picture), colours: idColours(principalId), blocked: blocked(im.picture) },
    banner: { src: src(im.banner), colours: bannerColours(principalId, f), blocked: blocked(im.banner) },
  };
}
// A strip or a square in two colours, corner to corner as 6529.io's 45°
// gradient; colours as SVG attributes (the page allows no style attribute).
function twoColours(cls, id, [c1, c2], w, hgt) {
  const g = `idp-g-${cls}-${lc(id).slice(2, 14)}`;
  return s("svg", { class: cls, viewBox: `0 0 ${w} ${hgt}`, preserveAspectRatio: "none", "aria-hidden": "true", focusable: "false" },
    s("defs", s("linearGradient", { id: g, x1: "0", y1: "1", x2: "1", y2: "0" }, s("stop", { offset: "0", "stop-color": c1 }), s("stop", { offset: "1", "stop-color": c2 }))),
    s("rect", { x: 0, y: 0, width: w, height: hgt, fill: `url(#${g})` }));
}

// ---------------------------------------------------------------- the details
// Each detail with its words where this computer holds them, checked
// against the chain's code (statements.js checkStored).
function otherRows(data) {
  const rows = stmtRows(data.stmts);
  if (!rows) return null;
  return rows.map((r) => {
    const got = data[`w:${lc(r.contentHash)}`];
    const shown = got === undefined ? { state: "reading" } : isFailed(got) ? { state: "missing" } : D.checkStored(r, dataOf(got) || null);
    const t = D.typeOf(r.type);
    return { ...r, t, group: t ? t.group : null, shown };
  });
}
// The document's statements (`statement.<group>.<type>.<n>`, each with an
// optional `.comment`), as the import wrote 6529.io's: detail rows named as
// the chain's details are, with the document's words. The page shows them
// beside the chain's details, without one the chain's list says already.
const STMT_KEY = /^statement\.([A-Z0-9_]+)\.([A-Z0-9_]+)\.(\d+)$/;
export function docRows(f) {
  if (!f) return [];
  const out = [];
  for (const k of Object.keys(f)) {
    const m = STMT_KEY.exec(k);
    const value = m && typeof f[k] === "string" ? f[k].trim() : "";
    if (!value) continue;
    const from = `${m[1]}.${m[2]}`;
    const t = D.TYPES.find((x) => x.from === from) || null;
    const note = typeof f[`${k}.comment`] === "string" ? f[`${k}.comment`].trim() : "";
    out.push({ t, group: t ? t.group : null, type: t ? t.code : null, from, fromDoc: true, shown: { state: "ok", value, label: note || null } });
  }
  return out;
}
// A statement type this page has no name for, in words: "BLUESKY" reads
// "Bluesky".
const typeWords = (from) => { const w = String(from).split(".").pop().toLowerCase().replace(/_/g, " "); return w.charAt(0).toUpperCase() + w.slice(1); };
const rowName = (r) => (r.t || !r.from ? D.detailName(r.t, r.shown && r.shown.label, r.type) : typeWords(r.from));
// The document's rows the chain's list doesn't say already (the same type
// and words).
export function docExtra(rows, f) {
  const have = (rows || []).filter((r) => r.t && r.shown && r.shown.state === "ok");
  return docRows(f).filter((d) => !have.some((r) => d.t && r.t.code === d.t.code && String(r.shown.value) === d.shown.value));
}
function detailValue(row) {
  const v = row.shown;
  if (v.state === "missing") return h("span.cap", DETAIL_MISSING);
  if (v.state === "mismatch") return h("span.fnote.bad", icon("alert", "g"), h("span", DETAIL_MISMATCH));
  const t = row.t;
  if (t && (t.kind === "link" || t.kind === "web")) {
    const ok = D.valueOf(t, v.value);
    if (ok && ok.value === v.value) return h("a.idstlink", { href: v.value, target: "_blank", rel: "noopener noreferrer nofollow" }, v.value);
  }
  return h("span.idsttext", v.value);
}
function detailsList(ctx, rows) {
  const S = ctx.S;
  const go = (path, r) => {
    const F = S.idf || (S.idf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {} });
    Object.assign(F, { target: r || null, msg: null, phase: "idle", draft: null, form: {} });
    ctx.go(path);
  };
  // Change and Remove open Identity's own screens, which keep the choice
  // made at /identity or /wallet
  const edit = ctx.mine && ctx.can && (!ctx.viewed || ctx.viewed.kind === "mine");
  // another identity's details show where this computer holds their words
  const list = (ctx.mine ? rows : rows.filter((r) => r.shown.state === "ok")).filter((r) => r.shown.state !== "reading" || ctx.mine);
  if (!list.length) return null;
  const item = (r) => {
    const name = rowName(r);
    return h("li", h("span.idp-dname", name),
      r.shown.state === "reading" ? h("span.cap", tr("Checking…")) : h("span.idp-dval", detailValue(r)),
      // the document's own rows change with the document, which has no screen yet
      edit && !r.fromDoc ? h("span.idp-dacts",
        r.t && !r.walletOnly ? h("button.idwact.quiet", { type: "button", "aria-label": tr`Change ${name}`, onclick: () => go(DETAIL_PATH, r) }, tr("Change")) : null,
        h("button.idwact.quiet", { type: "button", "aria-label": tr`Remove ${name}`, onclick: () => go(DETAIL_REMOVE_PATH, r) }, tr("Remove"))) : null);
  };
  // grouped as 6529.io groups them, Other last
  const groups = [...D.GROUPS, { key: null, label: tr("Other") }].map((g) => ({ g, list: list.filter((r) => r.group === g.key) })).filter((x) => x.list.length);
  // a group's heading only where it gathers two or more ("About" over one
  // About says nothing)
  return groups.map(({ g, list: l }) => [l.length > 1 ? h("h3.idgrouph.idp-group", g.label) : null, h("ul.idp-details", l.map(item))]);
}
// What the details say while they are read, and with none (your own page).
export const DETAILS_READING = "Reading…";
export const DETAILS_NONE = "No details yet. Add your links, accounts and a few words about you.";
export const DETAILS_FULL = "64 of 64, the most an identity holds.";
// Under your own details: where the words of those you added here are kept.
// The document's rows (its website and statements) aren't among them:
// every node shows those.
export const DETAILS_NOTE = "Only this computer shows the details you added here. Other computers show your identity without them.";

// ---------------------------------------------------------------- the wallets, drawn
// On a narrow screen the ring becomes a row of wallets. Open it to see
// each address and its roles.
// The wallet that runs the identity's validators carries the mark and one
// dot per validator, as on the ring.
function walletSummary(id, me, lvl, runs) {
  const wallets = id.wallets || [];
  if (!wallets.length) return h("span.idp-nowallets", levelCaption(lvl, 0, runs));
  const beads = wallets.map((w) => {
    const active = runs && same(w, runs.wallet) && runs.count > 0;
    return h(`i.idp-bead${same(w, id.primary) ? ".prim" : ""}${same(w, me) ? ".mine" : ""}`,
      active ? h("span.idp-orbit", Array.from({ length: Math.min(runs.count, 8) }, () => h("i"))) : null);
  });
  const count = runsWords(runs);
  const roles = [wallets.some((w) => same(w, id.primary)) ? h("span.prim", tr("Primary")) : null,
    wallets.some((w) => same(w, me)) ? h("span.mine", tr("This validator")) : null];
  return h("details.idp-walletmap", { "data-key": "idp-walletmap" },
    h("summary",
      h("span.idp-walletline", h("span.idp-hub", h("span.vh", tr("Level ")), lvl == null ? "–" : String(lvl)),
        h(`span.idp-beads${wallets.length > 6 ? ".dense" : ""}`, { "aria-hidden": "true" }, beads),
        h("span.idp-tally", plural(wallets.length, "wallet"), count ? [" · ", count] : null)),
      roles.some(Boolean) ? h("span.idp-roles", roles) : null),
    walletTree(id, me, lvl, runs));
}

function walletTree(id, me, lvl, runs) {
  const rows = (id.wallets || []).map((w) => {
    const prim = same(w, id.primary), mine = same(w, me);
    const tags = [prim ? h("span.idt-tag", tr("Primary")) : null, mine ? h("span.idt-tag.mine", tr("This validator")) : null].filter(Boolean);
    const runsHere = runs && runs.count > 0 && same(w, runs.wallet);
    const sats = runsHere ? h("span.idt-sats", { "aria-hidden": "true" }, Array.from({ length: Math.min(runs.count, 8) }, () => h("i"))) : null;
    return h(`li${runsHere ? ".runs" : ""}`, h("i", { class: `idt-node${prim ? " prim" : ""}${mine ? " mine" : ""}` }),
      h("span.idt-main", h("span.idt-addr", h("span.mono", shortAddr(w)), runsHere ? validatorMark("vmark-row") : null, sats), tags.length ? h("span.idt-tags", tags) : null));
  });
  return h("div.idtree", h("div.idt-top", h("div.idt-hubcol", h("div.idt-hub", { "aria-label": `level ${lvl == null ? "not known yet" : lvl}` }, h("b", lvl == null ? "–" : String(lvl)), h("span", tr("Level"))), rows.length ? h("span.idt-stem") : null)),
    rows.length ? h("div.idt-branch", h("ul", { "aria-label": tr("Wallets") }, rows)) : null);
}

// What needs you, beside the name: each item in a few words and its one
// place to act, from the section below (idneeds.js); none when nothing does.
function needsMini(ctx) {
  const items = Array.isArray(ctx.needs) ? ctx.needs : [];
  if (!items.length) return null;
  const title = (ORDER.find((o) => o.id === "needs") || {}).title;
  return h("section#idp-needs.idp-needsmini", { "aria-labelledby": "idp-needs-h" },
    h("h2#idp-needs-h.idp-needsh", title),
    h("ul", items.map((it) => h(`li${it.alert ? ".alert" : ""}`, { "data-need": it.key }, h("span", addrsWhole(it.short || it.words)),
      it.action ? btn(it.action.label, { href: it.action.href, cls: `btn-sm ${it.alert ? "btn-primary" : "btn-ghost"}`, external: it.action.href.startsWith("#") }) : null))));
}

// ---------------------------------------------------------------- the header's marks
// NIC as 6529.io's header says it beside the name: a word for how far
// other identities vouch for this one, from its NIC total, with a mark
// coloured by it (6529.io's bands: under -20, under 1,000, under 10,000,
// under 25,000, and above).
export const NIC_BANDS = [[-20, "inaccurate", "Inaccurate"], [1000, "unknown", "Unknown"], [10000, "probably", "Probably accurate"], [25000, "accurate", "Accurate"], [Infinity, "high", "Highly accurate"]];
export function nicBand(total) {
  let n; try { n = Number(BigInt(String(total == null ? "0" : total))); } catch (_) { n = 0; }
  const b = NIC_BANDS.find(([under]) => n < under);
  return { key: b[1], words: b[2] };
}
function nicMark(id) {
  const b = nicBand(id.nic && id.nic.total);
  const name = `NIC: ${b.words}`;
  return h(`span.idp-nic.nic-${b.key}`, { role: "img", "aria-label": name, title: name },
    s("svg", { viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" },
      s("path", { class: "idp-nic-shield", d: "M12 2.6 19.6 5.4v6.1c0 4.7-3.2 8.4-7.6 9.9-4.4-1.5-7.6-5.2-7.6-9.9V5.4z" }),
      b.key === "inaccurate" ? s("path", { class: "idp-nic-glyph", d: "M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6" })
        : b.key === "unknown" ? s("path", { class: "idp-nic-glyph", d: "M9.6 9.6a2.5 2.5 0 1 1 3.4 2.3c-.7.3-1 .8-1 1.5v.4M12 16.6v.1" })
          : s("path", { class: "idp-nic-glyph", d: "M8.4 12.2l2.5 2.5 4.9-5" })));
}
// An AI identity (the classification in the document the chain names, the
// holder's own or the import's): a small robot beside the name, as
// 6529.io marks one.
export const AI_WORDS = "AI identity";
export const isAi = (f) => !!(f && f.classification === "AI");
function robotMark() {
  return h("span.idp-robot", { role: "img", "aria-label": AI_WORDS, title: AI_WORDS },
    s("svg", { viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" },
      s("path", { class: "idp-robot-line", d: "M12 3.2v3M9.4 3.2h5.2" }),
      s("rect", { class: "idp-robot-head", x: 4.4, y: 6.4, width: 15.2, height: 12.2, rx: 3.6 }),
      s("circle", { class: "idp-robot-eye", cx: 9.3, cy: 11.9, r: 1.5 }), s("circle", { class: "idp-robot-eye", cx: 14.7, cy: 11.9, r: 1.5 }),
      s("path", { class: "idp-robot-line", d: "M9.6 15.4h4.8M2.6 11v3.6M21.4 11v3.6" })));
}
// The website of a document the holder signed: a link only where it holds a
// whole web address, its http or https scheme included, else its words.
// The page never builds an address from chain data (the node-ui crate's
// asset test, assets.rs remote_in, holds every asset to that). A link
// opens in a new window and sends nothing first.
const WEB = /^(https?:\/\/)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(:\d{2,5})?(\/[^\s<>"]*)?$/i;
// The website: the `website` of a document the holder signed. The caller
// passes null for the import's own document (isImported), which has none.
// Never a Website statement: statements are details, and no contact
// statement shows in the header.
export function websiteText(f) {
  return f && typeof f.website === "string" ? f.website.trim() : "";
}
// Whether the document the chain names is the import's own: version 1,
// written at or below the import's last height. A height not read yet
// counts as the import's; a later document is one the holder signed.
// 6529.io tells them apart the same way.
export function isImported(id, doneHeight) {
  const pf = id && id.profile;
  if (!pf || pf.version !== 1) return false;
  return !(typeof doneHeight === "number" && typeof pf.updatedHeight === "number" && pf.updatedHeight > doneHeight);
}
// The import's last height, from the membership read; null until it is
// read, and while the import is still running (its doneHeight is 0 then),
// so no version 1 document reads as one the holder signed.
export const doneHeightOf = (a) => {
  const d = a && !isFailed(a) ? dataOf(a) : null;
  const im = d && d.import;
  return im && !(im.count > 0 && im.completed !== true) ? im.doneHeight : null;
};
export function websiteOf(f) {
  const t = websiteText(f);
  if (!t) return null;
  const ok = WEB.test(t);
  return { text: t.replace(/^https?:\/\//i, "").replace(/\/$/, ""), href: ok && /^https?:\/\//i.test(t) ? t : null };
}
// The header's About text: the chain's About detail with words this computer
// holds and checked, else the bio of the document the chain names (the
// holder's own or the import's); null with neither, and
// null while an About detail's words are still being read, so the line
// never shows the document's words and then changes to the chain's.
export function aboutOf(rows, f) {
  const abouts = (rows || []).filter((r) => r && r.t && r.t.kind === "about" && r.shown);
  const row = abouts.find((r) => r.shown.state === "ok" && String(r.shown.value || "").trim());
  if (row) return String(row.shown.value).trim();
  if (abouts.some((r) => r.shown.state === "reading")) return null;
  return f && typeof f.bio === "string" && f.bio.trim() ? f.bio.trim() : null;
}

// The caption under the ring: "Level 134 · 3 wallets · 2 validators".
export function levelCaption(lvl, n, runs) {
  const parts = [`Level ${lvl == null ? "not known yet" : lvl}`, `${n} ${n === 1 ? "wallet" : "wallets"}`];
  const v = runsWords(runs);
  if (v) parts.push(v);
  return parts.join(" · ");
}

// ---------------------------------------------------------------- the section
const STATUS = { held: "On hold", merging: "Being merged", merged: "Merged into another identity" };
export function render(ctx, data) {
  const id = ctx.identity;
  const f = docFields(data.doc);
  // a document the holder signed, for its website: not the import's own
  const signed = f && !isImported(id, doneHeightOf(data.membership)) ? f : null;
  // the picture and banner (looks), and what the page says while the
  // document isn't here or its picture is kept out
  const look = looks(id.principalId, f, docImages(data.doc));
  const line = docLine(id, data.doc, look);
  const lvl = id.level && id.level.level != null ? Number(id.level.level) : null;
  const name = displayHandle(id.handle) || (f && f.displayName) || shortAddr(id.primary || (id.wallets || [])[0]) || "This identity";
  const cls = f ? classWords(f.classification) : null;
  const since = data.since && !isFailed(data.since) ? Number((dataOf(data.since) || {}).time) : null;
  // the handle: Change (or Claim) only on your own page, and only when the
  // chain allows a claim now; else why not, once there is none
  let handleAct = null;
  if (ctx.mine && ctx.can) {
    const why = claimWhy(claimOf(ctx.S, ctx.A, id));
    handleAct = why ? (id.handle ? null : h("span.cap", LATER_HANDLE)) : h("a", { href: "/identity/handle", "data-nav": "" }, id.handle ? tr("Change your handle") : tr("Claim a handle"));
  }
  // Keep giving up a handle inside its owner's controls.
  const release = ctx.mine && ctx.can && id.handle && opsOpen(ctx.S, EXTRAS_OP);
  const manage = release ? h("details.idp-manage", { "data-key": "idp-manage" },
    h("summary", tr("Manage handle")), handleAct,
    h("a.idp-quiet", { href: RELEASE_PATH, "data-nav": "" }, tr("Release your handle"))) : handleAct;
  const acts = h("div.idp-acts", manage, h("a", { href: accountPath(id.principalId), "data-nav": "" }, tr("Its page on Chain")));
  const mini = needsMini(ctx);
  // on a phone the card that holds them is under the ring: one line here
  // says how many things need you and goes to it (shown under 760 px)
  const needN = Array.isArray(ctx.needs) ? ctx.needs.length : 0;
  const jump = mini && needN ? h("p.idp-needsjump", h("a", { href: "#idp-needs" }, tr`${needN} ${needN === 1 ? "thing needs" : "things need"} you`)) : null;
  // the figures, as 6529.io's header has them: one row under the name, TDH
  // with the day's change, NIC and REP with their raters (REP's counted as
  // people, idstanding.js; no line while its pages are read)
  const lv = id.level || null;
  const small = (words, cls = "") => (words ? h(`small.idraters${cls}`, words) : null);
  const change = tdhChange(lv, data.tdh);
  // on a narrow column it breaks before "on", never inside the day
  const changeParts = (w) => { const i = w.indexOf(" on "); return i < 0 ? w : [h("span.idp-nobr", w.slice(0, i)), " ", h("span.idp-nobr", w.slice(i + 1))]; };
  const stats = h("dl.idp-statrow",
    h("div.idp-hstat", { "data-stat": "tdh" }, h("dt", "TDH"), h("dd", h("span.idp-hstatv", lv ? whole(lv.tdh) : "–"), change ? h("small.idraters.idp-tdhchange", changeParts(change)) : null)),
    h("div.idp-hstat", { "data-stat": "nic" }, h("dt", "NIC"), h("dd", h("span.idp-hstatv", whole((id.nic && id.nic.total) || "0")), small(ratersWords({ n: Number(id.nic && id.nic.raters) || 0, people: true })))),
    h("div.idp-hstat", { "data-stat": "rep" }, h("dt", "REP"), h("dd", h("span.idp-hstatv", whole((id.rep && id.rep.total) || "0")), small(ratersWords(repRaters(ctx, data))))));
  // the level in a circle beside the name, coloured by its band as 6529.io's
  const band = lvl == null ? "" : lvl >= 80 ? ".lv80" : lvl >= 60 ? ".lv60" : lvl >= 40 ? ".lv40" : lvl >= 20 ? ".lv20" : ".lv0";
  const runs = ctx.runs && ctx.runs.count > 0 ? ctx.runs : null;
  // details: the chain's list of them (rule version 10), with the words this
  // computer holds
  const open = detailsOpen(ctx.idv && ctx.idv.ops);
  const rows = ctx.mine ? (open ? detailRows(ctx.idv) : null) : otherRows(data);
  // About: one line, which opens to the whole of it; a short one is just its
  // line. Its words are the chain's About detail where this computer holds
  // them, the words the Identity tab shows, so the page never shows two
  // Abouts; else the bio of the document the chain names, the holder's own
  // or the import's
  const bio = aboutOf(rows, f);
  const about = !bio ? null : bio.length <= BIO_LINE ? h("p.idp-bio", bio) : bioFold(bio);
  // no fold drawn: nothing left watching an earlier draw's line
  if (!about || !about.classList.contains("idp-biofold")) unwatchBio();
  // under the name: its classification, "On the chain since" and
  // "Validator on record since", each kept whole on one line
  const vsince = validatorSince(data.vals);
  const subs = [cls ? h("span.idp-cls.idp-nobr", cls) : null, since ? h("span.idp-since.idp-nobr", chainSince(since)) : null,
    vsince != null ? h("span.idp-vsince.idp-nobr", validatorSinceWords(vsince)) : null].filter(Boolean);
  // each dot goes with the item after it, and the line clips one that
  // would start a line (idpage.css), so no line ends with a dot
  const subline = subs.length ? h("p.idp-class.idp-sub", subs.map((x, i) => (i ? h("span.idp-subw", h("span.idp-dot", { "aria-hidden": "true" }, SUBLINE_DOT), x) : x))) : null;
  // the website from a document the holder signed
  const site = websiteOf(signed);
  const meta = site ? h("p.idp-meta",
    h("span.idp-site", icon("globe", "g"),
      site.href ? h("a", { href: site.href, target: "_blank", rel: "noopener noreferrer nofollow" }, site.text) : h("span", site.text))) : null;
  const head = h("div.idp-head",
    // the picture (PFP_MARK: no validator mark on it)
    h("div.idp-pfpbox", h("div.idp-pfp", look.picture.src ? h("img.idp-pfpimg", { src: look.picture.src, alt: "", width: "128", height: "128", decoding: "async" }) : twoColours("idp-pfpsvg", id.principalId, look.picture.colours, 100, 100)), runs && PFP_MARK ? validatorMark("vmark-pfp") : null),
    h("div.idp-name",
      id.status && id.status !== "active" ? h("span.tag.idp-status", STATUS[id.status] || tr("Not active")) : null,
      // the marks beside the name, outside the heading, so its name is the
      // handle and the level alone
      h("div.idp-nameline", h("h1.h1.idp-h1", { "data-answer": "" }, h("span.idp-handle", name), h(`span.idp-level.idp-levelc${band}`, { title: tr`Level ${lvl == null ? "not known yet" : lvl}`, "aria-label": tr`Level ${lvl == null ? "not known yet" : lvl}` }, h("span.idp-lw.vh", tr("Level ")), lvl == null ? "–" : String(lvl)),
        ), h("span.idp-marks", nicMark(id), isAi(f) ? robotMark() : null)),
      subline,
      stats,
      about,
      meta,
      line ? h("p.cap.idp-docline", { role: "status" }, line) : null,
      acts,
      jump));
  // the document's website, unless a Website detail says it: Change sets one
  // as a detail (the document itself has no screen yet), Remove waits for that
  const hasWeb = (rows || []).some((r) => r.t && r.t.kind === "web");
  const webEdit = ctx.mine && ctx.can && open && (!ctx.viewed || ctx.viewed.kind === "mine");
  // another identity's website is in its header alone; on your own page it
  // is here too, with its Change
  const webText = websiteText(signed);
  const web = webText && !hasWeb && ctx.mine ? h("p.idp-web", h("span.idp-dname", tr("Website")), h("span.idsttext", webText),
    webEdit ? h("span.idp-dacts", h("a.idwact.quiet", { href: DETAIL_PATH, "data-nav": "" }, tr("Change"))) : null) : null;
  // the details: the chain's, then the document's statements it doesn't say
  // already, each as the document has it (a Website statement too)
  const extra = docExtra(rows, f);
  const list = rows || extra.length ? detailsList(ctx, [...(rows || []), ...extra]) : null;
  // all 64 places taken: no Add, and the line that says so
  const full = ctx.mine && rows && D.freeSlot(rows, pendingSlots(ctx.S, id.principalId, ctx.now)) === null;
  const edit = ctx.mine && ctx.can && open && !full ? btn(rows && rows.length ? tr("Edit your details") : tr("Add a detail"), { href: DETAIL_PATH, cls: "btn-sm btn-ghost" }) : null;
  // your own page: the chain's list as it is read, none yet, or full; the
  // note on where the words are kept. Another identity's: its details where
  // this computer holds their words, else coming
  const state = ctx.mine && open ? (rows === null ? h("p.cap.m0", DETAILS_READING) : !rows.length && !web ? h("p.cap.m0", DETAILS_NONE) : null) : null;
  // another identity's, where this computer holds none of the words: the
  // same reason as your own page gives, said once, and the sharing as coming
  const body = list || web || state ? [web, list, state] : !ctx.mine && (rows && rows.length || (id.profile && id.profile.docCid)) ? null : coming(tr("Statements and links"));
  // the details shown: all of yours; of another identity, those whose words this computer holds
  const count = (rows ? (ctx.mine ? rows.length : rows.filter((r) => r.shown && r.shown.state === "ok").length) : 0) + extra.length + (web ? 1 : 0);
  const names = [...(web ? ["Website"] : []), ...[...(rows || []), ...extra].filter((r) => ctx.mine || (r.shown && r.shown.state === "ok")).map(rowName)];
  const phone = typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(max-width: 760px)").matches : false;
  const words = h("div.idp-words",
    // what this computer doesn't hold yet shows as coming, never left out
    f ? null : ctx.mine ? coming(tr("Classification")) : null,
    // on a phone the details fold behind one row, so what follows comes up;
    // with nothing to show (another identity's, none held here) no row, only
    // its Coming soon entry
    !(list || web || state || edit) ? body
      : h("details.idp-dfold.card.idp-card", { "data-key": "idp-details", open: phone ? null : "" },
        // closed, it reads as the list it holds: the details' own names
        h("summary", h("span", names.length ? names.join(", ") : tr("Details")), h("span.idp-chev", { "aria-hidden": "true" }, "▸")),
        body,
        full ? h("p.cap.m0", DETAILS_FULL) : null,
        ctx.mine && rows && rows.length ? h("p.cap.idp-dnote", DETAILS_NOTE) : null,
        webEdit && web ? coming(tr("Remove a website link")) : null,
        edit ? h("div.btns.idp-edit", edit) : null),
    ctx.mine ? coming(COMING_PICTURE) : null);
  // the ring in its narrower drawing (as a change's page draws it), beside
  // the words on a wide window, so what needs you comes up the page
  // the level ring with its wallets, and beside it the identity's figures,
  // as the Identity page had them, and how many wallets of the most it holds
  const n = (id.wallets || []).length;
  // of the chain's most where the node gives it (lib.js walletCap), else
  // the count alone: never a number of the page's own
  const cap = walletCap(ctx.S);
  const walletsCount = cap != null && n <= cap ? `${n} of up to ${cap} wallets` : `${n} ${n === 1 ? "wallet" : "wallets"}`;
  // the total across its wallets, the same sum Wallets and money gives; none
  // until every wallet's part is read
  const parts = data.account && !isFailed(data.account) ? partsOf(data.account) : null;
  const held = parts && n && (id.wallets || []).every((w) => parts.wallets.has(lc(w))) ? (id.wallets || []).reduce((s, w) => s + parts.wallets.get(lc(w)), 0n) : null;
  // with the money read failed, the line would only repeat the caption's
  // wallets: left out
  const moneyFailed = data.account !== undefined && isFailed(data.account);
  const facts = h("dl.idfacts.idp-facts",
    moneyFailed ? null : h("div.idp-balance", h("dt", tr("Wallets")), h("dd.idp-count", held === null ? walletsCount : tr`${amount(held.toString())} ${ctx.cur} across ${walletsCount}`)),
    cap != null && n > cap ? h("div", h("dt", tr("Wallet limit")), h("dd", overLimit(n, cap))) : null,
    // before rule version 7 an identity pays its fees from its own balance
    ctx.mine && ctx.chain && !rulesV7(ctx.chain) && ctx.idv && ctx.idv.balance ? h("div.idbal", h("dt", tr("Balance for fees")), h("dd", amount(ctx.idv.balance.available), h("small", ` ${ctx.cur}`))) : null);
  // the ring in the header's right column, drawn to that column's width; the
  // wallet that stands for the identity carries the validator mark
  const fig = ringFigure(id, ctx.me, lvl, { handle: null, W: RING_W, runs: runs ? { ...runs, mark: markGlyph, name: MARK_NAME } : null });
  const caption = h("p.idp-ringcap", levelCaption(lvl, n, runs));
  const ring = h("div.card.idhero.idp-ring", h("div.idfig", fig, walletSummary(id, ctx.me, lvl, runs), caption), facts);
  // the details in a card of their own
  return h(`div.idp-who${mini ? ".idp-hasneeds" : ""}`,
    h("div.idp-banner", twoColours("idp-bannersvg", id.principalId, look.banner.colours, 1200, 200), look.banner.src ? h("img.idp-bannerimg", { src: look.banner.src, alt: "", decoding: "async" }) : null),
    head, ring, mini, words);
}
// The ring's drawing width: the header's right column (idpage.css, 552 less
// its padding), so its words keep their size.
export const RING_W = 520;
// A longer About on one line with More, folded only where the line is too
// short for it: once drawn, and whenever its width changes, the line is
// measured, and More goes where the words fit.
function bioFold(bio) {
  const text = h("span.idp-biotext", bio);
  const el = h("details.idp-bio.idp-biofold", { "data-key": "idp-bio" }, h("summary", text, h("span.idp-biomore", { "aria-hidden": "true" }, tr("More"))));
  watchBio(text, () => { if (!el.open && text.clientWidth > 0) el.classList.toggle("fits", text.scrollWidth <= text.clientWidth); });
  return el;
}
// One observer for the page's About line, however often the page is drawn:
// each draw hands it the new line and it lets go of the one before, so no
// line it drew earlier stays watched.
let bioObs = null, bioLine = null, bioCheck = null;
function watchBio(text, check) {
  if (typeof ResizeObserver !== "function") { if (typeof requestAnimationFrame === "function") requestAnimationFrame(check); return; }
  if (!(bioObs instanceof ResizeObserver)) { bioObs = new ResizeObserver(() => { if (bioCheck) bioCheck(); }); bioLine = null; }
  if (bioLine && bioLine !== text) bioObs.unobserve(bioLine);
  bioLine = text;
  bioCheck = check;
  bioObs.observe(text);
}
function unwatchBio() {
  if (bioObs && bioLine) bioObs.unobserve(bioLine);
  bioLine = null;
  bioCheck = null;
}
// About up to this many letters shows whole (one line at 1440, two on a
// phone); a longer one is one line with More where it doesn't fit (bioFold).
export const BIO_LINE = 64;
// Coming on your own page: a picture and banner of your own.
export const COMING_PICTURE = "Upload your own picture and banner";
