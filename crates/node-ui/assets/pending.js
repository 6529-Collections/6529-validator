import { tr } from "./language.js";
// The numbers this browser's changes hold (CHAIN-SPEC 1.7). The node drafts
// a change with the next nonce of its namespace as the head holds it:
// (principal, entry 0's keyId, line), or (account, 0, line) for a shared
// account. Two drafts in one namespace before the first lands share that
// nonce, and at most one of them lands. So the page keeps every number its
// changes hold, and gives each new change its own:
// - a change sent (this tab's or any tab's of this browser): until it is
//   read in a block (in a block, final, or failed there: its number is
//   used), or until its time (`until`, the draft's expiresAt) is over, read
//   as an answer taken 30 s or more after it that still shows no block. One
//   the node no longer has (GET tx answers 404 two minutes or more after it
//   was sent: gone) may still be held by a peer, so it keeps its number
//   until its time is over too; a change of this browser's above it says it
//   waits for it, and until when. An expired change never used its number:
//   the number is free again, the very next change takes it, and one above
//   it waits behind the gap until then.
// - a held merge or join (identity.js), its draft signed in part, a
//   signing request this browser keeps from its first signature (cosign.js,
//   inside its own window), and a press at the wallet in any tab: each
//   holds its number unsent, and while it can still go out nothing more is
//   signed in its namespace. A request below the node's next number can't,
//   and stops nothing.
// nextNonce gives a change the lowest number at or above the node's that
// the changes this browser sent don't hold (stacked after them), or the
// words it waits with. A change that keeps a wallet or identity safe
// (NEVER_WAIT) takes another free safety line rather than wait for an
// unsent one, or share its number (lineFor, before its draft). The choice
// and its hold are made as one, under a lock every tab shares
// (reserveNumbers, reserveAt). Sent changes are kept in
// one store per network (localStorage `validator.nonces.<network_id>`),
// read fresh at each use, so every tab sees them; with storage off, in this
// tab's memory. Each open change is asked about at most every 15 s from
// whichever page is open (nonceReads, app.js), so it ends without a visit
// to its own page. Before a draft, a change holding a number unsent makes
// it wait with nothing drafted (unsentWait). pendingRefusal, the
// one-at-a-time gate, stays for the screens that don't draft through the
// whole draft check yet (the AI provider page, the proposals' steps).
import { whenHere, getJson } from "./lib.js";
import { addressWord, isAddress } from "./chain.js";
import { headerOfBytes, lanesOf, LANE } from "./wallet-api.js";

// The tab's keys (sessionStorage), shared with identity.js.
export const HOLD_KEY = "validator.identity.join";
export const MERGE_KEY = "validator.identity.merge";
export const SENT_KEY = "validator.identity.sent";
// The changes other screens sent (noteSent), as this tab kept them before
// the store: read for one release, so a change sent then still holds its
// number.
export const GATE_KEY = "validator.pending.sent";
// The store of numbers, one per network (localStorage).
export const NONCES_KEY = "validator.nonces";
// The signing requests this browser keeps (cosign.js keepRequest).
export const KEEP_KEY = "validator.requests";

const ZERO32 = "0x" + "0".repeat(64);
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const WORD = /^0x[0-9a-fA-F]{64}$/;
const big = (x) => { try { return x === null || x === undefined || x === "" ? null : BigInt(String(x)); } catch (_) { return null; } };
const read = (k) => { try { return JSON.parse(window.sessionStorage.getItem(k) || "null"); } catch (_) { return null; } };
const nowOf = (S) => Math.round((S && typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000);
const sec = (ms) => Math.floor(Number(ms) / 1000);

// The namespace a change's nonce comes from: principal zero when it has
// none; the signer's keyId (an address as its word), or 0 for a shared
// account; the line, 0 unless said. Null when the signer isn't a wallet.
export function nonceSpace({ principal = null, signer = null, lane = 0, shared = false } = {}) {
  const p = principal ? lc(principal) : ZERO32;
  const k = shared ? ZERO32 : isAddress(String(signer || "")) ? lc(addressWord(signer)) : WORD.test(String(signer || "")) ? lc(signer) : null;
  return WORD.test(p) && k ? `${p}|${k}|${Number(lane) || 0}` : null;
}
// The namespace of a signed draft's header (its typed data's message.header).
export const spaceOfHeader = (h, shared = false) => (h && typeof h === "object" ? nonceSpace({ principal: h.principal, signer: h.keyId, lane: h.nonceLane, shared }) : null);

// ---------------------------------------------------------------- the store
// { entries: { [id]: { kind: "sent" | "flow", space, nonce, until, at, op?,
// what?, press?, tab? } }, floor: { [space]: the highest number read used
// there }, freed: { [space]: [numbers of changes gone or expired] } }. An
// id is the change's txId, or "flow:<press>:<space>:<nonce>" for a press.
const MEMORY = new Map();
const keyOf = (S) => `${NONCES_KEY}.${lc(S && S.chain && S.chain.network_id) || "none"}`;
const blank = () => ({ entries: {}, floor: {}, freed: {} });
function readStore(S, key = keyOf(S)) {
  let v;
  try { v = JSON.parse(window.localStorage.getItem(key) || "null"); } catch (_) { v = MEMORY.get(key) || null; }
  if (!v || typeof v !== "object" || !v.entries || typeof v.entries !== "object") return blank();
  return { entries: v.entries, floor: v.floor && typeof v.floor === "object" ? v.floor : {}, freed: v.freed && typeof v.freed === "object" ? v.freed : {} };
}
function writeStore(S, v, key = keyOf(S)) {
  MEMORY.set(key, v);
  try { window.localStorage.setItem(key, JSON.stringify(v)); } catch (_) { /* storage off: this tab's memory only */ }
}
// One change to the store, read fresh and written back.
function update(S, f) { const v = readStore(S); f(v); writeStore(S, v); return v; }

// ---------------------------------------------------------------- what the node said of a change
// The held merge and join of this tab, each with its draft's namespace,
// number and time, while its time runs.
function held(S, now) {
  const F = (S && S.idf) || {};
  let merge = F.mergeHold;
  if (!merge) { let k = null; try { k = window.sessionStorage.getItem(MERGE_KEY); } catch (_) { k = null; } merge = k ? read(`${MERGE_KEY}.${k}`) : null; }
  const join = F.hold || read(HOLD_KEY);
  const of = (kind, r) => (r && typeof r === "object" && r.typedData && r.typedData.message && Number(r.until) > now ? { kind, until: Number(r.until), space: spaceOfHeader(r.typedData.message.header), nonce: big(r.typedData.message.header && r.typedData.message.header.nonce) } : null);
  return [of("merge", merge), of("join", join)].filter(Boolean);
}
// A sent change the node no longer has, two minutes or more after it was
// sent (the Wallet tab's SENT_GONE_MS): this node's pool let it go, but a
// peer's may still hold it, so it keeps its number until its time is over.
export const SENT_GONE_MS = 120_000;
// A change past its time is over only on an answer taken this long after
// its time or later that still shows no block: a block before its time can
// show a little later.
export const OVER_MS = 30_000;
// How often an open change is asked about.
export const SENT_ASK_MS = 15_000;
export const TX_PATH = "/api/v1/chain/id/tx";
// What the node said of a sent change (GET tx): its answer, or null for a
// 404, and when (ms, the node's clock), kept in S.idv as the Identity
// page's reads keep it.
export function noteTx(S, txId, answer, now = nowOf(S)) {
  const I = S.idv || (S.idv = { tx: {} });
  (I.tx || (I.tx = {}))[lc(txId)] = answer && typeof answer === "object" ? answer : null;
  (I.txAt || (I.txAt = {}))[lc(txId)] = now;
}
// A sent change as the page last read it: in a block, final or failed
// there (its number used), from the Identity page's read or Send's own.
function landed(S, txId) {
  const k = lc(txId);
  return [S && S.idv && S.idv.tx, S && S.sendTx].some((m) => {
    const t = m ? m[k] : undefined;
    return !!(t && typeof t === "object" && (t.height != null || ["in_block", "final", "failed"].includes(t.status || t.state)));
  });
}
// Gone: the node's last answer was a 404, given two minutes or more after
// the change was sent (in words only: it still holds its number).
function gone(S, txId, r) {
  const I = (S && S.idv) || {};
  const at = I.txAt ? I.txAt[lc(txId)] : undefined;
  return !!(I.tx && I.tx[lc(txId)] === null && Number.isFinite(at) && at >= Number(r.at || 0) + SENT_GONE_MS);
}
// Over: past its time, on an answer taken OVER_MS or more after it that
// shows no block (a 404, or a change still waiting).
function over(S, txId, r, now) {
  const until = Number(r.until);
  if (!(until > 0) || now < until) return false;
  const I = (S && S.idv) || {};
  const at = I.txAt ? I.txAt[lc(txId)] : undefined;
  return Number.isFinite(at) && at >= until + OVER_MS && !landed(S, txId);
}

// ---------------------------------------------------------------- sent changes
// Every change this browser sent that it still knows of, by ID: the store's
// (every tab's), and this tab's own records (identity.js remember, and the
// records kept before the store), each with its namespace and, where known,
// its number.
function sentRecords(S) {
  const all = { ...(read(SENT_KEY) || {}), ...(read(GATE_KEY) || {}), ...((S && S.idSent) || {}), ...((S && S.gateSent) || {}) };
  for (const [id, r] of Object.entries(readStore(S).entries)) if (r && r.kind === "sent") all[lc(id)] = { ...(all[lc(id)] || {}), ...r };
  return all;
}
// An ended change is kept this long after its time, so a later draft can
// still name it (Send's `replaces`), then dropped.
export const ENDED_KEEP_MS = 86_400_000;
// Ends what has ended: a change read in a block raises its namespace's used
// floor and leaves the store; an expired one (over) never used its number:
// the number is free again (kept as freed, so a change above it can say it
// waits behind a gap) and the change stays as ended until a day after its
// time. A gone one holds its number until it is over.
function settle(S, now) {
  const all = sentRecords(S);
  const v = readStore(S);
  let changed = false;
  // each record read at its turn: a skip read in a block may have ended
  // later ones (skipIn)
  for (const id of Object.keys(all)) {
    const r = all[id];
    if (!r || typeof r !== "object" || !r.space) continue;
    const n = big(r.nonce);
    if (landed(S, id)) {
      if (n !== null && !(big(v.floor[r.space]) >= n)) { v.floor[r.space] = n.toString(); changed = true; }
      // a NONCE_SKIP: kept, and asked about, until its block is final, then
      // the numbers it skipped are used; one refused there skips nothing
      const sk = skipsOf(r);
      if (sk && skipOpen(S, id, r, now)) continue;
      if (sk && finalIn(S, id) && skipIn(S, v, all, sk.space, sk.newNext, now)) changed = true;
      if (v.entries[id]) { delete v.entries[id]; changed = true; }
    } else if (!r.ended && over(S, id, r, now)) {
      if (n !== null) { const f = v.freed[r.space] || (v.freed[r.space] = []); if (!f.includes(n.toString())) f.push(n.toString()); }
      v.entries[id] = { ...r, kind: "sent", ended: "over", endedAt: now };
      all[id] = v.entries[id];
      changed = true;
    }
  }
  for (const [id, r] of Object.entries(v.entries)) if (r && r.ended && Number(r.until) + ENDED_KEEP_MS < now) { delete v.entries[id]; delete all[id]; changed = true; }
  // a link this browser handed on: in a block it used its number; over (as
  // a sent change: an answer taken OVER_MS or more after its time that
  // shows no block) it never can, and its number is free. Unasked a day
  // after its time, it is dropped all the same.
  for (const [id, r] of Object.entries(v.entries)) {
    if (!r || r.kind !== "linked") continue;
    const n = big(r.nonce);
    if (landed(S, id)) {
      if (n !== null && r.space && !(big(v.floor[r.space]) >= n)) v.floor[r.space] = n.toString();
      delete v.entries[id];
      changed = true;
    } else if (over(S, id, r, now) || Number(r.until) + ENDED_KEEP_MS < now) { delete v.entries[id]; changed = true; }
  }
  if (changed) writeStore(S, v);
  return { all, v };
}
// The NONCE_SKIPs sent from here, any tab's, that may still go in or are
// in a block not final yet (settle's skipOpen): [{ txId, space (the
// namespace it skips), newNext (BigInt) }]. One refused in its block,
// final, or over is not among them. Also another tab's NONCE_SKIP still
// at its wallet's prompt (its press's hold names what it skips, holdNumber
// `hold.skips`), while its hold lasts: [{ txId: null, press, space,
// newNext, until (ms: when the hold lapses, as for a tab closed at the
// prompt) }]. This tab's own presses aren't among them: the screen that
// made one is signing it.
export function skipsOnWay(S, now = nowOf(S)) {
  const { all } = settle(S, now);
  const out = [];
  for (const [id, r] of Object.entries(all)) {
    const sk = r && typeof r === "object" && !r.ended ? skipsOf(r) : null;
    if (sk && (landed(S, id) ? skipOpen(S, id, r, now) : !over(S, id, r, now))) out.push({ txId: lc(id), space: sk.space, newNext: sk.newNext });
  }
  const tab = tabOf(S);
  for (const r of Object.values(readStore(S).entries)) {
    const sk = r && r.kind === "flow" && r.tab !== tab && Number(r.until) > now ? skipsOf(r) : null;
    if (sk) out.push({ txId: null, press: r.press, space: sk.space, newNext: sk.newNext, until: Number(r.until) });
  }
  return out;
}
// The changes sent from here, any tab, with a namespace, not landed, not
// over (a gone one included): [txId, record].
export function pendingSent(S, now = nowOf(S)) {
  const { all } = settle(S, now);
  return Object.entries(all).filter(([id, r]) => r && typeof r === "object" && r.space && !r.ended && !landed(S, id) && !over(S, id, r, now));
}
// What Send's own route checks a draft's number against in namespace
// `space`: every change this browser sent there that it still knows of, on
// its way or ended (by ID: { space, nonce, ended? }), and those on their
// way, by number.
export function sentIn(S, space) {
  const now = nowOf(S);
  const { all } = settle(S, now);
  const live = new Map(pendingSent(S, now).filter(([, r]) => r.space === space && big(r.nonce) !== null).map(([id, r]) => [String(big(r.nonce)), lc(id)]));
  return { all, live };
}
// Keeps a change a screen sent: its namespace (`space`, spaceOfHeader of its
// header), its number (`nonce`), `until` (its expiresAt) and `at` (ms, the
// node's clock); in this tab's memory, and in the store for every tab.
// Storage can be off: memory alone then.
export function noteSent(S, txId, rec) {
  if (!rec || !rec.space) return;
  (S.gateSent || (S.gateSent = {}))[lc(txId)] = rec;
  update(S, (v) => {
    v.entries[lc(txId)] = { ...rec, kind: "sent" };
    // its number taken again: no longer a gap
    const n = big(rec.nonce), f = v.freed[rec.space];
    if (n !== null && f) v.freed[rec.space] = f.filter((x) => x !== n.toString());
  });
}
// A NONCE_SKIP sent from here, read final in its block: namespace
// `space`'s next number is `newNext` now, so every change sent from here
// there numbered below it has either landed or never can. Each not read
// landed ends as "skipped": its number used, never freed and never a gap.
// The floor rises to newNext - 1. A change read landed later settles as
// any does. A NONCE_SKIP noted as sent with what it skips (`skips: {
// space, newNext }`) does this itself once it is read final (settle), from
// any page; until then it is kept and asked about (nonceReads).
export function noteSkipped(S, space, newNext) {
  const n = big(newNext);
  if (!space || n === null || n <= 0n) return;
  const now = nowOf(S);
  const all = sentRecords(S);
  update(S, (v) => skipIn(S, v, all, space, n, now));
}
// Whether anything changed.
function skipIn(S, v, all, space, n, now) {
  let changed = false;
  for (const [id, r] of Object.entries(all)) {
    const k = r && r.space === space ? big(r.nonce) : null;
    if (k === null || k >= n || r.ended || landed(S, id)) continue;
    v.entries[lc(id)] = { ...r, kind: "sent", ended: "skipped", endedAt: now };
    all[id] = v.entries[lc(id)];
    changed = true;
  }
  for (const [id, r] of Object.entries(v.entries)) {
    const k = r && r.kind === "linked" && r.space === space ? big(r.nonce) : null;
    if (k !== null && k < n && !landed(S, id)) { delete v.entries[id]; changed = true; }
  }
  if (!(big(v.floor[space]) >= n - 1n)) { v.floor[space] = (n - 1n).toString(); changed = true; }
  const f = v.freed[space];
  if (f) {
    const kept = f.filter((x) => big(x) !== null && big(x) >= n);
    if (kept.length !== f.length) { v.freed[space] = kept; changed = true; }
  }
  return changed;
}
// A sent change read final in its block, done there (not failed).
function finalIn(S, txId) {
  const k = lc(txId);
  return [S && S.idv && S.idv.tx, S && S.sendTx].some((m) => {
    const t = m ? m[k] : undefined;
    return !!(t && typeof t === "object" && (t.status || t.state) === "final");
  });
}
// What a sent NONCE_SKIP's record says it skips: { space, newNext }, or
// null.
function skipsOf(r) {
  const sk = r && r.skips && typeof r.skips === "object" ? r.skips : null;
  const n = sk ? big(sk.newNext) : null;
  return sk && typeof sk.space === "string" && n !== null && n > 0n ? { space: sk.space, newNext: n } : null;
}
// A NONCE_SKIP read in a block that isn't final yet, nor refused there,
// within a day after its time: its block may not be kept, and what it
// skips could still go through, so nothing is ended until it is final.
function skipOpen(S, id, r, now) {
  const k = lc(id);
  const t = [S && S.idv && S.idv.tx, S && S.sendTx].map((m) => (m ? m[k] : undefined)).find((x) => x && typeof x === "object");
  const st = t ? t.status || t.state : null;
  return st !== "final" && st !== "failed" && !(Number(r.until) + ENDED_KEEP_MS < now);
}
// Asks the node about a sent change, at most every SENT_ASK_MS; `changed`
// once its answer is kept, so the screen can draw again.
export function askAbout(S, txId, now, changed) {
  const asked = S.pendingAsked || (S.pendingAsked = {});
  const k = lc(txId);
  if (asked[k] != null && now - asked[k] < SENT_ASK_MS) return;
  asked[k] = now;
  getJson(`${TX_PATH}/${k}`).then((v) => { noteTx(S, k, v && v.data, nowOf(S)); changed(); }, (e) => { if (e && e.status === 404) { noteTx(S, k, null, nowOf(S)); changed(); } });
}
// Every change this browser sent on this network that is still open, any
// tab's, asked about from the app's reads on any page (app.js, every
// refresh), at most every SENT_ASK_MS each: so it ends, and its number is
// known used or free, without a visit to its own page. Open: not read in a
// block, and not over; the links this browser handed on too. `get` is
// app.js's; the identity pages read the same key more often.
export function nonceReads(S, get) {
  const now = nowOf(S);
  const { all, v } = settle(S, now);
  // a NONCE_SKIP in a block is asked about until it is final (settle)
  const open = Object.entries(all).filter(([id, r]) => r && typeof r === "object" && r.space && !r.ended && (!landed(S, id) || (skipsOf(r) && skipOpen(S, id, r, now)))).map(([id]) => lc(id));
  for (const [id, r] of Object.entries(v.entries)) if (r && r.kind === "linked" && !landed(S, id)) open.push(lc(id));
  for (const k of new Set(open)) get(`nonce:${k}`, `${TX_PATH}/${k}`, SENT_ASK_MS, (x) => noteTx(S, k, x && x.data), (e) => { if (e && e.status === 404) noteTx(S, k, null); });
}

// ---------------------------------------------------------------- the floor and the gap
// The highest number this browser has read used in a namespace, or null.
export function usedFloor(S, space) {
  settle(S, nowOf(S));
  return big(readStore(S).floor[space]);
}
// A checked header's number that this browser saw used, in words, or null.
export function staleWhy(S, hd, shared = false) {
  const space = spaceOfHeader(hd, shared), n = big(hd && hd.nonce);
  if (!space || n === null) return "its number isn't a whole number";
  const used = usedFloor(S, space);
  return used !== null && n <= used ? "its number was already used by an earlier change from this wallet" : null;
}
// The words a sent change waits with when a change of this browser's below
// it in its namespace can't land now: one the node no longer has, which a
// peer may still hold until its time (and until when), or one past its
// time, its number now free and nothing here holding it. Null when there
// is none. Either way the change below must be used first: the very next
// change from this wallet takes its number once it is free.
export const GAP_WORDS = "This change waits for an earlier one that won't go out. Your next change from this wallet takes its place, and this one goes through.";
export const mayArriveWords = (until) => tr`This change waits for an earlier one that may still arrive. If it doesn't by ${at(until)}, your next change from this wallet takes its place and this one goes through.`;
export function gapWords(S, txId) {
  const now = nowOf(S);
  const live = pendingSent(S, now);
  const me = live.find(([id]) => same(id, txId));
  const n = me ? big(me[1].nonce) : null;
  if (!me || n === null) return null;
  const space = me[1].space;
  const holds = new Set(heldIn(S, space, false, now).map((e) => (e.nonce === null ? null : e.nonce.toString())));
  const floor = usedFloor(S, space);
  const freed = (readStore(S).freed[space] || []).map(big).filter((k) => k !== null && k < n && (floor === null || k > floor) && !holds.has(k.toString()));
  if (freed.length) return GAP_WORDS;
  const below = live.filter(([id, r]) => r.space === space && big(r.nonce) !== null && big(r.nonce) < n && gone(S, id, r)).sort((a, b) => Number(b[1].until) - Number(a[1].until))[0];
  return below ? mayArriveWords(Number(below[1].until)) : null;
}

// ---------------------------------------------------------------- what holds a number
// The signing requests this browser keeps, as cosign.js reads them (its
// own reader when the page has one: storage off, its memory), else from
// storage.
let keptReader = null;
export const setKeptReader = (f) => { keptReader = typeof f === "function" ? f : null; };
function keptRequests(now) {
  if (keptReader) return keptReader(now);
  let all = {};
  try { all = JSON.parse(window.localStorage.getItem(KEEP_KEY) || "{}") || {}; } catch (_) { all = {}; }
  return Object.entries(all).map(([txId, r]) => ({ txId, ...r })).filter((r) => r && Number(r.until) > now - 600_000);
}
// The IDs of the changes noted as sent, any tab.
function notedIds(S) { return new Set(Object.keys(sentRecords(S)).map(lc)); }
// A tab: its presses' holds count while each is still that press; another
// tab's, until they run out.
const tabOf = (S) => S.tabId || (S.tabId = `t${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`);
// How long another tab's press holds its number at most (a wallet open for
// its signature).
export const PRESS_MS = 600_000;
// The changes in namespace `space` that hold a number, at or above any:
// - sent, any tab (pendingSent), with the number noted (null when not);
// - held merges and joins of this tab;
// - the signing requests this browser keeps that weren't noted as sent,
//   from their first signature the node took and only inside their own
//   window, as their bytes say: a pasted code nobody here signed, or one
//   that starts more than a minute from now, holds nothing;
// - a press at the wallet: this tab's while still that press (F.req ===
//   req), another tab's until PRESS_MS after it.
// - a link this browser handed on for another to sign and send (noteLink),
//   until it lands or is over.
// [{ nonce (null when not noted), kind ("sent", "held", "kept", "linked"
// or "flow"), what, until, token? (this tab's press), press? (another
// tab's), txId? (a kept request's or a link's) }]
export function heldIn(S, space, shared, now) {
  const out = pendingSent(S, now).filter(([, r]) => r.space === space).map(([, r]) => ({ nonce: big(r.nonce), kind: "sent", until: Number(r.until) }));
  for (const h of held(S, now)) if (h.space === space) out.push({ nonce: h.nonce, kind: "held", what: h.kind, until: h.until });
  const noted = notedIds(S);
  const net = S && S.chain && S.chain.network_id;
  for (const r of keptRequests(now)) {
    const signed = Array.isArray(r.sigs) && r.sigs.length > 0;
    const hd = signed && Number(r.until) > now && !noted.has(lc(r.txId)) ? headerOfBytes(r.unsigned) : null;
    if (!hd || !net || !same(hd.networkId, net) || spaceOfHeader(hd, shared) !== space) continue;
    const until = Math.min(Number(r.until), Number(hd.expiresAt));
    if (Number(hd.notBefore) > now + 60_000 || !(until > now)) continue;
    out.push({ nonce: BigInt(hd.nonce), kind: "kept", what: r.what, until, txId: lc(r.txId) });
  }
  for (const [id, r] of Object.entries(readStore(S).entries)) if (r && r.kind === "linked" && r.space === space && !landed(S, id) && !noted.has(lc(id))) out.push({ nonce: big(r.nonce), kind: "linked", what: r.what || null, until: Number(r.until), txId: lc(id) });
  for (const [n, x] of Object.entries(((S && S.numbersHeld) || {})[space] || {})) if (x && x.F && x.F.req === x.req) out.push({ nonce: BigInt(n), kind: "flow", until: now, token: x.token });
  const tab = tabOf(S);
  for (const r of Object.values(readStore(S).entries)) {
    if (!r || r.kind !== "flow" || r.space !== space || r.tab === tab || !(Number(r.until) > now)) continue;
    out.push({ nonce: big(r.nonce), kind: "flow", until: Number(r.until), press: r.press });
  }
  return out;
}
// A press's id: its time first, so of two presses on one number the
// earlier keeps it.
const pressOf = (token) => token.press || (token.press = `p${Date.now().toString(36).padStart(9, "0")}${Math.random().toString(36).slice(2, 10)}`);
// A press's hold on a number, from its choice until the press returns (a
// screen's sign function, in its finally): in this tab's memory
// (S.numbersHeld[space][nonce] = { token, F, req }) and in the store for
// the other tabs, under the press's own id.
// A NONCE_SKIP's press names what it skips (`hold.skips`: { space,
// newNext }), so another tab sees that line being cancelled (skipsOnWay).
export function holdNumber(S, space, nonce, hold) {
  if (!space) return;
  const H = S.numbersHeld || (S.numbersHeld = {});
  (H[space] || (H[space] = {}))[String(nonce)] = hold;
  const press = pressOf(hold.token), now = nowOf(S);
  const sk = hold.skips && typeof hold.skips.space === "string" ? { space: hold.skips.space, newNext: String(hold.skips.newNext) } : null;
  update(S, (v) => { v.entries[`flow:${press}:${space}:${nonce}`] = { kind: "flow", space, nonce: String(nonce), press, tab: tabOf(S), at: now, until: now + PRESS_MS, ...(sk ? { skips: sk } : {}) }; });
}
// A request this browser handed on as a link for another to sign and send
// (a recovery's link to a contact): it holds its number, in its namespace,
// from the link until it lands or is over (as a sent change), or until it
// is dropped here (cancelled). `rec`: { space, nonce, until (ms), what (who it went
// to, in words) }.
export function noteLink(S, txId, rec) {
  if (!rec || !rec.space) return;
  update(S, (v) => { v.entries[lc(txId)] = { kind: "linked", space: rec.space, nonce: String(rec.nonce), until: Number(rec.until), what: rec.what || null }; });
}
export function dropLink(S, txId) {
  update(S, (v) => { const r = v.entries[lc(txId)]; if (r && r.kind === "linked") delete v.entries[lc(txId)]; });
}
export function freeNumbers(S, token) {
  for (const sp of Object.values((S && S.numbersHeld) || {})) for (const [n, x] of Object.entries(sp)) if (x.token === token) delete sp[n];
  if (!token || !token.press) return;
  update(S, (v) => { for (const [id, r] of Object.entries(v.entries)) if (r && r.kind === "flow" && r.press === token.press) delete v.entries[id]; });
}

// ---------------------------------------------------------------- the words a change waits with
const at = (ms) => whenHere(Math.floor(ms / 1000));
export const IN_THE_WAY = "Another change from this wallet is still waiting for a block, so a second change now wouldn't go through. Sign this one once it's in.";
export const FLOW_WAIT = "Another change from this wallet is waiting for its signature in this window. Sign or cancel it first: a second change now wouldn't go through.";
export const FLOW_TAB = "Another change from this wallet is waiting for its signature in another tab. Sign or cancel it there first: a second change now wouldn't go through.";
export const TAB_RACE = "Another tab is drafting a change. Try again in a moment.";
// The changes that guard an identity: another of its wallets can sign
// them, in a namespace of its own.
const SAFETY_OPS = ["POLICY_CANCEL", "RECOVERY_START", "IDENTITY_REMOVE"];
const keptWait = (r, spec = {}) => tr`${r.what ? `A signing request in this browser hasn't gone through yet: ${String(r.what).replace(/\.?$/, ".")}` : "A signing request in this browser hasn't gone through yet."} A second change now wouldn't go through. Sign this one once that request is in a block, or after ${whenHere(sec(r.until))} if it never is${spec.principal && !spec.shared && SAFETY_OPS.includes(spec.op) ? ", or sign it with another wallet of this identity" : ""}.`;
const heldWait = (h) => tr`Finish or cancel your waiting ${h.what === "merge" ? "merge" : "wallet join"} first; a second change now wouldn't go through. If you do neither, it lapses after ${at(h.until)}.`;
const linkWait = (e) => tr`Your request${e.what ? ` to ${e.what}` : ""} is still waiting. Cancel it, or wait until it lapses after ${at(e.until)}.`;
export const waitFor = (e, spec) => (e.kind === "kept" ? keptWait(e, spec) : e.kind === "held" ? heldWait(e) : e.kind === "linked" ? linkWait(e) : e.kind === "flow" ? (e.press ? FLOW_TAB : FLOW_WAIT) : IN_THE_WAY);
// A wait as the policy answers it: its words, and the request this browser
// keeps that it waits for, when that is the cause (so the screen can offer
// to finish signing it or discard it).
const waitOn = (e, spec) => ({ wait: waitFor(e, spec), ...(e.kind === "kept" && e.txId ? { request: e.txId } : {}) });
// A screen's wait: its words (`msg`, the screen's own form of `r.wait`),
// with the request it waits for noted on the flow `F` (F.waitReq), or none.
export function waitNote(F, r, msg = r.wait) {
  F.waitReq = r && r.request ? { id: r.request, msg } : null;
  return msg;
}

// The changes that keep a wallet or an identity safe: a lock, a stop of a
// waiting change or of a recovery, a recovery's start, and the end of an
// Auto-approve. They never wait for a change held here unsent while
// another line they take is free (lineFor), and never take its number:
// two versions of one number would both stall, since the chain proposes
// neither.
export const NEVER_WAIT = ["WALLET_LOCK", "POLICY_CANCEL", "RECOVERY_START", "CAPABILITY_REVOKE"];
const neverWaits = (spec) => !!spec && NEVER_WAIT.includes(spec.op);
// The line a change is drafted in, chosen before its draft: its own
// (`spec.nonceLane`, 0 unless said). A change that keeps a wallet or
// identity safe (NEVER_WAIT) whose own line holds a number unsent here (a
// held merge or join, a kept request, a press in any tab), or a change
// sent from here whose number this browser doesn't know, takes the first
// free safety line (8 to 15) its kind takes (wallet-api.js lanesOf), from
// the one after its own, then the ones below it; at a number asked for,
// only its own. It waits only when every line it takes is held:
// { lane } or { wait } (and `request`, as nextNonce's). `token`: this
// press's own holds.
// The line the Wallet tab drafts its links on (a recovery's link to a
// contact: wallet.js, LANE.SAFETY) is never taken as another line, only as
// its own kind's line: those links aren't noted here yet, so a change put
// there could use a link's number and end it unseen. This goes once
// wallet.js notes its links (noteLink).
const LINK_LINES = [LANE.SAFETY];
export function lineFor(S, spec, token = null) {
  const own = Number(spec.nonceLane || 0);
  if (!neverWaits(spec)) return { lane: own };
  const now = nowOf(S);
  const heldOn = (lane) => {
    const space = nonceSpace({ principal: spec.principal, signer: spec.signer, lane, shared: !!spec.shared });
    if (!space) return { wait: IN_THE_WAY };
    const unsent = unsentIn(S, space, !!spec.shared, now, null, token);
    if (unsent.length) return waitOn(unsent[0], spec);
    const blind = pendingSent(S, now).some(([, r]) => r.space === space && big(r.nonce) === null);
    return blind ? { wait: pendingRefusal(S, { principal: spec.principal, signer: spec.signer, lane, shared: !!spec.shared, now }) || IN_THE_WAY } : null;
  };
  const first = heldOn(own);
  if (!first) return { lane: own };
  if (spec.nonce != null) return first;
  // On lines 8 to 15 the whole draft check reads the signing wallet's own
  // rules (wallet-api.js checkedDraft, ctx.walletRules): an identity's or
  // shared wallet's change is checked there as under none (the chain's own
  // check of them holding), and a screen that knows a wallet's gives them
  // (spec.walletRules). A wallet's own change on a screen that doesn't
  // keeps its line: the check would refuse it on another. The chain takes
  // any of these lines (LANES).
  if (!spec.principal && !Object.prototype.hasOwnProperty.call(spec, "walletRules")) return first;
  const others = lanesOf(spec.op).filter((l) => l >= 8 && l !== own && !LINK_LINES.includes(l));
  for (const lane of [...others.filter((l) => l > own), ...others.filter((l) => l < own)]) if (!heldOn(lane)) return { lane };
  return first;
}
// A request this browser keeps whose number a change read in a block here
// has used: it can't go out any more.
export const DEAD_WORDS = "This request can't go through any more: another change used its place.";
export function requestDead(S, r) {
  const hd = r && headerOfBytes(r.unsigned);
  const net = S && S.chain && S.chain.network_id;
  if (!hd || (net && !same(hd.networkId, net))) return false;
  const space = spaceOfHeader(hd), used = space ? usedFloor(S, space) : null;
  return used !== null && BigInt(hd.nonce) <= used;
}

// ---------------------------------------------------------------- one policy
// A hold that is this press's own (`token`): never in its way.
const ownHold = (e, token) => !!token && (e.token === token || (!!e.press && e.press === token.press));
// The changes in namespace `space` that hold a number unsent and can still
// go out, other than this press's own: a held merge or join, a signing
// request this browser keeps, a press at the wallet in any tab. One whose
// number is below `since` (the node's next number, when a draft gave it;
// else past the highest this browser saw used) never can, and stops
// nothing. Latest-ending first.
function unsentIn(S, space, shared, now, since, token) {
  const floor = usedFloor(S, space);
  const low = since !== null && since !== undefined ? big(since) : floor === null ? null : floor + 1n;
  return heldIn(S, space, shared, now).filter((e) => e.kind !== "sent" && !ownHold(e, token) && !(low !== null && e.nonce !== null && e.nonce < low)).sort((a, b) => b.until - a.until);
}
// The numbers a change, or `k` changes in a row, take in the namespace of
// the node's draft `hd`: from its number, raised past every number this
// browser's sent changes there hold (stacked: each goes through after the
// one before), never lowered (a number below the node's is used). While a
// change holds a number there unsent (a held merge or join, a kept request,
// a press at the wallet), nothing more is signed there: it may never go
// out, and anything above it would wait for it until its time runs out.
// One below the node's number can't go out any more, and stops nothing. A
// sent change whose number isn't noted makes it wait with the gate's words.
// (A change that keeps the wallet or identity safe chose a line free of
// these before its draft: lineFor.) `token`: this press's own holds, which
// never count.
// { nonces } (decimal strings) or { wait } (words, and `request` when a
// kept request is the cause).
export function nextNonce(S, spec, hd, k = 1, changed = () => {}, token = null) {
  const now = nowOf(S);
  const n0 = big(hd && hd.nonce);
  const space = spaceOfHeader(hd, !!spec.shared);
  if (n0 === null || !space) return { wait: IN_THE_WAY };
  const unsent = unsentIn(S, space, !!spec.shared, now, n0, token);
  if (unsent.length) return waitOn(unsent[0], spec);
  const sent = heldIn(S, space, !!spec.shared, now).filter((e) => e.kind === "sent" && (e.nonce === null || e.nonce >= n0));
  if (sent.some((e) => e.nonce === null)) return { wait: pendingRefusal(S, { principal: spec.principal, signer: spec.signer, lane: Number(hd.nonceLane) || 0, shared: !!spec.shared, now, changed }) || IN_THE_WAY };
  const taken = new Set(sent.map((e) => e.nonce));
  let n = n0;
  while (taken.has(n)) n += 1n;
  const run = Array.from({ length: Math.max(1, k) }, (_, i) => n + BigInt(i));
  const inRun = sent.find((e) => run.includes(e.nonce));
  if (inRun) return { wait: waitFor(inRun, spec) };
  return { nonces: run.map(String) };
}
// A number asked for, as the draft `hd` carries it: the words a press waits
// with when another change here holds it (another press, any tab, a request
// this browser keeps, a change sent from here, a held merge or join); null
// when nothing but this press (`token`) holds it.
export function heldNumberWait(S, spec, hd, token) {
  const space = spaceOfHeader(hd, !!spec.shared);
  const n = big(hd && hd.nonce);
  const taken = space && n !== null ? heldIn(S, space, !!spec.shared, nowOf(S)).find((e) => e.nonce !== null && e.nonce === n && !ownHold(e, token)) : null;
  return taken ? waitFor(taken, spec) : null;
}
// The choice and its hold made as one across every tab of this browser:
// under the lock every tab shares (navigator.locks) where the browser has
// it; else written, read again, and chosen again when another tab's press
// took one of the numbers (the press with the lower id keeps it), at most
// three times. `hold`: { token, F, req }, as holdNumber's. The same answer
// as nextNonce, or { wait: TAB_RACE } when the tabs kept racing.
export const LOCK_NAME = "validator.nonces";
// `pick` (a choice that holds what it chose) made as one across the tabs.
async function oneAtATime(S, space, hold, pick) {
  const locks = typeof navigator !== "undefined" && navigator && navigator.locks && typeof navigator.locks.request === "function" ? navigator.locks : null;
  if (locks) return locks.request(LOCK_NAME, async () => pick());
  const mine = pressOf(hold.token);
  for (let i = 0; i < 3; i++) {
    const r = pick();
    if (!r.nonces) return r;
    const tab = tabOf(S);
    const clash = Object.values(readStore(S).entries).some((e) => e && e.kind === "flow" && e.space === space && e.tab !== tab && r.nonces.includes(String(e.nonce)) && e.press !== mine && e.press < mine && Number(e.until) > nowOf(S));
    if (!clash) return r;
    freeNumbers(S, hold.token);
  }
  return { wait: TAB_RACE };
}
export async function reserveNumbers(S, spec, hd, k, hold, changed = () => {}) {
  const space = spaceOfHeader(hd, !!spec.shared);
  return oneAtATime(S, space, hold, () => {
    const r = nextNonce(S, spec, hd, k, changed, hold.token);
    if (r.nonces) for (const n of r.nonces) holdNumber(S, space, n, hold);
    return r;
  });
}
// A number already chosen (asked for, or the node's on Send's own route,
// `hd.nonce`): held for this press when nothing else here holds it, as one
// across the tabs; else the words the press waits with: those of the
// change on that very number first, else of one holding a number unsent
// that can still go out (`since`: the node's next number when an earlier
// draft of this press gave it). `sentOk`: a change sent here on it doesn't
// count (Send's own route has checked those itself). { nonces: [n] } or
// { wait } (and `request`, as nextNonce's).
export async function reserveAt(S, spec, hd, hold, { sentOk = false, since = null } = {}) {
  const space = spaceOfHeader(hd, !!spec.shared), n = big(hd && hd.nonce);
  if (!space || n === null) return { wait: IN_THE_WAY };
  return oneAtATime(S, space, hold, () => {
    const now = nowOf(S);
    const taken = heldIn(S, space, !!spec.shared, now).find((e) => e.nonce !== null && e.nonce === n && !(sentOk && e.kind === "sent") && !ownHold(e, hold.token));
    if (taken) return waitOn(taken, spec);
    const unsent = unsentIn(S, space, !!spec.shared, now, since, hold.token);
    if (unsent.length) return waitOn(unsent[0], spec);
    holdNumber(S, space, n.toString(), hold);
    return { nonces: [n.toString()] };
  });
}

// Before a draft, in the namespace it will be drafted in (`spec`: principal,
// signer, nonceLane, shared): a held merge or join of this tab, or a press
// at the wallet in any tab, makes it wait, and nothing is drafted: either
// may never go out, and nothing more is signed there meanwhile. So does a
// change sent from here whose number this browser doesn't know (a record
// from before numbers were kept): the gate's words. Changes sent with
// their number don't: the next stacks after them. A request this browser
// keeps is weighed after the draft, against the node's next number
// (nextNonce): one below it can't go out any more. A change that keeps the
// wallet or identity safe (NEVER_WAIT) has chosen its line before this
// (lineFor), and never waits here. `token`: this press's, which never
// counts. The words, or null.
export function unsentWait(S, spec, token, changed = () => {}) {
  const space = nonceSpace({ principal: spec.principal, signer: spec.signer, lane: Number(spec.nonceLane || 0), shared: !!spec.shared });
  if (!space || neverWaits(spec)) return null;
  const now = nowOf(S);
  const e = unsentIn(S, space, !!spec.shared, now, null, token).find((x) => x.kind !== "kept");
  if (e) return waitFor(e, spec);
  const blind = pendingSent(S, now).some(([, r]) => r.space === space && big(r.nonce) === null);
  return blind ? pendingRefusal(S, { principal: spec.principal, signer: spec.signer, lane: Number(spec.nonceLane || 0), shared: !!spec.shared, now, changed }) : null;
}
// A step that runs once at a time (a merge's Finish): another of the same
// kind (`op`) sent from this namespace and still on its way, in words; null
// when there is none. Other changes stack after it.
export function sameStepWait(S, { op, principal = null, signer = null, lane = 0, shared = false, now = nowOf(S), changed = () => {} } = {}) {
  const space = nonceSpace({ principal, signer, lane, shared });
  if (!space) return null;
  const mine = pendingSent(S, now).filter(([, r]) => r.space === space && r.op === op);
  for (const [id] of mine) askAbout(S, id, now, changed);
  const sent = mine.sort((a, b) => Number(b[1].until) - Number(a[1].until))[0];
  return sent ? tr`Your last change from this wallet is still waiting for a block. Sign this one once it's in, or after ${at(Number(sent[1].until))} if it doesn't land.` : null;
}

// ---------------------------------------------------------------- one at a time (screens not on the whole draft check)
// Why a change in this namespace can't be drafted now, in words; null when
// it can. `now` in ms (the node's clock, as the screens use it); `changed`,
// called when the node's answer about a change in the way comes back.
export function pendingRefusal(S, { principal = null, signer = null, lane = 0, shared = false, now = nowOf(S), changed = () => {} } = {}) {
  const space = nonceSpace({ principal, signer, lane, shared });
  if (!space) return null;
  const h = held(S, now).find((x) => x.space === space);
  if (h) return heldWait({ what: h.kind, until: h.until });
  const mine = pendingSent(S, now).filter(([, r]) => r.space === space);
  for (const [id] of mine) askAbout(S, id, now, changed);
  const sent = mine.sort((a, b) => Number(b[1].until) - Number(a[1].until))[0];
  if (sent) return tr`Your last change from this wallet is still waiting for a block. Sign this one once it's in, or after ${at(Number(sent[1].until))} if it doesn't land.`;
  return null;
}
// The gate for a screen's spec (the proposals' steps): the line its change
// is drafted in, the shared namespace for a shared wallet.
export const changeWait = (S, spec, shared, changed = () => {}) => pendingRefusal(S, { principal: spec.principal, signer: spec.signer, lane: Number(spec.nonceLane || 0), shared: !!shared, now: nowOf(S), changed });
