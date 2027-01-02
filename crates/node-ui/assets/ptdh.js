import { tr } from "./language.js";
// Proxy TDH (P65, proxyTDH: the pTDH row). An identity
// gives part of its TDH to another identity or to a wallet, for a scope
// and until an end date; the holder votes or rates with it, and
// the giver's own weight there falls by the same amount while the proxy
// lives. The chain's words: a grant, its grantor and its grantee. The
// page's: proxy TDH, the giver, and the proxy who holds it.
//
// Four changes, each with its own screen in Identity's change flow
// (identity.js KINDS and formFor, which connect the wallet, show the fee
// and who pays it, check the node's draft before any wallet sees it, sign
// and follow the change):
// - Grant proxy TDH (PTDH_GRANT, `LEND_PATH`);
// - End a proxy, one it gave or one it holds (PTDH_REVOKE,
//   TAKE_BACK_PATH);
// - Change when a proxy ends (PTDH_END_SET, END_PATH);
// - Rate with proxy TDH (PTDH_RATE, `RATE_LENT_PATH`).
// Identity lists the proxy TDH it gave and the proxy TDH it holds (`lentSection`),
// and Transactions lists the four (txEntries), each only while the chain's
// rules run it (GET ops lists it).
//
// Every figure comes from this validator's node: the pTDH reads
// (/api/v1/chain/id/ptdh/...: grants by giver and by holder, a holder's
// summary), the identity routes and the draft. Nothing is looked up
// anywhere else. The pTDH rules hold on every screen: each proxy has an
// end date (at most a year, the chain refuses more), the narrow choices
// come first and "Everything" only with a warning, and every proxy can be
// ended at once, from either side.

import { h, icon, btn, dayDate, whenHere, opsOpen } from "./lib.js";
import { displayHandle, addressWord, isAddress, TX_TYPES } from "./chain.js";
import { noteTx, SENT_GONE_MS, OVER_MS } from "./pending.js";

// ---------------------------------------------------------------- paths
export const LEND_PATH = "/identity/tdh/proxy";
export const TAKE_BACK_PATH = "/identity/tdh/take-back";
export const END_PATH = "/identity/tdh/end";
export const RATE_LENT_PATH = "/identity/tdh/rate";
export const PTDH_PATHS = [LEND_PATH, TAKE_BACK_PATH, END_PATH, RATE_LENT_PATH];

// ---------------------------------------------------------------- the chain's numbers
// The pTDH row's entry (chain-tx ptdh.rs ENTRY) and rule R2
// (ptdh::MAX_END_DAYS): no route gives them yet, so the page holds the
// row's values; the chain refuses anything past them in any case.
// A proxy ends at most this many days after the chain's TDH day.
export const MAX_END_DAYS = 366;
// The end a new proxy gets unless the giver picks another.
export const DEFAULT_DAYS = 30;
// The quick choices of Until, in days.
export const QUICK_DAYS = [7, 30, 90];
// maxGranteesPerTx (0x0680), maxRevokesPerTx (0x0684), maxScopeItems (0x0682).
export const MAX_GRANTEES = 20;
// A wallet recipient costs more than an identity (255,880 RU against
// 235,630 for a proxy of votes in one wave, P65 12): 18 wallets fit under
// maxTxWork's floor of 5,870,000, 20 of them don't. So one send names at
// most 18 recipients once any of them is a wallet.
export const MAX_GRANTEES_WITH_WALLETS = 18;
// From rule version 12 a proxy can need more than one signature (an
// identity's money rule; a wallet's own rules, as POLICY), and every
// signature leaves room for fewer recipients under maxTxWork. Proxy TDH for
// many then goes out as several sends, each sized by its own signers.
// `LEND_ROOM[set][a]`: the most wallet recipients that fit one send beside a
// identity recipients (-1: a identities don't fit), a + b at most
// maxGranteesPerTx. Made with ptdh_grant_sizing.py's bound() (SHA-256
// 388b64b42457b90289bc2c0f65022c36816fa9a52881b001c360d07670403b22; step
// 9's bound plus the state bytes a new proxy's handler writes, which a draft
// doesn't count) at maxTxWork 5,870,000, the floor every rule set with the
// pTDH row keeps (chain-tx rules.rs PTDH_MIN_MAX_TX_WORK), not today's
// 6,000,000: the page reads no maxTxWork, so the floor keeps every send
// valid under any such rule set, as MAX_GRANTEES_WITH_WALLETS's 18 does;
// and stateRuPerByte at its cap, 51. So it bounds every rule set with
// stateRuPerByte at most 51 and maxTxWork at least 5,870,000, which rule
// version 11's cap on stateRuPerByte guarantees:
// - plain: one signature (keyType 1), the identity's policy record read,
//   no wallet rules, no sponsor: 20 identities, or 18 wallets. It holds
//   only because this page signs keyType 1 with fee mode 3 and refuses a
//   draft with any sponsor (identity.js checkIdentityDraft, "its fee is
//   paid by someone else"): under a sponsor at 51, 20 identities take up
//   to 5,941,855 (mode 2), past the floor, so the row moves if sponsored
//   fees ever reach this page;
// - 0 to 15: that many co-signers, every entry a passkey, the identity's
//   and the wallet's policy records read, the costlier sponsor (the
//   sizing's most cautious column): 19 identities or 17 wallets with none,
//   10 identities or 9 wallets with 15 (16 entries).
export const LEND_RULES_FROM = 12;
export const LEND_ROOM = {
  plain: [18, 17, 16, 15, 14, 13, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 0],
  0: [17, 16, 15, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 3, 2, 1, 0, -1],
  1: [17, 16, 15, 14, 13, 12, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, -1],
  2: [16, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 5, 4, 3, 2, 1, 0, -1, -1],
  3: [16, 15, 14, 13, 12, 11, 10, 9, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, -1, -1, -1],
  4: [15, 14, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 2, 1, 0, -1, -1, -1],
  5: [15, 14, 13, 12, 11, 10, 9, 8, 7, 7, 6, 5, 4, 3, 2, 1, 0, -1, -1, -1, -1],
  6: [14, 13, 12, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, -1, -1, -1, -1],
  7: [14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1],
  8: [13, 12, 11, 10, 9, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1, -1],
  9: [13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 2, 1, 0, -1, -1, -1, -1, -1, -1],
  10: [12, 11, 10, 9, 8, 7, 7, 6, 5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1, -1, -1],
  11: [12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, -1, -1, -1, -1, -1, -1, -1],
  12: [11, 10, 9, 8, 7, 6, 5, 5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1, -1, -1, -1],
  13: [10, 9, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1],
  14: [10, 9, 8, 7, 6, 5, 4, 3, 2, 2, 1, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1],
  15: [9, 8, 7, 7, 6, 5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
};
// This proxy's signers as the page knows them (identity.js `lendSigners`:
// { ruleVersion, cosigners, ownRules }): the row of `LEND_ROOM`, or null
// before rule version 12 (today's limits), or undefined while something
// is still read (the rule version itself, the identity's rules, the
// wallet's own rules).
export function lendSetOf(s) {
  if (!s || s.ruleVersion === undefined || s.ruleVersion === null) return undefined;
  if (s.ownRules === undefined) return undefined;
  if (Number(s.ruleVersion) < LEND_RULES_FROM) return null;
  if (s.cosigners === undefined) return undefined;
  const k = Math.min(15, Math.max(0, Number(s.cosigners) || 0));
  return k === 0 && !s.ownRules ? "plain" : k;
}
// Whether a identity and b wallet recipients fit one send of signers
// `set` (`lendSetOf`); before 12, 20, or 18 once a wallet is among them.
export function lendFits(a, b, set) {
  if (set == null) return a + b <= (b ? MAX_GRANTEES_WITH_WALLETS : MAX_GRANTEES);
  const row = LEND_ROOM[set] || LEND_ROOM[15];
  return a + b <= MAX_GRANTEES && a < row.length && row[a] >= b;
}
// The sends of proxy TDH to recipients of `kinds` ("i" an identity, "w" a
// wallet), in the person's own order: each send takes the next names while
// they fit. The sends, each a list of indexes into `kinds`.
export function sendsOf(kinds, set) {
  const out = [];
  let cur = [], a = 0, b = 0;
  kinds.forEach((k, i) => {
    const w = k === "w";
    if (cur.length && !lendFits(a + (w ? 0 : 1), b + (w ? 1 : 0), set)) { out.push(cur); cur = []; a = 0; b = 0; }
    cur.push(i);
    if (w) b += 1; else a += 1;
  });
  if (cur.length) out.push(cur);
  return out;
}
// Why proxy TDH goes out as several sends, in words, after "because": what
// makes the sends more than the names alone would, the signers first,
// then the wallets; else the names themselves (maxGranteesPerTx).
export function splitReason(s, set, kinds) {
  const k = s && Number(s.cosigners) > 0 ? Number(s.cosigners) : 0;
  const count = (ks, st) => sendsOf(ks, st).length;
  const plainSet = set == null ? null : "plain";
  const asIds = kinds.map(() => "i");
  const n = count(kinds, set);
  if (set != null && set !== "plain" && n > count(kinds, "plain")) {
    if (k > 0) return tr`your identity's rules need ${k === 1 ? "a second signature" : `${k + 1} signatures`}`;
    if (s && s.ownRules) return "this wallet has its own signing rules";
  }
  if (count(kinds, plainSet) > count(asIds, plainSet)) {
    return set == null ? tr`one send takes at most ${MAX_GRANTEES_WITH_WALLETS} names once a wallet is among them` : "each wallet named takes a little more room";
  }
  return tr`one send takes at most ${MAX_GRANTEES} names`;
}
// Proxy TDH going out in several sends, kept for this identity in this
// browser: { L, the form with the names not yet in any send; sent, the
// names of each send seen in a block; pending, the send on its way, if
// any: { names, raw, txId, until, at, kind } ("sent", "request" when it waits
// for the other signers of the identity's rules, "lost" when its answer
// didn't arrive); back, the names of a send that didn't go through, put
// back in the list }. In localStorage, so closing the tab after a send
// loses no names; when the browser refuses to store it, in this visit's
// memory instead, which keeps them until the page closes.
const LEND_KEY = "validator.identity.lend";
const lendKey = (p) => `${LEND_KEY}.${lc(p)}`;
const LEND_MEM = new Map();
const validLend = (v) => !!(v && typeof v === "object" && v.L && Array.isArray(v.L.who));
export function heldLend(p) {
  if (LEND_MEM.has(lc(p))) return LEND_MEM.get(lc(p));
  let v = null;
  try { v = JSON.parse(window.localStorage.getItem(lendKey(p)) || "null"); } catch (_) { v = null; }
  return validLend(v) ? v : null;
}
export function holdLend(p, rec) {
  try { window.localStorage.setItem(lendKey(p), JSON.stringify(rec)); LEND_MEM.delete(lc(p)); } catch (_) { LEND_MEM.set(lc(p), rec); }
}
export function dropLend(p) {
  LEND_MEM.delete(lc(p));
  try { window.localStorage.removeItem(lendKey(p)); } catch (_) { /* storage off */ }
}
// "Drop the rest": the names not yet in a send go; a send on its way stays
// followed, so a new proxy still waits for it and its names still come back
// if it fails or runs out of time.
export function dropRest(p) {
  const hold = heldLend(p);
  if (hold && hold.pending) holdLend(p, { L: { ...hold.L, who: [] }, sent: hold.sent || [], pending: hold.pending });
  else dropLend(p);
}
// After a send of proxy TDH has gone (identity.js): taken by the node
// ("sent"), its answer lost ("lost"), or held as a signing request for the
// identity's other signers ("request"; rules.js signFirst). Its names are
// sent only once the chain has it in a block (`lendNow`). Until then the next
// send waits: the numbers would let it go at once (pending.js stacks a
// change on the next number), but this send's names come back to the list
// if it fails or runs out of time, and only one send at a time keeps that
// clean, never two sends' names in doubt at once.
export function lendSent(next, tx) {
  if (next && next.p && next.done) { dropLend(next.p); return; }
  if (!next || !next.p || !tx || !tx.txId) return;
  holdLend(next.p, { L: next.L, sent: next.sent || [], pending: { ...next.batch, txId: lc(tx.txId), until: Number(tx.until) || 0, at: Number(tx.at) || 0, kind: tx.kind || "sent" } });
}
// The send on its way, in words (`lendForm`, `lentSection`).
export function onWayWords(hold) {
  const pd = hold.pending, n = (hold.sent || []).length + 1;
  // the node let it go, but a peer may still hold it (`lendNow` `gone`)
  if (hold.gone) return tr`The node no longer has send ${n}, to ${listWords(pd.names || [])}, but it can still arrive until ${whenHere(Math.floor(Number(pd.until) / 1000))}. Its names stay here until then.`;
  return tr`Send ${n}, to ${listWords(pd.names || [])}, ${pd.kind === "request" ? "is waiting for the other signatures your identity's rules need" : pd.kind === "lost" ? "was sent, not confirmed yet" : "is on its way"}.`;
}
// The hold as the chain has it now (S.idv.tx, GET tx; ptdhReads asks): the
// send on its way in a block (or final) counts as sent; one that failed
// there, or whose time ran out, as an answer taken OVER_MS or more after
// it still shows with no block (pending.js's rule for every change sent
// from here: a block made in its last seconds reaches the node a little
// later), puts its names back first in the
// list; the hold ends once nothing is left to send. One the node no longer
// has two minutes after it was sent (`gone`, as pending.js's SENT_GONE_MS)
// can still arrive from a peer's pool until its time runs out, so its names
// stay held and the next send waits (a signing request is not at the node
// until its last signer sends it, so it is never gone). Null when there is
// none.
export function lendNow(S, p, now) {
  const hold = heldLend(p);
  if (!hold || !hold.pending) return hold;
  const I = (S && S.idv) || {}, k = lc(hold.pending.txId);
  const t = I.tx ? I.tx[k] : undefined, seenAt = I.txAt ? I.txAt[k] : undefined;
  const inBlock = !!(t && typeof t === "object" && t.status !== "failed" && (t.height != null || t.status === "in_block" || t.status === "final"));
  const failed = !!(t && typeof t === "object" && t.status === "failed");
  const until = Number(hold.pending.until);
  const over = !inBlock && !failed && until > 0 && Number(now) >= until && Number.isFinite(seenAt) && seenAt >= until + OVER_MS;
  if (!inBlock && !failed && !over) {
    const gone = hold.pending.kind !== "request" && t === null && Number.isFinite(seenAt) && seenAt >= Number(hold.pending.at || 0) + SENT_GONE_MS;
    return gone ? { ...hold, gone: true } : hold;
  }
  const left = hold.L.who.filter((x) => String(x || "").trim());
  if (inBlock && !left.length) { dropLend(p); return null; }
  const next = inBlock ? { L: hold.L, sent: [...(hold.sent || []), { names: hold.pending.names || [] }] }
    : { L: { ...hold.L, who: [...(hold.pending.raw || []), ...left] }, sent: hold.sent || [], back: { names: hold.pending.names || [], raw: hold.pending.raw || [], txId: k, why: failed ? "failed" : "over" } };
  holdLend(p, next);
  return next;
}
export const MAX_REVOKES = 16;
export const MAX_SCOPE_ITEMS = 8;
// maxGrantsPerGrantor (0x0681) and maxNarrowScopes (0x0683).
export const MAX_GRANTS = 4096;
export const MAX_NARROW = 64;
// minGrantAmount (0x0685) and the largest amount a proxy can carry (uint64).
export const MIN_AMOUNT = 1n;
export const MAX_AMOUNT = (1n << 64n) - 1n;
// A new proxy's end is at least two TDH days ahead (0x280C, a whole day to
// start); a new end date at least one. The page asks one day more than the
// chain, so a TDH day that turns while you sign never makes the
// chain refuse it (and keep its fee).
export const LEND_LEAST_DAYS = 3;
export const END_LEAST_DAYS = 2;

// GrantScope's flags (P65 2) and a grantee's kinds (P65 10).
export const FLAG = { UNLIMITED: 1, NIC: 2, REP: 4, DECISIONS: 8, WAVE_REP: 16 };
export const GRANTEE = { IDENTITY: 1, WALLET: 2 };

// The operation whose listing in GET ops says the chain's rules run the
// pTDH row's changes: lib.js opsOpen(S, PTDH_OP).
export const PTDH_OP = "PTDH_GRANT";

// ---------------------------------------------------------------- what the wallet signs
// Each change's EIP-712 primary type and body fields, as chain-tx's schema
// table defines them (P65 10, "Signing"): chain.js's TX_TYPES, the one
// table, with the struct types a body names as `types`: identity.js
// checks a draft against them before any wallet sees it.
const opOf = (k) => ({ ...TX_TYPES[k], ...(TX_TYPES[k].structs ? { types: TX_TYPES[k].structs } : {}) });
export const PTDH_OPS = { PTDH_GRANT: opOf("PTDH_GRANT"), PTDH_REVOKE: opOf("PTDH_REVOKE"), PTDH_END_SET: opOf("PTDH_END_SET"), PTDH_RATE: opOf("PTDH_RATE") };

// ---------------------------------------------------------------- small helpers
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const big = (x) => { try { return x == null || x === "" ? null : BigInt(String(x)); } catch (_) { return null; } };
const ZERO32 = "0x" + "0".repeat(64);
const isId = (x) => /^0x[0-9a-fA-F]{64}$/.test(String(x || ""));
const shortOf = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || ""));
// A TDH figure with its thousands: 350,000.
export function tdhText(x) {
  const v = big(x);
  if (v === null) return "–";
  const neg = v < 0n, t = (neg ? -v : v).toString();
  return (neg ? "−" : "") + t.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
// "a, b and c"
export const listWords = (xs) => (xs.length < 2 ? xs.join("") : tr`${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);
// Groups that may hold an "and" of their own: "a, b, and c", or "a, and b",
// so the last join reads as the one between groups.
export const joinGroups = (xs) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")}, and ${xs[xs.length - 1]}`);

// An amount of TDH as typed: a whole number, thousands commas allowed, at
// least 1, at most a uint64. { value } (a BigInt) or { problem }.
export function parseTdh(text) {
  const t = String(text == null ? "" : text).trim();
  if (!t) return { problem: tr("Enter an amount.") };
  if (!/^(\d+|\d{1,3}(,\d{3})+)$/.test(t)) return { problem: tr("A whole number of TDH, such as 5,000.") };
  const v = BigInt(t.replace(/,/g, ""));
  if (v < MIN_AMOUNT) return { problem: tr("At least 1 TDH.") };
  if (v > MAX_AMOUNT) return { problem: tr("That's more than any identity's TDH.") };
  return { value: v };
}

// ---------------------------------------------------------------- days
// TDH days are UTC day numbers (day 0 is 1 Jan 1970), as dayDate reads
// them. N, the chain's TDH day in force, comes from the identity's level
// (GET identities/{p}: level.tdhDay).
export const dayText = (d) => dayDate(Number(d), true);
// A day number as a date input writes it, yyyy-mm-dd, and back.
export function dateOfDay(d) {
  const t = new Date(Number(d) * 86_400_000);
  return Number.isFinite(t.getTime()) ? t.toISOString().slice(0, 10) : "";
}
export function dayOfDate(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(s))) return null;
  const ms = Date.parse(`${s}T00:00:00Z`);
  return Number.isFinite(ms) ? Math.floor(ms / 86_400_000) : null;
}
// The end days a change may set on day `n`: a new proxy's (`lend`) or a
// new end date's, { least, most }. A grantee's new date only shortens the
// proxy: at most a day before its end now (`before`).
export function endRange(n, lend, before = null) {
  const least = n + (lend ? LEND_LEAST_DAYS : END_LEAST_DAYS);
  let most = n + MAX_END_DAYS;
  if (before != null && before - 1 < most) most = before - 1;
  return { least, most };
}
// Until, as chosen: { days } for a quick choice (from day n), else the
// date typed. { day } or { problem } (null: nothing chosen yet).
export function endOf(choice, n, range) {
  if (!Number.isInteger(n)) return { problem: tr("This validator didn't say the chain's TDH day, so no end date can be checked. Try again in a moment.") };
  if (choice && choice.days) {
    const day = n + choice.days;
    return day > range.most ? { problem: tr`At most ${dayText(range.most)}.` } : { day };
  }
  if (!choice || !choice.date) return null;
  const day = dayOfDate(choice.date);
  if (day === null) return { problem: tr("Pick a date.") };
  if (day < range.least) return { problem: tr`Pick ${dayText(range.least)} or later.` };
  if (day > range.most) return { problem: tr`Pick ${dayText(range.most)} or earlier.` };
  return { day };
}

// ---------------------------------------------------------------- scopes
// What a proxy covers, as the Grant proxy TDH screen chooses it: `kind` one of
// "wave" (votes in one wave's decisions), "decision" (votes in one
// decision), "rep" (REP; `categories` [ids] for named ones, empty for any),
// "nic", "votes" (votes in every wave decision), "waverep" (wave REP in
// one wave, `id`, or any) and "everything" (UNLIMITED). The body's
// GrantScope: each list ascending, as the chain requires (0x010D).
export function scopeBody(c) {
  const s = { flags: 0, categories: [], repWaves: [], waves: [], decisions: [] };
  const ids = (xs) => [...new Set((xs || []).map(lc))].sort();
  switch (c && c.kind) {
    case "wave": s.waves = ids([c.id]); break;
    case "decision": s.decisions = ids([c.id]); break;
    case "rep": if (c.categories && c.categories.length) s.categories = ids(c.categories); else s.flags = FLAG.REP; break;
    case "nic": s.flags = FLAG.NIC; break;
    case "votes": s.flags = FLAG.DECISIONS; break;
    case "waverep": if (c.id) s.repWaves = ids([c.id]); else s.flags = FLAG.WAVE_REP; break;
    case "everything": s.flags = FLAG.UNLIMITED; break;
    default: return null;
  }
  return s;
}
// A body's scope in the routes' form (api_mode/ptdh.rs scope_json), so one
// set of words serves a scope being chosen and one the chain holds.
// `names`: { [categoryId]: name }.
export function scopeView(b, names = {}) {
  const has = (bit) => (Number(b.flags) & bit) !== 0;
  const all = has(FLAG.UNLIMITED);
  return {
    flags: Number(b.flags), unlimited: all, nic: has(FLAG.NIC), repAnyCategory: has(FLAG.REP),
    repCategories: (b.categories || []).map((id) => ({ id: lc(id), name: names[lc(id)] || null })),
    waveRepAnyWave: has(FLAG.WAVE_REP), waveRepWaves: (b.repWaves || []).map(lc), allDecisions: has(FLAG.DECISIONS),
    waves: (b.waves || []).map(lc), decisions: (b.decisions || []).map(lc),
    families: familiesOf(b),
  };
}
// The families a scope counts in (P65 2): REP, NIC, wave REP, decisions.
export function familiesOf(b) {
  const f = Number(b.flags) || 0, all = (f & FLAG.UNLIMITED) !== 0;
  const n = (k) => (b[k] || []).length;
  return {
    rep: all || (f & FLAG.REP) !== 0 || n("categories") > 0,
    nic: all || (f & FLAG.NIC) !== 0,
    waveRep: all || (f & FLAG.WAVE_REP) !== 0 || n("repWaves") > 0,
    decisions: all || (f & FLAG.DECISIONS) !== 0 || n("waves") > 0 || n("decisions") > 0,
  };
}

// A wave or a decision in words: its number where the node gave one
// ("wave 12"), else its ID's first and last digits. `names`: { [id]: { kind,
// number } } as the node answered for it (waveName/decisionName). Its label
// is the same without the kind, for a group that says the kind once.
const objectLabel = (id, names = {}) => {
  const n = names[lc(id)];
  return n && n.number != null ? String(n.number) : shortOf(id);
};
const objectWords = (kind, id, names = {}) => `${kind} ${objectLabel(id, names)}`;
// Categories in words: their names, and how many more have no name here.
const categoryWords = (cats) => {
  const named = cats.map((c) => c.name).filter(Boolean), more = cats.length - named.length;
  if (cats.length === 1) return named[0] || "a category";
  if (!named.length) return tr`${more} categories`;
  return listWords(more ? [...named, more === 1 ? "one more category" : `${more} more categories`] : named);
};
// What a scope covers, as groups: "votes in wave 12's decisions", "REP in
// Art", "NIC". A group of two or more says its kind once: "votes in the
// decisions of waves 12 and 14", "votes in decisions 5 and 7", "REP in Art
// and one more category", "wave REP in waves 12 and 14". scopeWords joins
// two or more groups with joinGroups: "votes in wave 12's decisions, and
// NIC". Everything is one phrase of its own, the same in records.
export const EVERYTHING_WORDS = "all votes and ratings";
export function scopeParts(sc, names = {}) {
  if (!sc) return [];
  if (sc.unlimited) return [EVERYTHING_WORDS];
  const out = [];
  const labels = (ids) => listWords(ids.map((x) => objectLabel(x, names)));
  if (sc.allDecisions) out.push("votes in every wave decision");
  const waves = sc.waves || [];
  if (waves.length) out.push(waves.length === 1 ? tr`votes in ${objectWords("wave", waves[0], names)}'s decisions` : tr`votes in the decisions of waves ${labels(waves)}`);
  const decs = sc.decisions || [];
  if (decs.length) out.push(decs.length === 1 ? tr`votes in ${objectWords("decision", decs[0], names)}` : tr`votes in decisions ${labels(decs)}`);
  if (sc.repAnyCategory) out.push(tr("REP in any category"));
  const cats = sc.repCategories || [];
  if (cats.length) out.push(`REP in ${categoryWords(cats)}`);
  if (sc.nic) out.push("NIC");
  if (sc.waveRepAnyWave) out.push("wave REP in any wave");
  const rw = sc.waveRepWaves || [];
  if (rw.length) out.push(rw.length === 1 ? tr`wave REP in ${objectWords("wave", rw[0], names)}` : tr`wave REP in waves ${labels(rw)}`);
  return out;
}
export const scopeWords = (sc, names) => joinGroups(scopeParts(sc, names));
// What the holder can do with it: "vote", "give REP", "vote
// and give REP and NIC".
export function verbsOf(fam) {
  const rate = [fam.rep ? "REP" : null, fam.nic ? "NIC" : null, fam.waveRep ? "wave REP" : null].filter(Boolean);
  const give = rate.length ? `give ${listWords(rate)}` : null;
  return [fam.decisions ? "vote" : null, give].filter(Boolean).join(" and ");
}

// ---------------------------------------------------------------- how much can be given
// The most TDH a new proxy of scope `b` can carry, per grantee times their
// number (`count`), by P65 4's caps, over what the page reads:
// - `cap`: the identity's TDH (its level's tdh, cap(g));
// - `holder`: GET ptdh/holders/{p}'s summary (what it gives in all);
// - `spent`: { rep, nic, waveRep }, what it gives in all now, as its
//   ratings sum (null where unread: that family's room is unknown);
// - `lent`: GET ptdh/grants/by-grantor/{p}'s grants, every page (null
//   when unread: the narrow totals then take the chain's decisionPeak).
// Returns { most (a BigInt, for all grantees together; null when a
// family's figure is unknown), by: { rep, nic, waveRep, decisions }, why }.
// The decision side counts every key as alive (the chain counts a closed
// wave's or an ended decision's as 0), so the page's figure is never above
// the chain's; it can be below it, in which case the page says less can
// be given than the chain would take.
export function lendRoom(b, o) {
  const fam = familiesOf(b);
  const cap = big(o.cap);
  const g = (o.holder && o.holder.gave) || {};
  const used = g.used || {};
  const n = (x) => big(x) || 0n;
  const by = {};
  const left = (spent, usedM, out) => (cap === null || spent == null ? null : cap - (BigInt(spent) - n(usedM)) - n(out));
  if (fam.rep) by.rep = left(o.spent && o.spent.rep, used.rep, g.rep);
  if (fam.nic) by.nic = left(o.spent && o.spent.nic, used.nic, g.nic);
  if (fam.waveRep) by.waveRep = left(o.spent && o.spent.waveRep, used.waveRep, g.waveRep);
  if (fam.decisions) {
    const wide = n(g.unlimited) + n(g.unlimitedHeld) + n(g.allDecisions) + n(g.allDecisionsHeld);
    by.decisions = cap === null ? null : cap - wide - narrowOf(b, o.lent, n(g.decisionPeak));
  }
  const vals = Object.values(by);
  const most = vals.some((v) => v === null) ? null : vals.reduce((m, v) => (m === null || v < m ? v : m), null);
  return { most: most === null ? null : most < 0n ? 0n : most, by, fam };
}
// narrow(d) of P65 4 for scope `b`'s decision keys, the largest over them,
// from the proxies the identity gave (live and held amounts): for every
// decision or the UNLIMITED scope, the largest narrow total; for a wave,
// its key plus the largest decision key; for a decision, the largest wave
// key plus its own (which wave a decision key is in isn't in a grant's
// JSON, so any wave key may be its wave). An upper bound throughout, and
// never above the chain's own bound, decisionPeak, for the wide scopes.
export function narrowOf(b, lent, peak) {
  if (!Array.isArray(lent)) return peak;
  const W = new Map(), D = new Map();
  const add = (m, k, v) => m.set(k, (m.get(k) || 0n) + v);
  for (const gr of lent) {
    const sc = gr.scope || {};
    if (sc.unlimited || sc.allDecisions || gr.votesEnded) continue;
    const v = (big(gr.amount) || 0n) + (big(gr.held) || 0n);
    if (v === 0n) continue;
    for (const w of sc.waves || []) add(W, lc(w), v);
    for (const d of sc.decisions || []) add(D, lc(d), v);
  }
  const maxOf = (m) => [...m.values()].reduce((a, x) => (x > a ? x : a), 0n);
  const fam = familiesOf(b);
  if (!fam.decisions) return 0n;
  const wide = (Number(b.flags) & (FLAG.UNLIMITED | FLAG.DECISIONS)) !== 0;
  if (wide) { const x = maxOf(W) + maxOf(D); return x < peak ? x : peak; }
  let most = 0n;
  for (const w of b.waves || []) { const x = (W.get(lc(w)) || 0n) + maxOf(D); if (x > most) most = x; }
  for (const d of b.decisions || []) { const x = maxOf(W) + (D.get(lc(d)) || 0n); if (x > most) most = x; }
  return most;
}

// ---------------------------------------------------------------- what a proxy does
// The Grant proxy TDH screen's sentences, once its input is valid: who can do what
// with how much, until when, and what it changes for the giver. `o`: {
// names ([words of each grantee]), amount (BigInt, each), scope (scopeView),
// end (day), objects (names of waves and decisions), each (a BigInt per
// grantee, when their amounts differ: a signing request's, cosign.js) }.
export function lendSentences(o) {
  const fam = o.scope.families;
  const many = o.names.length > 1;
  const who = many ? `Each of these ${o.names.length}` : o.names[0];
  const total = tdhText(o.each ? o.each.reduce((s, x) => s + x, 0n) : o.amount * BigInt(o.names.length));
  const out = [o.each && many
    ? `${who} can use up to the amount beside their name above, of your TDH, for ${scopeWords(o.scope, o.objects)}, until ${dayText(o.end)}.`
    : `${who} can use up to ${tdhText(o.amount)} of your TDH for ${scopeWords(o.scope, o.objects)}, until ${dayText(o.end)}.`];
  // P65 7: the giver's `out` is live at once; the holder votes
  // with it from the next daily TDH update, which also cuts votes cast above it
  if (fam.decisions) out.push(tr`They can vote with it after the next daily TDH update. Your own votes there count ${total} less from now. Votes you already cast above that are cut at that update.`);
  const rate = [fam.rep ? "REP" : null, fam.nic ? "NIC" : null, fam.waveRep ? "wave REP" : null].filter(Boolean);
  if (rate.length) out.push(tr`They can rate with it at once, and the ${listWords(rate)} you can give yourself ${rate.length > 1 ? "drop" : "drops"} by ${total}.`);
  out.push(tr("You can end it at any time. Ratings given with it stay, as yours."));
  return out;
}

// ---------------------------------------------------------------- proxies the chain holds
// A proxy's state in words, for its row, as the giver (`lender`) or the
// holder sees it.
export function statusWords(gr, lender) {
  if (gr.status === "pending") return tr("Starts after the next daily TDH update");
  if (gr.status === "ended") return lender && gr.scope && gr.scope.families && gr.scope.families.decisions && !gr.votesEnded ? tr("Ended. Your votes count again after the next daily TDH update.") : tr("Ended");
  return tr("Active");
}
// The holder, or the giver, as the node names them. `nameOf`:
// (principalId) => handle or null.
export function partyWords(p, nameOf = () => null) {
  if (!p) return "someone";
  if (p.kind === "wallet") return `wallet ${shortOf(p.wallet)}`;
  const hd = nameOf(p.principalId);
  return hd || `identity ${shortOf(p.principalId)}`;
}
export const lenderWords = (gr, nameOf) => partyWords({ kind: "identity", principalId: gr.grantor }, nameOf);
// Whether a proxy can still be ended (PTDH_REVOKE: not ENDED, 0x2807)
// or given a new end date (PTDH_END_SET: not ENDED, end day still ahead, 0x2805).
export const liveLoan = (gr) => gr && (gr.status === "pending" || gr.status === "active");
export const movable = (gr, n) => liveLoan(gr) && Number.isInteger(n) && Number(gr.endDay) > n;
// Whether proxy TDH you hold can rate: a budget family, before its last day
// (PTDH_RATE's 0x2805 refuses from endDay; a day's margin more, as Grant proxy TDH and
// Change end date leave, so a TDH day that turns while you sign
// never makes the chain refuse it and keep its fee).
export const ratesWith = (gr, n) => liveLoan(gr) && !!gr.scope && (gr.scope.families.rep || gr.scope.families.nic) && Number.isInteger(n) && Number(gr.endDay) > n + 1;
// What is left of a proxy to rate with in a matter ("rep" | "nic"): its
// amount less what ratings through it hold now.
export function leftToRate(gr, matter) {
  const amt = big(gr.amount) || 0n, used = big(gr.used && gr.used[matter]) || 0n;
  return amt > used ? amt - used : 0n;
}

// What this identity can give in its own name under the pTDH row (P65 6,
// "The grantor's own ratings"): RATING_SET's check 5 with what it gives in
// the matter (`out`) and what ratings through its proxies hold there
// (`used`). `o`: { cap (BigInt, its TDH), holder (its summary), matter
// ("rep" | "nic"), spent (BigInt, all it gives in the matter), row (its
// rating of the target there, as the node lists it, or null), `lent` (its
// proxies), maxAbs (maxVoteAbs) }. Returns { most, proxied, out, own,
// trims(v) }: a value of at most `most` either way passes; a rating given
// through a proxy still running may also be trimmed (the same sign and
// smaller, or 0), which keeps it the proxy's and always passes. Null while
// a figure is unknown.
const SPENT_MAX = 1n << 59n;
export function ownRoom(o) {
  const g = o.holder && o.holder.gave;
  if (!g || o.cap == null || o.spent == null) return null;
  const ab = (x) => (x < 0n ? -x : x);
  const sign = (x) => (x < 0n ? -1 : x > 0n ? 1 : 0);
  const used = big(g.used && g.used[o.matter]) || 0n, out = big(g[o.matter]) || 0n;
  const old = o.row ? big(o.row.value) || 0n : 0n;
  const via = o.row && o.row.viaGrant;
  if (via && !Array.isArray(o.lent)) return null;
  // proxied: given through a proxy of this identity that still runs
  const proxied = !!via && o.lent.some((gr) => same(gr.grantId, via) && liveLoan(gr));
  const own = o.spent - used;
  const top = o.cap < SPENT_MAX ? o.cap : SPENT_MAX;
  // a proxied rating replaced gives its size back to the proxy, so it isn't own
  const byOwn = o.cap - out - own + (proxied ? 0n : ab(old));
  const bySpent = top - o.spent + ab(old);
  let most = byOwn < bySpent ? byOwn : bySpent;
  // own' at most own always passes: a fall of one's own rating
  const floor = proxied ? 0n : ab(old);
  if (most < floor) most = floor;
  if (o.maxAbs != null && most > o.maxAbs) most = o.maxAbs;
  return { most, proxied, out, own, trims: (v) => proxied && (v === 0n || (sign(v) === sign(old) && ab(v) < ab(old))) };
}

// PTDH_REVOKE's body: the proxies' ids, ascending, each once (0x010D).
export const revokeBody = (ids) => ({ grantIds: [...new Set(ids.map(lc))].sort() });
// A grantee as the body names it.
export const granteeOf = (t) => (t.kind === "wallet" ? { kind: GRANTEE.WALLET, id: addressWord(lc(t.key)) } : { kind: GRANTEE.IDENTITY, id: lc(t.principalId) });

// ---------------------------------------------------------------- the reads
// The pTDH reads Identity and the four screens need, as app.js refresh
// asks them (`get(name, path, ms, apply, onErr)`), into S.idv.ptdh: the
// identity's summary (`holder`), the proxies it gave (`lent`, every page),
// and the proxies it and each of its wallets hold (`held`, by holder). Only
// while the chain's rules run them.
// Read at the head, as Identity's own reads: a change shows once a block holds it.
const PAGE = (after) => `?limit=500&at=head${after != null ? `&after=${encodeURIComponent(after)}` : ""}`;
const LIST_PAGES = 9; // maxGrantsPerGrantor, 4,096, at 500 a page
export function ptdhReads(S, get, api, fetchJson) {
  const I = S.idv || {};
  if (!opsOpen(S, PTDH_OP) || !I.mine || !I.mine.principalId) return;
  const P = I.ptdh || (I.ptdh = { held: {} });
  const p = lc(I.mine.principalId);
  if (P.for !== p) Object.assign(P, { for: p, holder: undefined, lent: undefined, held: {} });
  get("ptdh:holder", `${api}/ptdh/holders/${p}?at=head`, 15000, (v) => { P.holder = v.data; }, (e) => { if (e && e.status === 404) P.holder = null; });
  const lent = (after) => `${api}/ptdh/grants/by-grantor/${p}${PAGE(after)}`;
  get("ptdh:lent", lent(null), 15000, (v) => pages(v, lent, fetchJson).then((rows) => { P.lent = rows; }), (e) => { if (e && e.status === 404) P.lent = null; });
  // a proxy's send on its way (`lendNow`): a signing request too, which no
  // record of pending.js's gate has
  const hold = heldLend(p);
  const tx = hold && hold.pending ? lc(hold.pending.txId) : null;
  if (tx) get(`ptdh:lendtx:${tx}`, `${api}/tx/${tx}`, 5000, (v) => { noteTx(S, tx, v.data); }, (e) => { if (e && e.status === 404) noteTx(S, tx, null); });
  for (const who of [p, ...(I.mine.wallets || []).map(lc)]) {
    const held = (after) => `${api}/ptdh/grants/by-grantee/${who}${PAGE(after)}`;
    get(`ptdh:held:${who}`, held(null), 30000, (v) => pages(v, held, fetchJson).then((rows) => { P.held[who] = rows; }), (e) => { if (e && e.status === 404) P.held[who] = null; });
  }
}
// A first page and the rest, up to LIST_PAGES pages: the rows, or "?" when
// a later page fails. `rows.more`: the list goes on past what was read (a
// giver's never does; a holder's can), which the screens say.
export async function pages(first, url, fetchJson) {
  const rows = [...(first && Array.isArray(first.data) ? first.data : [])];
  let after = first ? first.next : null;
  for (let i = 1; after != null && i < LIST_PAGES; i++) {
    const r = await fetchJson(url(after)).catch(() => null);
    if (!r || !Array.isArray(r.data)) return "?";
    rows.push(...r.data);
    after = r.next;
  }
  rows.more = after != null;
  return rows;
}
// Whether a side's list goes on past what was read, and the line that says so.
const moreOf = (P, side) => (side === "lent" ? !!(P && P.lent && P.lent.more) : Object.values((P && P.held) || {}).some((x) => !!(x && x.more)));
function moreNote(P, side) {
  if (!moreOf(P, side)) return null;
  const n = side === "lent" ? lentLoans(P).length : heldLoans(P).length;
  return h("p.cap.m0", tr`Only the first ${tdhText(n)} are listed here.`);
}
// The proxies the identity holds, its own and its wallets', each once.
export function heldLoans(P) {
  const seen = new Set(), out = [];
  for (const rows of Object.values((P && P.held) || {})) for (const gr of Array.isArray(rows) ? rows : []) if (!seen.has(lc(gr.grantId))) { seen.add(lc(gr.grantId)); out.push(gr); }
  return out;
}
export const lentLoans = (P) => (P && Array.isArray(P.lent) ? P.lent : []);

// ---------------------------------------------------------------- names, waves and decisions
const upFirst = (t) => (t ? t.charAt(0).toUpperCase() + t.slice(1) : t);
// An identity's handle by its principal, as the node names it; null while
// asked or when it has none. `X`: identity.js's helpers (the screens' C.X).
export const handleOf = (X) => (pid) => {
  if (!isId(pid)) return null;
  const v = X.lookup({ kind: "id", key: lc(pid) });
  return v && typeof v === "object" ? displayHandle(v.handle) || null : null;
};
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
// A wave or a decision as the giver names it: its number ("12", "wave
// 12"), its link or legacy ID (a UUID anywhere in what was pasted), or its
// ID. { by, key } or { problem }; null for nothing typed.
export function objectRef(kind, text) {
  const raw = String(text == null ? "" : text).trim();
  if (!raw) return null;
  const num = new RegExp(`^(?:${kind}\\s*)?#?(\\d{1,9})$`, "i").exec(raw);
  if (num) return { by: "number", key: String(Number(num[1])) };
  if (isId(raw)) return { by: "id", key: raw.toLowerCase() };
  const u = UUID.exec(raw);
  if (u) return { by: "legacy", key: u[0].toLowerCase() };
  return { problem: tr`A ${kind}'s number, its link, or its ID (0x and 64 hex digits).` };
}
// Whether this validator answers wave and decision reads: true, false, or
// undefined while asked (a release whose local API doesn't open them).
const objectsOpen = (X) => X.asked("ptdh:objects", () => X.answerOf(`${X.ID_API}/waves/import?at=head`).then((r) => r.status === 200), 600000);
function objectOf(X, kind, ref) {
  const base = `${X.ID_API}/${kind}s`;
  const path = ref.by === "number" ? `${base}/by-number/${ref.key}` : ref.by === "legacy" ? `${base}/by-legacy/${ref.key}` : `${base}/${ref.key}`;
  return X.asked(`ptdh:${kind}:${ref.by}:${ref.key}`, () => X.answerOf(`${path}?at=head`).then((r) => (r.status === 404 ? false : r.status === 200 && r.body ? r.body.data : "?")));
}
// The wave or decision typed, checked as P65 2 checks a scope's items
// (0x2809): a wave that exists, open where it is for votes; a decision that
// exists, counts TDH (creditSource 1) and is neither ended nor archived.
// { id, number, note, ok }.
export function namedObject(X, kind, text, votes) {
  const ref = objectRef(kind, text);
  if (!ref) return { note: null };
  if (ref.problem) return { note: ["bad", ref.problem] };
  const open = objectsOpen(X);
  if (open === undefined) return { note: ["dim", tr("Checking…")] };
  if (open !== true) return { note: ["bad", tr`This validator can't read ${kind}s yet, so it can't check this one. Proxy TDH for one ${kind} opens with an update.`] };
  const v = objectOf(X, kind, ref);
  if (v === undefined) return { note: ["dim", tr("Checking…")] };
  if (v === "?") return { note: ["dim", tr`This validator didn't say which ${kind} that is. Try again in a moment.`] };
  if (!v) return { note: ["bad", ref.by === "number" ? tr`No ${kind} has the number ${ref.key}.` : tr`No ${kind} has that ${ref.by === "legacy" ? "link" : "ID"}.`] };
  const id = lc(kind === "wave" ? v.waveId : v.decisionId);
  const label = `${upFirst(kind)} ${v.number != null ? v.number : shortOf(id)}`;
  if (kind === "wave") {
    if (votes && v.status !== "open") return { note: ["bad", tr`${label} is closed, so no one votes in it now.`] };
    return { id, number: v.number, ok: true, note: ["ok", `${label}, ${v.status === "open" ? "open" : "closed"}.`] };
  }
  if (v.status === "ended" || v.status === "archived") return { note: ["bad", tr`${label} has ${v.status === "ended" ? "ended" : "been archived"}.`] };
  if (!v.config || Number(v.config.creditSource) !== 1) return { note: ["bad", tr`${label} doesn't count votes by TDH, so proxy TDH can't vote in it.`] };
  return { id, number: v.number, ok: true, note: ["ok", `${label}.`] };
}
// What an identity gives in wave REP in all (RaterBudget matter 3's spent),
// from its wave ratings: a BigInt, undefined while asked, "?" when the node
// can't say.
function waveRepSpent(X, p) {
  const open = objectsOpen(X);
  if (open === undefined) return undefined;
  if (open !== true) return "?";
  return X.asked(`ptdh:wrs:${p}`, async () => {
    let spent = 0n, after = "";
    for (let i = 0; i < LIST_PAGES; i++) {
      const r = await X.answerOf(`${X.ID_API}/waves/rep/by-rater/${p}?limit=500&at=head${after ? `&after=${after}` : ""}`);
      if (r.status !== 200 || !r.body || !Array.isArray(r.body.data)) return "?";
      for (const x of r.body.data) { const v = big(x.value); if (v !== null) spent += v < 0n ? -v : v; }
      if (!r.body.next) return spent;
      after = String(r.body.next);
    }
    return "?";
  }, 15000);
}
const spentIn = (book) => (book === undefined ? undefined : book && book !== "?" && typeof book === "object" ? book.spent : "?");
// The numbers of the waves and decisions proxies name, where this validator
// reads them: { [id]: { number } }, for scopeWords. Empty until it does.
export function objectNames(X, loans) {
  if (objectsOpen(X) !== true) return {};
  const out = {};
  for (const gr of loans || []) {
    const sc = gr.scope || {};
    for (const [kind, ids] of [["wave", [...(sc.waves || []), ...(sc.waveRepWaves || [])]], ["decision", sc.decisions || []]]) {
      for (const id of ids) {
        const v = objectOf(X, kind, { by: "id", key: lc(id) });
        if (v && typeof v === "object" && v.number != null) out[lc(id)] = { number: v.number };
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------- the screens
// Each screen is a form for identity.js's change flow (formFor), built
// from `C`: { S, A, F, f, busy, acct, field, note, X }. `X` holds the
// identity.js helpers used here (identity.js ptdhHelpers): ID_API, short,
// mono, tail4, inIdentity, member, targetOf, lookup (an identity a name
// points at), asked, answerOf, raterBook, categoriesOf, categoryId,
// isCategoryName, CATEGORY_RULE, parseRating, lowerNote, checkCard, tdhCap,
// MAX_VOTE_ABS, MAX_RATINGS. A form returns what identity.js's forms do:
// { fields, ready, blocked, who, payer, what, spec, probe, check }.
const tdhDayOf = (id) => { const d = id && id.level ? Number(id.level.tdhDay) : NaN; return Number.isInteger(d) && d > 0 ? d : null; };
const shutForm = (C, words, who) => ({ fields: h("div.card.sendcard", C.note(["bad", words])), ready: false, blocked: true, who, spec: () => null });
// Why a screen can't be used now: the chain's rules don't run proxy TDH yet.
const closedWhy = (S) => (!opsOpen(S, PTDH_OP) ? tr("Proxy TDH opens with a chain update.") : null);
function controls(C) {
  const { A, busy } = C;
  const input = (obj, key, label, o = {}) => h("span", { class: `inp${o.mono ? " addr" : ""}${o.cls ? ` ${o.cls}` : ""}${busy ? " locked" : ""}` },
    h(`input.v${o.mono ? ".mono" : ""}${o.big ? ".big" : ""}`, { type: o.type || "text", inputmode: o.mode || "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: o.placeholder || "", value: obj[key] || "", min: o.min, max: o.max, disabled: busy, "aria-label": label, oninput: (e) => { obj[key] = e.target.value; A.rerender(); } }),
    o.unit ? h("span.unit", o.unit) : null);
  const chip = (obj, key, value, label, dflt) => {
    const on = (obj[key] || dflt) === value;
    return h("button", { type: "button", class: `idchip${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: busy, onclick: () => { obj[key] = value; A.rerender(); } }, label);
  };
  return { input, chip };
}
// One proxy as a row to pick: who, how much, for what, until when.
function loanRow(C, gr, o) {
  const { busy, A } = C;
  const on = o.picked.has(lc(gr.grantId));
  const full = !on && o.full;
  return h("li", h("button", { type: "button", class: `ptpick${on ? " on" : ""}`, role: o.one ? "radio" : null, "aria-checked": o.one ? (on ? "true" : "false") : null, "aria-pressed": o.one ? null : on ? "true" : "false", disabled: busy || full, onclick: () => { o.toggle(lc(gr.grantId)); A.rerender(); } },
    h("span.ptmark", on ? icon("check", "") : null),
    h("span.ptpm", h("b", o.who(gr)), h("span.sub", tr`${tdhText(gr.amount)} TDH for ${scopeWords(gr.scope, o.objects)}`),
      h("span.sub", tr`Until ${dayText(gr.endDay)}${gr.status === "pending" ? `. ${statusWords(gr)}` : ""}`))));
}
// The proxies of one side as the screens list them, or why they can't.
function loanList(C, rows, side, empty) {
  if (rows === undefined) return { note: ["dim", side === "lent" ? tr("Reading the proxy TDH you granted…") : tr("Reading the proxy TDH you hold…")] };
  if (rows === "?" || rows === null) return { note: ["bad", side === "lent" ? tr("This validator didn't list the proxy TDH you granted. Try again in a moment.") : tr("This validator didn't list the proxy TDH you hold. Try again in a moment.")] };
  return rows.length ? { rows } : { note: ["dim", empty] };
}
// Which side's proxies a screen lists, and the way to the other's.
function sideSwitch(C, st, side, none) {
  const other = side === "lent" ? "held" : "lent";
  return h("div.fl.ptside", h("span.flname", side === "lent" ? tr("Proxy TDH you granted") : tr("Proxy TDH you hold")),
    C.busy ? null : h("button.linkbtn", { type: "button", onclick: () => { Object.assign(st, { side: other, pick: none }); C.A.rerender(); } }, tr`Show ${other === "lent" ? "proxy TDH you granted" : "proxy TDH you hold"}`));
}
const heldRows = (P) => {
  const held = Object.values((P && P.held) || {});
  if (!held.length || held.some((x) => x === undefined)) return undefined;
  if (held.some((x) => x === "?" || x === null)) return "?";
  return heldLoans(P);
};

// ---------------------------------------------------------------- Grant proxy TDH (PTDH_GRANT)
// Whom the giver names: an identity by handle or ID, or a wallet,
// checked as the handler checks a grantee (0x280D, 0x280E). { ok,
// grantee, key, words, note, joined } or { note } (`empty` for nothing).
function recipient(C, id, raw) {
  const { X } = C;
  const t = X.targetOf(raw);
  if (!t) return { empty: true, note: null };
  if (t.problem) return { note: ["bad", t.problem] };
  const self = "You can't grant proxy TDH to your own identity or its wallets.";
  if (t.kind === "wallet" && X.inIdentity(id, t.key)) return { note: ["bad", self] };
  const v = X.lookup(t);
  if (v === undefined) return { note: ["dim", tr("Checking…")] };
  if (v === "?") return { note: ["dim", tr("This validator didn't say whose that is. Try again in a moment.")] };
  if (t.kind === "wallet") {
    if (v && same(v.principalId, id.principalId)) return { note: ["bad", self] };
    const base = { ok: true, grantee: { kind: GRANTEE.WALLET, id: addressWord(t.key) }, key: `w:${t.key}`, words: `wallet ${shortOf(t.key)}`, wallet: t.key, raw: t.raw };
    if (!v) return { ...base, note: ["ok", tr("A wallet with no identity. Only this wallet can use the proxy TDH you grant, and this app shows it only once it joins an identity.")] };
    return { ...base, joined: v, note: ["ok", tr`A wallet of ${displayHandle(v.handle) || `identity ${shortOf(v.principalId)}`}. Only this wallet can use the proxy TDH you grant.`] };
  }
  if (!v) return { note: ["bad", t.kind === "handle" ? tr`No identity has the handle ${displayHandle(t.key)}.` : tr("No identity has that ID.")] };
  if (same(v.principalId, id.principalId)) return { note: ["bad", self] };
  if (v.kind !== "person") return { note: ["bad", tr("That's a shared wallet. Only a person's identity can be granted proxy TDH.")] };
  if (!["active", "held"].includes(v.status)) return { note: ["bad", tr("That identity can't take proxy TDH now.")] };
  const words = displayHandle(v.handle) || `identity ${shortOf(v.principalId)}`;
  return { ok: true, grantee: { kind: GRANTEE.IDENTITY, id: lc(v.principalId) }, key: `i:${lc(v.principalId)}`, words, note: ["ok", [h("b", words), v.level && v.level.level != null ? `, level ${v.level.level}` : "", "."]] };
}

const KINDS_FIRST = [["wave", "Votes in one wave"], ["decision", "Votes in one decision"], ["rep", "REP"], ["nic", "NIC"]];
// Wave REP isn't offered: no screen here rates a wave with proxy TDH yet.
const KINDS_MORE = [["votes", "Votes in every wave"], ["everything", "Everything"]];
// The words of GrantScope.flags, as the wallet shows the number; two or
// more join as scopeWords joins its groups.
export function flagsMeaning(b) {
  const f = Number(b.flags);
  if (f === FLAG.UNLIMITED) return "everything";
  const parts = [f & FLAG.DECISIONS ? "votes in every wave decision" : null, f & FLAG.REP ? "REP in any category" : null, f & FLAG.NIC ? "NIC" : null, f & FLAG.WAVE_REP ? "wave REP in any wave" : null].filter(Boolean);
  return parts.length ? joinGroups(parts) : "only what the lists below name";
}

export function lendForm(C, id) {
  const { S, A, busy, acct, field, note, X } = C;
  const { input, chip } = controls(C);
  // proxy TDH going out in several sends comes back with the names still to
  // send, as the chain has its last send now (`lendNow`); the names of a
  // send that didn't go through come back to the list
  const nowMs = Math.round((typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000);
  const hold = lendNow(S, id.principalId, nowMs);
  const rowsOf = (w) => (w.length ? w : [""]);
  const backOf = hold && hold.back ? hold.back.txId : null;
  if (hold && !C.f.lend) Object.assign(C.f, { lend: { ...hold.L, who: rowsOf([...hold.L.who]) }, lendHeld: true, lendBack: backOf });
  else if (backOf && C.f.lendHeld && C.f.lend && C.f.lendBack !== backOf) {
    C.f.lendBack = backOf;
    C.f.lend.who = rowsOf([...hold.back.raw, ...C.f.lend.who.filter((x) => String(x || "").trim())]);
  }
  // a send on its way keeps any new proxy of this identity waiting until it lands
  const cont = hold && (C.f.lendHeld || hold.pending) ? hold : null;
  const L = C.f.lend || (C.f.lend = { who: [""], until: String(DEFAULT_DAYS), repAny: "one", waveAny: "one" });
  // only a choice the screen offers
  if (L.kind && ![...KINDS_FIRST, ...KINDS_MORE].some(([k]) => k === L.kind)) L.kind = null;
  const p = lc(id.principalId);
  const P = (S.idv && S.idv.ptdh) || {};
  const who = X.member(X.inIdentity(id, acct));
  const n = tdhDayOf(id);
  const cap = X.tdhCap(id);
  // a merging identity gives no new proxies (P65 3, "Merges and closes")
  const shut = closedWhy(S)
    || (id.status === "merging" || id.status === "merged" ? "This identity is joining another, so it can't grant proxy TDH now."
      : cap === null ? "This validator didn't say what TDH your identity has. Try again in a moment."
        : cap === 0n ? "Your identity has no TDH to grant as proxy TDH." : null);
  if (shut) return shutForm(C, shut, who);

  // ---- to whom
  const rows = L.who.map((raw) => recipient(C, id, raw));
  const seen = new Set();
  for (const r of rows) if (r.ok) { if (seen.has(r.key)) Object.assign(r, { ok: false, note: ["bad", tr("Named twice.")] }); else seen.add(r.key); }
  const named = rows.filter((r) => r.ok);
  const namedAt = rows.map((r, i) => (r.ok ? i : -1)).filter((i) => i >= 0);
  // ---- the sends: how many names one send takes is this proxy's signers'
  // (rule version 12: the identity's money rule, the wallet's own rules),
  // else today's limits; the first send takes the first names that fit
  const signers = X.lendSigners ? X.lendSigners(acct) : { ruleVersion: 0, ownRules: false };
  const set = lendSetOf(signers);
  const kinds = named.map((r) => (r.grantee.kind === GRANTEE.WALLET ? "w" : "i"));
  const sends = set === undefined ? null : sendsOf(kinds, set);
  const first = sends && sends.length ? sends[0].map((i) => named[i]) : [];
  const done = cont ? cont.sent || [] : [];
  // the send on its way: the next one waits for it in a block, so its names come back cleanly if it fails or runs out of time (`lendSent`)
  const waiting = cont && cont.pending ? cont.pending : null;
  const at = done.length + (waiting ? 1 : 0) + 1, of = at - 1 + (sends && sends.length ? sends.length : 0);
  const toRow = (raw, i) => {
    const r = rows[i];
    const t = X.targetOf(raw);
    const instead = r.joined && !busy ? h("div.fnote.dim", icon("info", "g"), h("span", h("button.linkbtn", { type: "button", onclick: () => { L.who[i] = displayHandle(r.joined.handle) || r.joined.principalId; A.rerender(); } }, tr`Grant it to ${displayHandle(r.joined.handle) || "its identity"} instead`), ", so any of its wallets can use it.")) : null;
    return h("div.ptwho",
      h("div.ptwhorow", input(L.who, i, i ? `Recipient ${i + 1}` : "To", { mono: !!(t && t.kind && t.kind !== "handle"), placeholder: tr("A handle or a wallet address") }),
        L.who.length > 1 ? h("button.idwact.quiet", { type: "button", "aria-label": tr`Remove ${raw || `recipient ${i + 1}`}`, disabled: busy, onclick: () => { L.who.splice(i, 1); A.rerender(); } }, tr("Remove")) : null),
      note(r.note), t && t.kind === "wallet" ? X.lowerNote(t.raw) : null, instead);
  };
  const sentNames = done.flatMap((x) => x.names || []);
  const drop = () => { dropRest(id.principalId); Object.assign(C.f, { lend: null, lendHeld: false }); A.rerender(); };
  const sendNote = signers.ownStop ? ["bad", signers.ownStop]
    : signers.ruleStop ? ["bad", signers.ruleStop]
      : waiting && named.length ? ["dim", `Send ${at} can start once send ${at - 1} ${waiting.kind === "request" ? "has all its signatures and is in a block" : "is in a block"}.${(waiting.kind === "request" || cont.gone) && Number(waiting.until) > 0 ? ` If it isn't by ${whenHere(Math.floor(Number(waiting.until) / 1000))}, its names come back to this list.` : ""}`]
      : signers.readFailed ? ["bad", signers.readFailed]
        : set === undefined && named.length ? ["dim", "Checking which wallets need to sign…"]
          : sends && sends.length > 1 ? ["dim", `This proxy TDH goes out as ${sends.length} sends, because ${splitReason(signers, set, kinds)}. You sign them one at a time, starting with the first ${first.length}; the others wait in this list for their send.${Number(signers.cosigners) > 0 ? " Each send waits until it has all its signatures and is in a block, for up to 23 hours, before the next can start; one that runs out of time gives its names back to this list." : ""}`]
            : null;
  // where the proxy is: what is in a block, the send on its way, names back
  const lead = waiting ? onWayWords(cont) : null;
  const back = cont && cont.back ? `${cont.back.why === "failed" ? "The last send didn't go through" : "The last send ran out of time before it was in a block"}, so its names are back in the list.` : null;
  const where = cont && (sentNames.length || waiting || back) ? [sentNames.length ? `Already sent to ${listWords(sentNames)}.` : null, lead, back, named.length && of > 1 ? `This is send ${at} of ${of}.` : null].filter(Boolean).join(" ") : null;
  const toField = field("To", L.who.length > 1 ? h("span", tr`${L.who.length} names`) : null,
    where ? h("div.fnote.dim", icon("info", "g"), h("span", `${where} `, busy || !named.length ? null : h("button.linkbtn", { type: "button", onclick: drop }, tr("Drop the rest")))) : null,
    h("div.ptwholist", L.who.map(toRow)),
    !busy ? h("button.linkbtn.mt8", { type: "button", onclick: () => { L.who.push(""); A.rerender(); } }, tr("Add someone else")) : null,
    note(sendNote));

  // ---- for what
  const more = L.more || KINDS_MORE.some(([k]) => k === L.kind);
  const objKind = L.kind === "wave" || (L.kind === "waverep" && L.waveAny !== "any") ? "wave" : L.kind === "decision" ? "decision" : null;
  const obj = objKind ? namedObject(X, objKind, L.obj, L.kind === "wave") : null;
  // REP in one category: an existing one (a named category is never created
  // by a proxy, 0x2809), known from this identity's ratings and the REP of
  // those it gives to
  const repOne = L.kind === "rep" && L.repAny !== "any";
  const bookRep = L.kind === "rep" || L.kind === "everything" ? X.raterBook(p, "rep") : null;
  const known = repOne ? [...new Set([
    ...(bookRep && typeof bookRep === "object" ? bookRep.rows.map((r) => r.category && r.category.name) : []),
    ...named.filter((r) => r.grantee.kind === GRANTEE.IDENTITY).flatMap((r) => X.categoriesOf(r.grantee.id)),
  ].filter((x) => typeof x === "string" && X.isCategoryName(x)))] : [];
  const typed = repOne ? String(L.cat || "").trim() : "";
  const catId = typed && X.isCategoryName(typed) ? X.categoryId(typed) : null;
  const catName = catId ? known.find((k) => same(X.categoryId(k), catId)) || null : null;
  const catNote = !repOne || !typed ? null : !X.isCategoryName(typed) ? ["bad", X.CATEGORY_RULE] : !catName ? ["bad", "This validator knows no category of that name. Pick one below, or choose REP in any category."] : null;
  let choice = null;
  if (L.kind === "wave" || L.kind === "decision") choice = obj && obj.ok ? { kind: L.kind, id: obj.id } : null;
  else if (L.kind === "rep") choice = repOne ? (catName ? { kind: "rep", categories: [X.categoryId(catName)] } : null) : { kind: "rep" };
  else if (L.kind === "waverep") choice = L.waveAny === "any" ? { kind: "waverep" } : obj && obj.ok ? { kind: "waverep", id: obj.id } : null;
  else if (L.kind) choice = { kind: L.kind };
  const b = choice ? scopeBody(choice) : null;
  const objects = obj && obj.ok ? { [obj.id]: { number: obj.number } } : {};
  const view = b ? scopeView(b, catName ? { [X.categoryId(catName)]: catName } : {}) : null;
  // 0x280B: at most maxGrantsPerGrantor proxies, and maxNarrowScopes waves
  // and decisions named across them
  const many = b ? tooMany(b, P, named.length) : null;
  const objField = (kind) => h("div.mt8", input(L, "obj", kind === "wave" ? "Wave" : "Decision", { placeholder: kind === "wave" ? tr("The wave's number, link or ID") : tr("The decision's number, link or ID") }), note(obj && obj.note));
  const sub = L.kind === "wave" || L.kind === "decision" ? objField(L.kind)
    : L.kind === "rep" ? h("div.mt8", h("div.idchips", chip(L, "repAny", "one", tr("In one category"), "one"), chip(L, "repAny", "any", tr("In any category"), "one")),
      repOne ? [h("div.mt8", input(L, "cat", "Category", { placeholder: tr("A category") })),
        known.length ? h("div.idchips.mt8", known.slice(0, 8).map((k) => h("button", { type: "button", class: `idchip${same(lc(k), lc(typed)) ? " on" : ""}`, "aria-pressed": same(lc(k), lc(typed)) ? "true" : "false", disabled: busy, onclick: () => { L.cat = k; A.rerender(); } }, k))) : null,
        note(catNote)] : null)
      : L.kind === "waverep" ? h("div.mt8", h("div.idchips", chip(L, "waveAny", "one", tr("In one wave"), "one"), chip(L, "waveAny", "any", tr("In any wave"), "one")), L.waveAny !== "any" ? objField("wave") : null)
        : L.kind === "everything" ? h("div.idwarn.mt8", h("p.statehead", icon("alert", "g"), h("span", tr("Everything covers every use of proxy TDH."))),
          h("p.small", tr("They can vote in every decision and give REP, NIC and wave REP for you, with up to the amount you grant, until the end date. Choose it only for someone you would trust with all of that.")))
          : null;
  const forField = field(tr("For"), null,
    h("div.idchips", KINDS_FIRST.map(([k, t]) => chip(L, "kind", k, t)), more ? KINDS_MORE.map(([k, t]) => chip(L, "kind", k, t)) : null),
    !more && !busy ? h("button.linkbtn.mt8", { type: "button", onclick: () => { L.more = true; A.rerender(); } }, tr("More choices")) : null,
    sub, note(many ? ["bad", many] : null));

  // ---- how much, against P65 4's caps
  const fam = b ? familiesOf(b) : null;
  const count = Math.max(1, named.length);
  const pa = String(L.amt || "").trim() ? parseTdh(L.amt) : null;
  const amt = pa && !pa.problem ? pa.value : null;
  const spent = fam ? {
    rep: fam.rep ? spentIn(bookRep || X.raterBook(p, "rep")) : null,
    nic: fam.nic ? spentIn(X.raterBook(p, "nic")) : null,
    waveRep: fam.waveRep ? waveRepSpent(X, p) : null,
  } : {};
  const reading = fam && (P.holder === undefined || (fam.decisions && P.lent === undefined) || Object.values(spent).some((v) => v === undefined));
  const unread = fam && !reading && (!P.holder || Object.values(spent).some((v) => v === "?"));
  const room = fam && !reading && !unread ? lendRoom(b, { cap, holder: P.holder, spent: { rep: spent.rep, nic: spent.nic, waveRep: spent.waveRep }, lent: Array.isArray(P.lent) ? P.lent : null }) : null;
  const most = room ? room.most : null;
  const total = amt !== null ? amt * BigInt(count) : null;
  let amtNote = null;
  if (pa && pa.problem) amtNote = ["bad", pa.problem];
  else if (fam && reading) amtNote = ["dim", "Checking what you give in your own name and the proxy TDH you have granted…"];
  else if (fam && unread) amtNote = ["bad", fam.waveRep && spent.waveRep === "?" ? "This validator can't read the wave REP you give, so it can't check this. Everything opens with an update." : "This validator didn't say what you give in your own name or the proxy TDH you have granted, so nothing can be signed. Try again in a moment."];
  else if (most !== null && total !== null && total > most) amtNote = ["bad", count > 1 ? `${tdhText(total)} in all is more than your TDH leaves for this. The most is ${tdhText(most)} in all, ${tdhText(most / BigInt(count))} each.` : `That's more than your TDH leaves for this. The most is ${tdhText(most)}.`];
  else if (most !== null) amtNote = ["dim", most === 0n ? "Your TDH has no room left for this." : `You can grant up to ${tdhText(most)}${count > 1 ? " in all" : ""} for this.`];
  const amtField = field(count > 1 ? tr("Amount each") : tr("Amount"), h("span", tr`Your TDH ${tdhText(cap)}`), input(L, "amt", "Amount", { mode: "numeric", big: true, unit: "TDH", placeholder: "0" }), note(amtNote));

  // ---- until when: always a date, a month unless chosen otherwise
  const range = n === null ? null : endRange(n, true);
  const endChoice = L.until === "date" ? { date: L.date } : { days: Number(L.until) || DEFAULT_DAYS };
  const end = endOf(endChoice, n, range);
  const untilField = field(tr("Until"), null,
    h("div.idchips", QUICK_DAYS.map((d) => chip(L, "until", String(d), tr`${d} days`, String(DEFAULT_DAYS))), chip(L, "until", "date", tr("A date"), String(DEFAULT_DAYS))),
    L.until === "date" && range ? h("div.mt8", input(L, "date", "Until", { type: "date", min: dateOfDay(range.least), max: dateOfDay(range.most) })) : null,
    note(end && end.problem ? ["bad", end.problem] : end ? ["dim", tr`Ends on ${dayText(end.day)}. Proxy TDH lasts at most a year.`] : null));

  const fields = h("div.card.sendcard", toField, forField, amtField, untilField);
  const bad = rows.some((r) => !r.ok && !r.empty);
  const ready = !!(named.length && !bad && sends && first.length && !waiting && !signers.ownStop && !signers.ruleStop && !signers.readFailed && b && amt !== null && most !== null && total <= most && !many && end && end.day != null);
  // this send: its own names; after it, the rest wait for the next send (or the hold ends)
  const body = () => ({ scope: b, endDay: end.day, grantees: first.map((r) => r.grantee), amounts: [amt.toString()] });
  // (`lendSent`): the names of this send are held as on their way until the
  // chain has them in a block; proxy TDH of one send keeps no hold
  const restRaw = sends && sends.length > 1 ? sends.slice(1).flat().map((j) => L.who[namedAt[j]]) : [];
  const lendNext = () => (restRaw.length || cont ? { p, L: { ...L, who: restRaw }, sent: done, batch: { names: first.map((r) => r.words), raw: ((sends && sends[0]) || []).map((j) => L.who[namedAt[j]]) } } : { p, done: true });
  const sample = { scope: b || { flags: FLAG.NIC, categories: [], repWaves: [], waves: [], decisions: [] }, endDay: (n || 0) + DEFAULT_DAYS, grantees: first.length ? first.map((r) => r.grantee) : [{ kind: GRANTEE.IDENTITY, id: "0x" + "11".repeat(32) }], amounts: ["1"] };
  return {
    fields, ready, who, payer: { kind: "identity", account: p },
    what: ready ? `${of > 1 ? `Send ${at} of ${of}: ` : ""}${lendSentences({ names: first.map((r) => r.words), amount: amt, scope: view, end: end.day, objects }).join(" ")}` : null,
    spec: () => ({ op: "PTDH_GRANT", principal: p, signer: acct, body: body(), names: first.map((r) => r.words), lendNext: lendNext() }),
    probe: () => ({ opType: "PTDH_GRANT", principal: p, signer: acct, body: sample }),
    check: () => X.checkCard(lendCheck(X, b, end, first, amt, catName, objects)),
  };
}
// Why the chain would refuse a new proxy as one too many (0x280B), or null:
// its proxies past maxGrantsPerGrantor, or its waves and decisions named
// past maxNarrowScopes (a key counts until its proxies are gone, held ones
// included). Known only from the summary and the list read.
export function tooMany(b, P, count) {
  const g = P && P.holder && P.holder.gave;
  if (!g) return null;
  if (Number(g.grants) + count > MAX_GRANTS) return `You have granted proxy TDH ${tdhText(g.grants)} times, and the chain allows ${tdhText(MAX_GRANTS)}. End some first.`;
  const fresh = [...(b.waves || []), ...(b.decisions || [])].map(lc);
  if (!fresh.length) return null;
  const named = new Set();
  for (const gr of Array.isArray(P.lent) ? P.lent : []) {
    if (gr.votesEnded || ((big(gr.amount) || 0n) === 0n && (big(gr.held) || 0n) === 0n)) continue;
    for (const k of [...((gr.scope && gr.scope.waves) || []), ...((gr.scope && gr.scope.decisions) || [])]) named.add(lc(k));
  }
  const adds = fresh.filter((k) => !named.has(k)).length;
  if (adds && Number(g.narrowKeys) + adds > MAX_NARROW) return `The proxy TDH you granted names ${g.narrowKeys} waves and decisions, and the chain allows ${MAX_NARROW}. End a proxy you granted for another one first.`;
  return null;
}
// What the wallet shows for a proxy, line by line, and what each means.
function lendCheck(X, b, end, named, amt, catName, objects) {
  if (!b) return [];
  const lines = [["flags", String(b.flags), flagsMeaning(b)]];
  for (const c of b.categories) lines.push(["categories", X.tail4(c), catName || "the category", true]);
  for (const w of b.repWaves) lines.push(["repWaves", X.tail4(w), tr`wave REP in ${objectWords("wave", w, objects)}`, true]);
  for (const w of b.waves) lines.push(["waves", X.tail4(w), tr`votes in ${objectWords("wave", w, objects)}`, true]);
  for (const d of b.decisions) lines.push(["decisions", X.tail4(d), tr`votes in ${objectWords("decision", d, objects)}`, true]);
  lines.push(["endDay", end && end.day != null ? String(end.day) : "…", end && end.day != null ? `${dayText(end.day)}, the day it ends` : null]);
  for (const r of named) {
    lines.push(["kind", String(r.grantee.kind), r.grantee.kind === GRANTEE.IDENTITY ? "an identity" : "a wallet"]);
    lines.push(["id", X.tail4(r.grantee.id), r.words, true]);
  }
  lines.push(["amounts", amt !== null ? amt.toString() : "…", amt !== null ? tr`${tdhText(amt)} TDH${named.length > 1 ? " for each" : ""}` : null]);
  return lines;
}

// ---------------------------------------------------------------- End a proxy (PTDH_REVOKE)
// The proxies this identity gave (`lent`) or holds (`held`):
// pick one or more, at most maxRevokesPerTx. Either side may end a proxy
// (P65 10's PTDH_NOT_PARTY cases): the giver as its identity, the holder
// as its identity, or as the identity of the wallet that holds
// it.
export function takeBackForm(C, id) {
  const { S, A, F, busy, acct, note, X } = C;
  const T = C.f.back || (C.f.back = { side: null, pick: [] });
  const p = lc(id.principalId);
  const P = (S.idv && S.idv.ptdh) || {};
  const who = X.member(X.inIdentity(id, acct));
  if (closedWhy(S)) return shutForm(C, closedWhy(S), who);
  // a proxy chosen on Identity
  const t = F.target && F.target.ptdh ? F.target : null;
  if (t && T.from !== t.ptdh) Object.assign(T, { from: t.ptdh, side: t.side, pick: [lc(t.ptdh)] });
  const lent = Array.isArray(P.lent) ? P.lent.filter(liveLoan) : P.lent;
  const heldAll = heldRows(P);
  const held = Array.isArray(heldAll) ? heldAll.filter(liveLoan) : heldAll;
  const side = T.side || (Array.isArray(lent) && !lent.length && Array.isArray(held) && held.length ? "held" : "lent");
  T.auto = side;
  const list = loanList(C, side === "lent" ? lent : held, side, side === "lent" ? "You haven't granted any proxy TDH that is still running." : "No proxy TDH you hold is still running.");
  const nameOf = handleOf(X);
  const whoOf = side === "lent" ? (gr) => partyWords(gr.grantee, nameOf) : (gr) => `From ${lenderWords(gr, nameOf)}${gr.grantee.kind === "wallet" ? `, to wallet ${shortOf(gr.grantee.wallet)}` : ""}`;
  const picked = new Set(T.pick.map(lc).filter((g) => (list.rows || []).some((gr) => same(gr.grantId, g))));
  const toggle = (g) => { T.pick = picked.has(g) ? [...picked].filter((x) => x !== g) : [...picked, g]; };
  const objects = objectNames(X, list.rows);
  const fields = h("div.card.sendcard", sideSwitch(C, T, side, []),
    list.rows ? h("ul.ptpicks", { "aria-label": side === "lent" ? tr("Proxy TDH you granted") : tr("Proxy TDH you hold") }, list.rows.map((gr) => loanRow(C, gr, { picked, toggle, who: whoOf, objects, full: picked.size >= MAX_REVOKES }))) : note(list.note),
    list.rows ? moreNote(P, side) : null,
    list.rows && list.rows.length > 1 ? h("p.cap.m0", tr`Pick one or more, at most ${MAX_REVOKES} at once.`) : null);
  const chosen = (list.rows || []).filter((gr) => picked.has(lc(gr.grantId)));
  const ready = chosen.length > 0 && chosen.length <= MAX_REVOKES;
  const ids = chosen.map((gr) => lc(gr.grantId));
  return {
    fields, ready, who, payer: { kind: "identity", account: p },
    what: ready ? takeBackSentences(chosen, side, nameOf, objects).join(" ") : null,
    spec: () => ({ op: "PTDH_REVOKE", principal: p, signer: acct, body: revokeBody(ids), side, names: chosen.map((gr) => (side === "lent" ? partyWords(gr.grantee, nameOf) : lenderWords(gr, nameOf))) }),
    probe: () => ({ opType: "PTDH_REVOKE", principal: p, signer: acct, body: revokeBody(ids.length ? ids : ["0x" + "11".repeat(32)]) }),
    check: () => X.checkCard(revokeBody(ids).grantIds.map((g) => {
      const gr = chosen.find((x) => same(x.grantId, g));
      return ["grantIds", X.tail4(g), side === "lent" ? `your proxy TDH for ${partyWords(gr.grantee, nameOf)}` : `the proxy TDH ${lenderWords(gr, nameOf)} granted you`, true];
    })),
  };
}
// What ending those proxies does, from the side that ends them (P65 7: the
// holder loses it at once; the giver's votes count again after
// the next daily TDH update, its room to rate at once; ratings stay the giver's).
// What the holder can no longer do with proxies: vote, rate, or both.
function heldVerbs(chosen) {
  const fam = (k) => chosen.some((gr) => gr.scope && gr.scope.families[k]);
  const vote = fam("decisions"), rate = fam("rep") || fam("nic") || fam("waveRep");
  return vote && rate ? "vote or rate" : vote ? "vote" : "rate";
}
// A scope as one key: two with the same key draw on the same part of the giver's TDH.
const scopeKey = (sc) => JSON.stringify(sc, (k, v) => (Array.isArray(v) ? v.map((x) => (typeof x === "string" ? x.toLowerCase() : x)).sort()
  : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((x) => [x, v[x]])) : v));
export function takeBackSentences(chosen, side, nameOf = () => null, objects = {}) {
  const one = chosen.length === 1 ? chosen[0] : null;
  const it = one ? "it" : "them";
  const total = chosen.reduce((s, gr) => s + (big(gr.amount) || 0n), 0n);
  // a sum across kinds can pass what the giver has, so it shows only for one kind
  const oneKind = new Set(chosen.map((gr) => scopeKey(gr.scope))).size === 1;
  if (side === "held") {
    const lenders = [...new Set(chosen.map((gr) => lenderWords(gr, nameOf)))];
    return [one ? tr`You end the ${tdhText(one.amount)} proxy TDH ${lenders[0]} granted you for ${scopeWords(one.scope, objects)}.` : oneKind ? tr`You end the ${tdhText(total)} proxy TDH ${listWords(lenders)} granted you.`
      : lenders.length === 1 ? tr`You end the proxy TDH ${lenders[0]} granted you.` : tr`You end the proxy TDH that ${lenders.length} identities granted you: ${listWords(lenders)}.`,
      tr`You can't ${heldVerbs(chosen)} with ${it} after this.${chosen.some((gr) => gr.scope && (gr.scope.families.rep || gr.scope.families.nic || gr.scope.families.waveRep)) ? ` Ratings you gave with ${it} stay and count as ${lenders.length === 1 ? `${lenders[0]}'s` : "ratings by the identities that granted them"}.` : ""}`];
  }
  const names = [...new Set(chosen.map((gr) => partyWords(gr.grantee, nameOf)))];
  const out = [one ? `You end the ${tdhText(one.amount)} proxy TDH you granted ${partyWords(one.grantee, nameOf)} for ${scopeWords(one.scope, objects)}.`
    : oneKind ? `You end the ${tdhText(total)} proxy TDH you granted ${listWords(names)}.`
      : names.length === 1 ? `You end the proxy TDH you granted ${names[0]}.` : `You end the proxy TDH you granted ${names.length} proxies: ${listWords(names)}.`];
  const votes = chosen.filter((gr) => gr.scope && gr.scope.families.decisions && !gr.votesEnded);
  if (votes.some((gr) => gr.status === "active")) out.push(tr("Your votes there count again after the next daily TDH update."));
  if (votes.some((gr) => gr.status === "pending")) out.push(one ? tr("It hadn't started, so it ends at once.") : tr("Those that hadn't started end at once."));
  const fam = (k) => chosen.some((gr) => gr.scope && gr.scope.families[k]);
  const rate = [fam("rep") ? "REP" : null, fam("nic") ? "NIC" : null, fam("waveRep") ? "wave REP" : null].filter(Boolean);
  if (rate.length) out.push(tr`The ${listWords(rate)} you can give yourself ${rate.length > 1 ? "go" : "goes"} back up at once.`);
  out.push(tr`Ratings given with ${it} stay, as yours.`);
  return out;
}

// ---------------------------------------------------------------- Change when a proxy ends (PTDH_END_SET)
// One proxy, from either side: its giver sets any day from tomorrow's next
// to a year ahead, earlier or later; the holder can only bring
// it nearer (0x2808). A proxy whose day has come can't move (0x2805).
export function endForm(C, id) {
  const { S, A, F, busy, acct, field, note, X } = C;
  const { input, chip } = controls(C);
  // no end date is chosen for the person: they pick one
  const E = C.f.end || (C.f.end = { side: null, pick: null, until: null });
  const p = lc(id.principalId);
  const P = (S.idv && S.idv.ptdh) || {};
  const who = X.member(X.inIdentity(id, acct));
  const n = tdhDayOf(id);
  if (closedWhy(S)) return shutForm(C, closedWhy(S), who);
  if (n === null) return shutForm(C, tr("This validator didn't say the chain's TDH day, so no end date can be checked. Try again in a moment."), who);
  // under the identity's rules, a wallet that can't sign it alone (rules.js `lentTdhStop`)
  const stop = X.lentStop ? X.lentStop(acct, "PTDH_END_SET") : null;
  const t = F.target && F.target.ptdh ? F.target : null;
  if (t && E.from !== t.ptdh) Object.assign(E, { from: t.ptdh, side: t.side, pick: lc(t.ptdh) });
  const lent = Array.isArray(P.lent) ? P.lent.filter((gr) => movable(gr, n)) : P.lent;
  const heldAll = heldRows(P);
  const held = Array.isArray(heldAll) ? heldAll.filter((gr) => movable(gr, n)) : heldAll;
  const side = E.side || (Array.isArray(lent) && !lent.length && Array.isArray(held) && held.length ? "held" : "lent");
  const lender = side === "lent";
  const list = loanList(C, lender ? lent : held, side, lender ? "You haven't granted any proxy TDH whose end can still move." : "No proxy TDH you hold can still end sooner.");
  const nameOf = handleOf(X);
  const whoOf = lender ? (gr) => partyWords(gr.grantee, nameOf) : (gr) => `From ${lenderWords(gr, nameOf)}`;
  const gr = (list.rows || []).find((x) => same(x.grantId, E.pick)) || (list.rows && list.rows.length === 1 ? list.rows[0] : null);
  const picked = new Set(gr ? [lc(gr.grantId)] : []);
  const objects = objectNames(X, list.rows);
  // the giver: quick choices from today, or a date; the other side: a date before the end now
  const range = gr ? endRange(n, false, lender ? null : Number(gr.endDay)) : null;
  const choice = !lender || E.until === "date" ? { date: E.date } : E.until ? { days: Number(E.until) } : null;
  const shorter = gr && !lender && range.most < range.least;
  const end = gr && !shorter ? endOf(choice, n, range) : null;
  const unchanged = end && end.day != null && gr && end.day === Number(gr.endDay);
  const endNote = shorter ? ["bad", "It ends within 2 days, so it can't end any sooner."] : end && end.problem ? ["bad", end.problem]
    : unchanged ? ["bad", "That's when it ends now."] : end ? ["dim", `Ends on ${dayText(end.day)}, in place of ${dayText(gr.endDay)}.`] : null;
  const fields = h("div.card.sendcard", sideSwitch(C, E, side, null),
    list.rows ? h("ul.ptpicks", { role: "radiogroup", "aria-label": lender ? tr("Proxy TDH you granted") : tr("Proxy TDH you hold") }, list.rows.map((x) => loanRow(C, x, { one: true, picked, toggle: (g) => { E.pick = g; }, who: whoOf, objects }))) : note(list.note),
    list.rows ? moreNote(P, side) : null,
    gr ? field(tr("Ends on"), h("span", tr`Now ${dayText(gr.endDay)}`),
      lender ? h("div.idchips", QUICK_DAYS.map((d) => chip(E, "until", String(d), tr`${d} days from today`, null)), chip(E, "until", "date", tr("A date"), null)) : null,
      (!lender || E.until === "date") && !shorter ? h("div.mt8", input(E, "date", "Ends on", { type: "date", min: dateOfDay(range.least), max: dateOfDay(range.most) })) : null,
      note(endNote),
      lender ? h("p.cap.m0", tr("Proxy TDH lasts at most a year from today. Renew it here before it ends.")) : h("p.cap.m0", tr("Only the identity that granted it can make it last longer."))) : null,
    stop ? note(["bad", stop]) : null);
  const ready = !!(gr && end && end.day != null && !unchanged && !stop);
  const body = () => ({ grantId: lc(gr.grantId), endDay: end.day });
  const name = gr ? (lender ? partyWords(gr.grantee, nameOf) : lenderWords(gr, nameOf)) : null;
  return {
    fields, ready, who, payer: { kind: "identity", account: p },
    what: ready ? (lender ? `The ${tdhText(gr.amount)} proxy TDH you granted ${name} for ${scopeWords(gr.scope, objects)} ends on ${dayText(end.day)}, in place of ${dayText(gr.endDay)}.`
      : `The ${tdhText(gr.amount)} proxy TDH ${name} granted you for ${scopeWords(gr.scope, objects)} ends on ${dayText(end.day)}, in place of ${dayText(gr.endDay)}.`) : null,
    spec: () => ({ op: "PTDH_END_SET", principal: p, signer: acct, body: body(), name, side }),
    probe: () => ({ opType: "PTDH_END_SET", principal: p, signer: acct, body: { grantId: gr ? lc(gr.grantId) : "0x" + "11".repeat(32), endDay: n + DEFAULT_DAYS } }),
    check: () => X.checkCard([["grantId", gr ? X.tail4(gr.grantId) : "…", gr ? (lender ? `your proxy TDH for ${name}` : `the proxy TDH ${name} granted you`) : null, true], ["endDay", end && end.day != null ? String(end.day) : "…", end && end.day != null ? `${dayText(end.day)}, the day it ends` : null]]),
  };
}

// ---------------------------------------------------------------- Rate with proxy TDH (PTDH_RATE)
// Proxy TDH given to this identity, or to one of its wallets, rates another
// identity in the giver's name (P65 6): the rating is the giver's, from
// its budget, within what the proxy carries. A wallet's proxy is signed by
// that wallet alone (principal zero).
export function rateLentForm(C, id) {
  const { S, A, busy, acct, field, note, X } = C;
  const { input, chip } = controls(C);
  const R = C.f.prate || (C.f.prate = { pick: null, matter: null });
  const p = lc(id.principalId);
  const P = (S.idv && S.idv.ptdh) || {};
  const n = tdhDayOf(id);
  if (closedWhy(S)) return shutForm(C, closedWhy(S), X.member(X.inIdentity(id, acct)));
  const nameOf = handleOf(X);
  const heldAll = heldRows(P);
  const usable = Array.isArray(heldAll) ? heldAll.filter((gr) => ratesWith(gr, n)) : heldAll;
  const list = loanList(C, usable, "held", "No proxy TDH you hold can rate now.");
  const t0 = C.F.target && C.F.target.ptdh ? C.F.target : null;
  if (t0 && R.from !== t0.ptdh) Object.assign(R, { from: t0.ptdh, pick: lc(t0.ptdh) });
  const gr = (list.rows || []).find((x) => same(x.grantId, R.pick)) || (list.rows && list.rows.length === 1 ? list.rows[0] : null);
  const viaWallet = gr && gr.grantee.kind === "wallet" ? lc(gr.grantee.wallet) : null;
  const who = viaWallet ? { ok: same(acct, viaWallet), words: same(acct, viaWallet) ? tr("The wallet that holds it, so it can sign.") : [tr("Wallet "), X.mono(viaWallet), " holds it, and only that wallet signs with it. Switch to it in your wallet."] } : X.member(X.inIdentity(id, acct));
  const g = gr ? lc(gr.grantor) : null;
  const lenderName = gr ? lenderWords(gr, nameOf) : null;
  const sc = gr ? gr.scope : null;
  const matters = sc ? [sc.families.rep ? "rep" : null, sc.families.nic ? "nic" : null].filter(Boolean) : [];
  const matter = matters.includes(R.matter) ? R.matter : matters[0] || null;
  const nic = matter === "nic";
  const word = nic ? "NIC" : "REP";
  // whom
  const t = X.targetOf(R.who);
  let target = null, tn = null;
  if (t && t.problem) tn = ["bad", t.problem];
  else if (t && gr) {
    const v = X.lookup(t);
    if (v === undefined) tn = ["dim", "Checking…"];
    else if (v === "?") tn = ["dim", "This validator didn't say whose that is. Try again in a moment."];
    else if (!v) tn = ["bad", t.kind === "handle" ? `No identity has the handle ${displayHandle(t.key)}.` : t.kind === "wallet" ? "That wallet isn't in an identity." : "No identity has that ID."];
    else if (same(v.principalId, g)) tn = ["bad", `That's ${lenderName}, who granted you the proxy TDH. A rating with it can't go to them.`];
    else if (same(v.principalId, p)) tn = ["bad", "That's your own identity. You can rate other identities."];
    else if (v.kind !== "person") tn = ["bad", "That's a shared wallet. Only a person's identity takes REP and NIC."];
    else if (!["active", "held", "merging", "merged"].includes(v.status)) tn = ["bad", "That identity can't be rated now."];
    else { target = v; tn = ["ok", [h("b", displayHandle(v.handle) || shortOf(v.principalId)), v.level && v.level.level != null ? `, level ${v.level.level}` : "", "."]]; }
  }
  const tname = target ? displayHandle(target.handle) || shortOf(target.principalId) : null;
  // the category: any for REP in any category or everything (it may be a new
  // one), else one the proxy names
  const anyCat = !!(sc && (sc.unlimited || sc.repAnyCategory));
  const typed = nic ? "" : anyCat ? String(R.cat || "").trim() : String(R.cat || "");
  const cn = !nic && anyCat && typed && !X.isCategoryName(typed) ? ["bad", X.CATEGORY_RULE] : null;
  const named = !nic && !anyCat && sc ? (sc.repCategories || []).find((c) => same(c.id, typed)) || null : null;
  const catId = nic ? ZERO32 : anyCat ? (typed && !cn ? X.categoryId(typed) : null) : named ? lc(named.id) : null;
  // the giver's ratings in the matter: the one this changes, and what it gives in all
  const book = gr && matter ? X.raterBook(g, matter) : null;
  const hasBook = !!book && book !== "?" && typeof book === "object";
  const row = hasBook && target && catId ? book.rows.find((r) => Number(r.targetKind || 1) === 1 && same(r.target, target.principalId) && same(r.category && r.category.id, catId)) || null : null;
  const known = target && !nic && anyCat ? X.categoriesOf(target.principalId) : [];
  const catName = nic ? "" : anyCat ? ([...known, ...(hasBook ? book.rows.map((r) => r.category && r.category.name) : [])].find((k) => typeof k === "string" && X.isCategoryName(k) && same(X.categoryId(k), catId)) || typed) : named ? named.name || "" : "";
  const oldV = row ? BigInt(row.value) : 0n;
  const ours = !row || (row.viaGrant && same(row.viaGrant, gr.grantId));
  const ab = (x) => (x < 0n ? -x : x);
  // check 12: at most what the proxy carries, or what it holds now; check
  // 13: the giver's own TDH (cap(g)) caps all it gives, or the rating
  // falls. The giver's TDH is its identity's level's, where the node says.
  const usedM = gr && matter ? big(gr.used && gr.used[matter]) || 0n : 0n;
  const amtL = gr ? big(gr.amount) || 0n : 0n;
  const carry = gr && matter ? (amtL > usedM ? amtL : usedM) - usedM + ab(oldV) : null;
  const lenderId = g ? X.lookup({ kind: "id", key: g }) : null;
  const capL = lenderId && typeof lenderId === "object" ? X.tdhCap(lenderId) : null;
  const SPENT_MAX = 1n << 59n;
  const budget = capL !== null && hasBook ? (capL < SPENT_MAX ? capL : SPENT_MAX) - (book.spent - ab(oldV)) : null;
  const most = carry === null ? null : budget !== null && budget < carry ? (budget > ab(oldV) ? budget : ab(oldV)) : carry;
  const pr = String(R.value || "").trim() ? X.parseRating(R.value) : null;
  const v = pr && !pr.problem ? pr.value : null;
  let vn = null;
  if (pr && pr.problem) vn = ["bad", pr.problem];
  else if (v !== null && target && catId) {
    if (book === undefined) vn = ["dim", `Checking what ${lenderName} gives now…`];
    else if (capL === null && (lenderId === undefined || lenderId === null)) vn = ["dim", `Checking what ${lenderName} has…`];
    else if (capL === null) vn = ["bad", `This validator didn't say what TDH ${lenderName} has, so nothing can be signed. Try again in a moment.`];
    else if (!hasBook) vn = ["bad", `This validator didn't say what ${lenderName} gives now, so nothing can be signed. Try again in a moment.`];
    else if (!ours) vn = ["bad", `${upFirst(lenderName)} already rates ${tname} there, and proxy TDH can't change that rating.`];
    else if (v === oldV) vn = ["bad", row ? `That's what ${lenderName} gives ${tname} now.` : "Nothing would change."];
    else if ((target.status === "merging" || target.status === "merged") && ab(v) >= ab(oldV)) vn = ["bad", `${tname} joined another identity, so a rating of it can only go down.`];
    else if (!row && book.count >= X.MAX_RATINGS) vn = ["bad", `${upFirst(lenderName)} has ${tdhText(X.MAX_RATINGS)} ${word} ratings, the most the chain allows.`];
    else if (ab(v) > most) vn = ["bad", most < carry ? `${upFirst(lenderName)}'s own TDH leaves room for at most ${tdhText(most)} here, above or below 0.` : `This proxy TDH carries ${tdhText(amtL)}, and ${tdhText(usedM)} of it is in ratings now. The most here is ${tdhText(most)}, above or below 0.`];
  }
  const left = gr && matter ? leftToRate(gr, matter) : null;
  const pickList = list.rows && list.rows.length > 1 ? h("ul.ptpicks", { role: "radiogroup", "aria-label": tr("Proxy TDH you hold") }, list.rows.map((x) => loanRow(C, x, { one: true, picked: new Set(gr ? [lc(gr.grantId)] : []), toggle: (k) => { R.pick = k; }, who: (y) => `From ${lenderWords(y, nameOf)}`, objects: objectNames(X, list.rows) }))) : null;
  const fields = h("div.card.sendcard",
    list.rows ? [field(tr("With"), left !== null ? h("span", tr`${tdhText(left)} left for ${word}`) : null,
      pickList || (gr ? h("p.m0", h("b", tr`From ${lenderName}`), `: ${tdhText(gr.amount)} TDH for ${scopeWords(sc, objectNames(X, [gr]))}, until ${dayText(gr.endDay)}.`) : null), moreNote(P, "held"))] : note(list.note),
    gr ? [
      field(tr("Identity"), null, input(R, "who", "Identity", { mono: !!(t && t.kind && t.kind !== "handle"), placeholder: tr("A handle, a wallet or an ID") }), note(tn), t && t.kind === "wallet" ? X.lowerNote(t.raw) : null),
      matters.length > 1 ? field(tr("Give"), null, h("div.idchips", chip(R, "matter", "rep", "REP", matter), chip(R, "matter", "nic", "NIC", matter))) : null,
      nic ? null : field(tr("Category"), null,
        anyCat ? input(R, "cat", "Category", { placeholder: tr("A category") }) : null,
        anyCat ? (known.length ? h("div.idchips.mt8", known.slice(0, 8).map((k) => h("button", { type: "button", class: `idchip${same(lc(k), lc(typed)) ? " on" : ""}`, "aria-pressed": same(lc(k), lc(typed)) ? "true" : "false", disabled: busy, onclick: () => { R.cat = k; A.rerender(); } }, k))) : null)
          : h("div.idchips", (sc.repCategories || []).map((c) => { const on = same(c.id, typed); return h("button", { type: "button", class: `idchip${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: busy, onclick: () => { R.cat = lc(c.id); A.rerender(); } }, c.name || shortOf(c.id)); })),
        note(cn)),
      field(tr("Amount"), target && catId && hasBook ? h("span", tr`Now: ${tdhText(oldV)}`) : null, input(R, "value", "Amount", { mode: "numeric", big: true, unit: word, placeholder: "0" }),
        note(vn || (target && catId && hasBook && most !== null ? ["dim", tr`At most ${tdhText(most)}, above or below 0.`] : null))),
      h("p.cap.m0", tr`The rating counts as ${lenderName}'s, and it stays theirs after the proxy TDH ends.`),
    ] : null);
  const ready = !!(gr && matter && target && catId && v !== null && hasBook && capL !== null && !vn);
  const body = () => ({ matter: nic ? 2 : 1, targetKind: 1, target: lc(target.principalId), category: catId, categoryName: catName, value: v.toString(), priorVersion: row ? String(row.updatedHeight) : "0", grantId: lc(gr.grantId) });
  const principal = viaWallet ? null : p;
  const signer = viaWallet || acct;
  return {
    fields, ready, who,
    payer: viaWallet ? { kind: "wallet", account: viaWallet } : { kind: "identity", account: p },
    what: ready ? `You give ${tname} ${tdhText(v)} ${word}${nic ? "" : ` for ${catName}`} in ${lenderName}'s name${row ? `, in place of ${tdhText(oldV)}` : ""}.` : null,
    spec: () => ({ op: "PTDH_RATE", principal, signer, body: body(), name: tname, lender: lenderName }),
    probe: () => ({ opType: "PTDH_RATE", principal, signer, body: { matter: 1, targetKind: 1, target: "0x" + "11".repeat(32), category: X.categoryId("a"), categoryName: "a", value: "1", priorVersion: "0", grantId: gr ? lc(gr.grantId) : "0x" + "22".repeat(32) } }),
    check: () => X.checkCard([
      ["matter", String(nic ? 2 : 1), word],
      ["target", target ? X.tail4(target.principalId) : "…", tname ? `${tname}'s identity` : null, true],
      nic ? null : ["categoryName", catName || "…", "the category"],
      ["value", v !== null ? v.toString() : "…", v !== null ? `the ${word} given, ${tdhText(v)}` : null],
      ["grantId", gr ? X.tail4(gr.grantId) : "…", gr ? `the proxy TDH ${lenderName} granted you` : null, true],
    ].filter(Boolean)),
  };
}

// ---------------------------------------------------------------- Identity: proxy TDH you granted and proxy TDH you hold
// Identity's section: each proxy with who, how much, for what and until
// when, and what can be done with it. `go(path, target)`: opens a screen
// with that proxy chosen (identity.js sets the flow's target).
export function lentSection(S, A, id, can, X, go) {
  const P = (S.idv && S.idv.ptdh) || {};
  const n = tdhDayOf(id);
  const nameOf = handleOf(X);
  const lent = P.lent, held = heldRows(P);
  const objects = objectNames(X, [...(Array.isArray(lent) ? lent : []), ...(Array.isArray(held) ? held : [])]);
  const act = (label, path, gr, side) => h("button.idwact.quiet", { type: "button", "aria-label": `${label}: ${side === "lent" ? partyWords(gr.grantee, nameOf) : `from ${lenderWords(gr, nameOf)}`}`, onclick: () => go(path, { ptdh: lc(gr.grantId), side }) }, label);
  const item = (gr, side) => {
    const lender = side === "lent";
    const live = liveLoan(gr);
    const acts = can && live ? [
      !lender && ratesWith(gr, n) ? act(tr("Rate with it"), RATE_LENT_PATH, gr, side) : null,
      movable(gr, n) ? act(lender ? tr("Change end date") : tr("End sooner"), END_PATH, gr, side) : null,
      act(tr("End a proxy"), TAKE_BACK_PATH, gr, side),
    ].filter(Boolean) : [];
    const used = !lender && gr.scope && (gr.scope.families.rep || gr.scope.families.nic) ? [big(gr.used && gr.used.rep) || 0n, big(gr.used && gr.used.nic) || 0n].reduce((a, x) => a + x, 0n) : 0n;
    return h(live ? "li.iddi" : "li.iddi.ended",
      h("div.iddtop", h("span", h("b", lender ? partyWords(gr.grantee, nameOf) : tr`From ${lenderWords(gr, nameOf)}`), " ", h("span.cap", tr`${tdhText(gr.amount)} TDH`)), acts.length ? h("span.ptacts", acts) : null),
      // each short fact stays on one line; what it is for (up to 8 waves, decisions or categories) and the status (an ended proxy's is a sentence) can run long, so they wrap
      h("div.iddmeta", [h("span.ptscope", tr`For ${scopeWords(gr.scope, objects)}`), h("span.nowrap", tr`Until ${dayText(gr.endDay)}`), h("span.ptstate", statusWords(gr, lender)), used > 0n ? h("span.nowrap", tr`${tdhText(used)} in ratings`) : null, !lender && gr.grantee.kind === "wallet" ? h("span.nowrap", tr`To wallet ${shortOf(gr.grantee.wallet)}`) : null].filter(Boolean).map((x, i) => [i ? " · " : "", x])));
  };
  const part = (title, rows, side, empty) => {
    const l = loanList(null, rows, side, empty);
    return [h("h3.idgrouph", title), l.rows ? [h("ul.ptloans", l.rows.map((gr) => item(gr, side))), moreNote(P, side)] : h("p.cap.m0", l.note[1])];
  };
  // proxy TDH going out in several sends, its next send still to sign
  const hold = can ? lendNow(S, id.principalId, Math.round((typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000)) : null;
  const rest = hold ? hold.L.who.filter((x) => String(x || "").trim()).length : 0;
  const onWay = hold && hold.pending ? onWayWords(hold) : null;
  const waiting = rest || onWay ? h("div.fnote.dim.mt8", icon("info", "g"), h("span", `${rest ? tr`Your proxy TDH still has ${rest} ${rest === 1 ? "name" : "names"} to send to. ` : ""}${onWay ? `${onWay} ` : ""}`,
    rest ? [h("a", { href: LEND_PATH, "data-nav": "" }, tr("Continue granting proxy TDH")), " · ", h("button.linkbtn", { type: "button", onclick: () => { dropRest(id.principalId); A.rerender(); } }, tr("Drop the rest"))] : null)) : null;
  return h("section.section.idsec",
    h("div.idsechead", h("h2.sechead", tr("Proxy TDH")), can ? btn(tr("Grant proxy TDH"), { href: LEND_PATH, cls: "btn-sm btn-ghost", icon: "plus" }) : null),
    h("div.card.idcard.ptcard",
      waiting,
      part("Proxy TDH you granted", lent, "lent", "You haven't granted any proxy TDH."),
      part("Proxy TDH you hold", held, "held", "No one has granted you proxy TDH."),
      h("p.cap.idnote", tr("All proxy TDH has an end date, at most a year ahead, and either side can end it at any time."))));
}

// ---------------------------------------------------------------- Transactions
// The four, as Transactions' group (txfamilies.js txEntries): each only
// where identity.js has its screen (`o.has`), with an identity; the page
// lists each while the chain's rules run the operation it names.
export function txEntries(S, o = {}) {
  if (o.identity === null || typeof o.has !== "function") return null;
  const e = (route, glyph, name, line, op) => (o.has(route) ? { route, glyph, name, line, op } : null);
  return { key: "tdh", label: tr("Proxy TDH"), entries: [
    e(LEND_PATH, "out", tr("Grant proxy TDH"), tr("Someone votes or rates for you with part of your TDH until a date you choose. A wallet in your identity signs."), "PTDH_GRANT"),
    e(TAKE_BACK_PATH, "stop", tr("End a proxy"), tr("Ends proxy TDH you granted, or proxy TDH you hold, at once. A wallet in your identity signs."), "PTDH_REVOKE"),
    e(END_PATH, "cal", tr("Change when a proxy ends"), tr("Earlier, or later by the identity that granted it, within a year. A wallet in your identity signs."), "PTDH_END_SET"),
    e(RATE_LENT_PATH, "sparkle", tr("Rate with proxy TDH"), tr("Rates as the identity that granted the proxy TDH you hold. A wallet in your identity signs, or the proxy."), "PTDH_RATE"),
  ].filter(Boolean) };
}

// ---------------------------------------------------------------- after signing, and refusals
// Each change's headline on its page (identity.js DONE): done, on its
// way, and what didn't happen; and the line that names what it changed.
export const PTDH_DONE = {
  PTDH_GRANT: ["Proxy TDH granted.", "Your proxy TDH is on its way.", "The proxy TDH wasn't granted."],
  PTDH_REVOKE: ["Proxy TDH ended.", "Ending the proxy TDH.", "The proxy TDH wasn't ended."],
  PTDH_GIVE_BACK: ["Proxy TDH ended.", "Ending the proxy TDH.", "The proxy TDH wasn't ended."],
  PTDH_END_SET: ["End date changed.", "The new end date is on its way.", "The end date didn't change."],
  PTDH_RATE: ["Rating given.", "Your rating is on its way.", "The rating wasn't given."],
};
export const PTDH_LABEL = { PTDH_GRANT: "Granted", PTDH_REVOKE: "Ended", PTDH_GIVE_BACK: "Ended", PTDH_END_SET: "Ends on", PTDH_RATE: "Rating" };
// What a change was, for its page (identity.js describe).
export function ptdhDescribe(spec) {
  const b = spec.body || {};
  const names = (spec.names || []).length ? listWords(spec.names) : null;
  switch (spec.op) {
    // with the names still to send, for the next send (`lendSent`)
    case "PTDH_GRANT": return { op: spec.op, what: tr`${tdhText((b.amounts || [])[0])} TDH${(b.grantees || []).length > 1 ? " each" : ""} to ${names || "the one you named"}, until ${dayText(b.endDay)}`, ...(spec.lendNext ? { lendNext: spec.lendNext } : {}) };
    case "PTDH_REVOKE": return { op: spec.side === "held" ? "PTDH_GIVE_BACK" : spec.op, what: spec.side === "held" ? tr`From ${names}` : `To ${names}` };
    case "PTDH_END_SET": return { op: spec.op, what: dayText(b.endDay) };
    case "PTDH_RATE": return { op: spec.op, what: `${tdhText(b.value)} ${Number(b.matter) === 2 ? "NIC" : "REP"}${b.categoryName ? ` for ${b.categoryName}` : ""} to ${spec.name}, as ${spec.lender}'s` };
    default: return null;
  }
}
// The chain's pTDH refusals in words (identity.js refusalWords and
// resultWords), by code name (P65 10's codes).
export const PTDH_WORDS = {
  PTDH_CAP: "That's more than your TDH leaves for those votes.",
  PTDH_GRANT_ABSENT: "That proxy TDH is already gone.",
  PTDH_NOT_GRANTEE: "Neither this identity nor this wallet holds that proxy TDH.",
  PTDH_OUT_OF_SCOPE: "That TDH wasn't granted for this kind of rating.",
  PTDH_LAPSED: "That proxy TDH has reached its end date.",
  PTDH_GRANT_USED: "That's more than is left of the proxy TDH.",
  PTDH_NOT_LIVE: "That proxy TDH has already ended.",
  PTDH_NOT_PARTY: "Only the proxy or the identity that granted the proxy TDH can change it, and only the identity that granted it can make it last longer.",
  PTDH_SCOPE_TARGET: "A wave, decision or category it names is closed or doesn't exist.",
  PTDH_SCOPE_OVERLAP: "It names a wave and one of that wave's decisions. Name one or the other.",
  PTDH_TOO_MANY: "You have granted proxy TDH as many times as the chain allows, or they name as many waves and decisions as it allows. End one first.",
  PTDH_END_DAY: "The end date is outside what the chain allows: at most a year ahead, and at least 2 days ahead for new proxy TDH or 1 day for a new end date.",
  PTDH_SELF_GRANT: "You can't grant proxy TDH to your own identity or its wallets.",
  PTDH_GRANTEE_KIND: "That identity can't take proxy TDH.",
  PTDH_REDUCTION_UNDER_WAY: "Your proxy TDH is being cut after your TDH fell. Try again in a few minutes.",
  PTDH_RATING_NOT_OURS: "That rating was given another way, so this proxy TDH can't change it.",
  PTDH_VOTES_NOT_OPEN: "Proxy TDH for votes opens when the waves import finishes.",
  PTDH_CAP_REP: "That's more than your TDH leaves for REP.",
  PTDH_CAP_NIC: "That's more than your TDH leaves for NIC.",
  PTDH_CAP_WAVE_REP: "That's more than your TDH leaves for wave REP.",
};
// The same refusals in a record (records.js), as anyone reads them: by the
// result's code, what was refused, in the past and the third person.
export const PTDH_REFUSED = {
  "0x2801": "It asked for more TDH than the identity granting it has left for those votes.",
  "0x2802": "That proxy TDH no longer existed.",
  "0x2803": "The one who signed didn't hold that proxy TDH.",
  "0x2804": "That TDH wasn't granted for that kind of rating.",
  "0x2805": "That proxy TDH had reached its end date.",
  "0x2806": "It asked for more than was left of the proxy TDH.",
  "0x2807": "That proxy TDH had already ended.",
  "0x2808": "Only the proxy or the identity that granted the proxy TDH can change it, and only the identity that granted it can make it last longer.",
  "0x2809": "A wave, decision or category it named was closed or didn't exist.",
  "0x280a": "It named a wave and one of that wave's decisions.",
  "0x280b": "The identity granting it had already granted proxy TDH as many times as the chain allows, or named as many waves and decisions as it allows.",
  "0x280c": "Its end date was outside what the chain allows.",
  "0x280d": "The identity granting the proxy TDH named itself, or one of its own wallets, as the proxy.",
  "0x280e": "It named someone who can't take proxy TDH.",
  "0x280f": "The proxy TDH this identity had already granted was being cut, because its TDH fell.",
  "0x2810": "That rating was given another way, so proxy TDH couldn't change it.",
  "0x2811": "Proxy TDH for votes wasn't open yet: the waves import hadn't finished.",
  "0x2812": "It asked for more than the identity granting it has left for REP.",
  "0x2813": "It asked for more than the identity granting it has left for NIC.",
  "0x2814": "It asked for more than the identity granting it has left for wave REP.",
};
// A record's refusal for a pTDH type: the words of its result's code, or null.
export function ptdhRefused(t) {
  const c = t && t.result && typeof t.result.code === "string" ? t.result.code.toLowerCase() : "";
  return PTDH_REFUSED[c] || null;
}

// ---------------------------------------------------------------- proxy TDH in a signing request
// Giving proxy TDH and moving a proxy's end date under an identity's rules go
// out as signing requests (rule version 12: its money rule), which the
// rules' other signers read on Sign a request (cosign.js). Their page says
// what the signed body does, with the names the node gives for its ids,
// each id beside its name, so no one signs a proxy they can't read.
// `N`: the names read for the request (cosign.js signReads, ptdhNeeds):
// { ids: { [principalId]: the identity's JSON | false | "?" }, objects:
// { [waveId or decisionId]: { number } }, grant: the proxy an end date
// moves, as GET ptdh/grants/{grantId} answers it, false for none, "?"
// when the read failed; wallets: { [address]: the identity it belongs to,
// as GET identities/by-wallet answers, false for none, "?" } }.
export const PTDH_REQUEST_OPS = ["PTDH_GRANT", "PTDH_END_SET"];
const bodyOf = (d) => (d && d.typedData && d.typedData.message && d.typedData.message.body) || {};
const addressOfWord = (w) => "0x" + String(w || "").slice(-40).toLowerCase();
const principalOf = (d) => lc((d && d.principal && d.principal.id) || (d && d.typedData && d.typedData.message && d.typedData.message.header && d.typedData.message.header.principal) || "");
// A proxy's amounts as the chain reads them (ptdh_ops.rs PtdhGrant::amount
// and total): one shared by every recipient, or one each. { ok, each (a
// BigInt per recipient), total, shared (one amount), even (all the same) },
// or { ok: false, count, n } when the count is neither (check_grant
// refuses it, field 4) or an amount isn't a whole number.
export function amountsOf(b) {
  const gs = b.grantees || [], as = (b.amounts || []).map(big);
  const ok = gs.length > 0 && (as.length === 1 || as.length === gs.length) && as.every((x) => x !== null && x >= 0n);
  if (!ok) return { ok: false, count: as.length, n: gs.length };
  const each = gs.map((_, i) => (as.length === 1 ? as[0] : as[i]));
  return { ok: true, each, total: each.reduce((s, x) => s + x, 0n), shared: as.length === 1, even: each.every((x) => x === each[0]) };
}
// The reads a request's names need: { ids, waves, decisions, grant,
// wallets }; for a new end date, once its proxy is read, the proxy's giver,
// recipient (a wallet's identity too) and objects.
export function ptdhNeeds(d, N = {}) {
  const b = bodyOf(d);
  const out = { ids: [], waves: [], decisions: [], grant: null, wallets: [] };
  if (d && d.opName === "PTDH_GRANT") {
    out.ids = (b.grantees || []).filter((g) => Number(g.kind) === GRANTEE.IDENTITY && isId(g.id)).map((g) => lc(g.id));
    const sc = b.scope || {};
    out.waves = [...(sc.waves || []), ...(sc.repWaves || [])].filter(isId).map(lc);
    out.decisions = (sc.decisions || []).filter(isId).map(lc);
  }
  if (d && d.opName === "PTDH_END_SET" && isId(b.grantId)) {
    out.grant = lc(b.grantId);
    const gr = N.grant && typeof N.grant === "object" ? N.grant : null;
    if (gr && isId(gr.grantor)) out.ids.push(lc(gr.grantor));
    if (gr && gr.grantee && gr.grantee.kind === "identity" && isId(gr.grantee.principalId)) out.ids.push(lc(gr.grantee.principalId));
    if (gr && gr.grantee && gr.grantee.kind === "wallet" && isAddress(String(gr.grantee.wallet || ""))) {
      const w = lc(gr.grantee.wallet), v = (N.wallets || {})[w];
      out.wallets.push(w);
      if (v && typeof v === "object" && isId(v.principalId)) out.ids.push(lc(v.principalId));
    }
    const sc = (gr && gr.scope) || {};
    out.waves = [...(sc.waves || []), ...(sc.waveRepWaves || [])].filter(isId).map(lc);
    out.decisions = (sc.decisions || []).filter(isId).map(lc);
  }
  return out;
}
// One recipient, as a co-signer reads it: an identity by its handle with
// its ID beside it, a wallet whole and said to be a wallet.
export function granteeWords(g, N = {}) {
  if (Number(g.kind) === GRANTEE.WALLET) return tr`wallet ${addressOfWord(g.id)}, a wallet and not an identity: only that wallet can use it`;
  return identityWords(g.id, N);
}
const identityWords = (id, N = {}) => {
  const v = (N.ids || {})[lc(id)];
  if (v && typeof v === "object" && v.handle) return tr`${displayHandle(v.handle)} (identity ${lc(id)})`;
  if (v === false) return tr`identity ${lc(id)}, which this validator doesn't know`;
  return `identity ${lc(id)}${v === undefined ? " (its name is still being read)" : ""}`;
};
const shortGrantee = (g, N = {}) => {
  if (Number(g.kind) === GRANTEE.WALLET) return `wallet ${shortOf(addressOfWord(g.id))}`;
  const v = (N.ids || {})[lc(g.id)];
  return v && typeof v === "object" && v.handle ? displayHandle(v.handle) : `identity ${shortOf(g.id)}`;
};
const handleIn = (N) => (pid) => { const v = (N.ids || {})[lc(pid)]; return v && typeof v === "object" ? displayHandle(v.handle) || null : null; };
// The request in one sentence: the account (`who`, cosign.js
// accountWords), how much each, to whom; or the proxy's new end date.
export function ptdhRequestTitle(d, who, N = {}) {
  const b = bodyOf(d);
  if (d.opName === "PTDH_END_SET") return tr`Change when ${who}'s proxy TDH ends, to ${dayText(b.endDay)}.`;
  const gs = b.grantees || [];
  const a = amountsOf(b);
  if (!a.ok) return `Proxy TDH from ${who} that the chain would refuse: ${a.count} ${a.count === 1 ? "amount" : "amounts"} for ${a.n} ${a.n === 1 ? "recipient" : "recipients"}.`;
  if (!a.even) return tr`Grant different amounts of ${who}'s TDH as proxy TDH to ${gs.length} recipients, ${tdhText(a.total)} TDH in all, until ${dayText(b.endDay)}.`;
  const to = gs.length === 1 ? shortGrantee(gs[0], N) : `${gs.length} recipients`;
  return `Grant up to ${tdhText(a.each[0])} of ${who}'s TDH as proxy TDH${gs.length > 1 ? " to each of" : " to"} ${to}, until ${dayText(b.endDay)}.`;
}
// What the request does, line by line: every recipient with its own
// amount when they differ, how much in all, what for (Everything's warning
// whole), until when and what it changes; for a new end date, the proxy it
// moves, its giver and its end now. The lines are words, or { warn }.
export function ptdhRequestLines(d, N = {}) {
  const b = bodyOf(d);
  if (d.opName === "PTDH_END_SET") {
    const gr = N.grant;
    if (!gr || typeof gr !== "object") return [];
    const nameOf = handleIn(N);
    const to = partyWords(gr.grantee, nameOf);
    const toId = gr.grantee && gr.grantee.kind === "wallet" ? lc(gr.grantee.wallet) : lc(gr.grantee && gr.grantee.principalId);
    return [
      `The proxy TDH: ${tdhText(gr.amount)} TDH granted by ${identityWords(gr.grantor, N)} to ${to} (${gr.grantee && gr.grantee.kind === "wallet" ? "wallet" : "identity"} ${toId}), for ${scopeWords(gr.scope, N.objects || {})}. It ends on ${dayText(gr.endDay)} now.`,
      Number(b.endDay) === Number(gr.endDay) ? `After this it ends on ${dayText(b.endDay)}, the same day as now.` : `After this it ends on ${dayText(b.endDay)}, ${Number(b.endDay) > Number(gr.endDay) ? "later" : "sooner"} than now.`,
    ];
  }
  const gs = b.grantees || [];
  const a = amountsOf(b);
  const sc = scopeView(b.scope || { flags: 0 });
  const objects = N.objects || {};
  const out = [];
  if (!a.ok) {
    out.push(tr`Who gets it, ${gs.length} ${gs.length === 1 ? "recipient" : "recipients"}:`);
    gs.forEach((g, i) => out.push(`${i + 1}. ${granteeWords(g, N)}.`));
    const raw = (b.amounts || []).map((x) => (big(x) === null ? String(x) : tdhText(x)));
    out.push(tr`Amounts: ${listWords(raw)} TDH, ${a.count} for ${a.n} ${a.n === 1 ? "recipient" : "recipients"}.`);
    return out;
  }
  if (a.even) {
    out.push(gs.length === 1 ? tr`Who gets it: ${granteeWords(gs[0], N)}.` : tr`Who gets it, ${gs.length} recipients:`);
    if (gs.length > 1) gs.forEach((g, i) => out.push(`${i + 1}. ${granteeWords(g, N)}.`));
    out.push(tr`How much: up to ${tdhText(a.each[0])} TDH${gs.length > 1 ? ` each, ${tdhText(a.total)} TDH in all` : ""}.`);
  } else {
    out.push(tr`Who gets it, ${gs.length} recipients, each with its own amount:`);
    gs.forEach((g, i) => out.push(`${i + 1}. ${granteeWords(g, N)}: up to ${tdhText(a.each[i])} TDH.`));
    out.push(tr`How much: different amounts, ${tdhText(a.total)} TDH in all.`);
  }
  out.push(...lendSentences({ names: gs.map((g) => shortGrantee(g, N)), amount: a.each[0], each: a.even ? null : a.each, scope: sc, end: Number(b.endDay), objects }));
  if (sc.repCategories.length) out.push(tr`The ${sc.repCategories.length === 1 ? "category is" : "categories are"} named by ID: ${listWords(sc.repCategories.map((c) => c.id))}. This validator can't read a category's name from its ID: type the name below to check it, or ask whoever started this request.`);
  if (sc.unlimited) out.push({ warn: tr("Everything covers every use of proxy TDH. They can vote in every decision and give REP, NIC and wave REP for your identity, with up to the amount granted, until the end date. Sign only if you would trust them with all of that.") });
  return out;
}
// Why a proxy's request can't be signed here as it stands, or null: amounts
// the chain would refuse; for a new end date, its proxy not read yet
// (`wait`), not readable or gone, or one the chain refuses, in the order
// chain-exec handlers/ptdh.rs end_set checks: from an identity that is
// neither its giver nor its holder (for a wallet, the
// identity that wallet belongs to), whichever way the day moves
// (PTDH_NOT_PARTY, is_party); a proxy already ended (PTDH_NOT_LIVE); one
// whose end day has come (PTDH_LAPSED); made to last longer by any but its
// giver (PTDH_NOT_PARTY); a new day outside N + 1 to N + 366 (PTDH_END_DAY,
// R2). N, today's TDH day, is the giver's as the node gives it (an
// identity's level.tdhDay, the day the proxy TDH screens count from).
// { words, wait }.
export function ptdhRequestStop(d, N = {}) {
  const b = bodyOf(d);
  if (d.opName === "PTDH_GRANT") {
    const a = amountsOf(b);
    return a.ok ? null : { words: tr`This request has ${a.count} ${a.count === 1 ? "amount" : "amounts"} for ${a.n} ${a.n === 1 ? "recipient" : "recipients"}. The chain takes one amount for all of them or one for each, so it would refuse this. Don't sign it.` };
  }
  if (d.opName !== "PTDH_END_SET") return null;
  const gr = N.grant;
  if (gr === undefined) return { words: tr("Reading the proxy TDH this changes…"), wait: true };
  if (gr === "?") return { words: tr("This validator couldn't read the proxy TDH this changes, so it can't be signed yet. It asks again in a moment.") };
  if (!gr || typeof gr !== "object") return { words: tr`This validator can't find the proxy TDH with ID ${lc(b.grantId)}, so the chain would refuse this change.` };
  const p = principalOf(d);
  const lender = same(gr.grantor, p);
  if (!lender) {
    const g = gr.grantee || {};
    const bound = g.kind === "wallet" ? (N.wallets || {})[lc(g.wallet)] : null;
    if (g.kind === "wallet" && bound === undefined) return { words: tr("Checking the identity of the wallet that holds this proxy TDH…"), wait: true };
    if (g.kind === "wallet" && bound === "?") return { words: tr("This validator couldn't read the identity of the wallet that holds this proxy TDH, so this change can't be signed yet. It asks again in a moment.") };
    const holds = g.kind === "wallet" ? !!(bound && typeof bound === "object" && same(bound.principalId, p)) : same(g.principalId, p);
    if (!holds) {
      const holder = g.kind === "wallet" ? `wallet ${lc(g.wallet)}${bound && typeof bound === "object" ? `, or the identity it belongs to, ${identityWords(bound.principalId, N)}` : ""}` : identityWords(g.principalId, N);
      return { words: tr`Only the identity that granted this proxy TDH, ${identityWords(gr.grantor, N)}, or the proxy, ${holder}, can change when it ends, so the chain would refuse this change.` };
    }
  }
  if (gr.status === "ended") return { words: tr("This proxy TDH has already ended, so the chain would refuse this change.") };
  // today's TDH day, from the giver's identity once it is read: none when
  // the node doesn't know the giver, or holds no TDH figures for today
  // (its `level` null); either way nothing here can be checked, so Sign
  // stays off
  const lenderRead = (N.ids || {})[lc(gr.grantor)];
  if (lenderRead === undefined) return { words: tr("Reading today's TDH day…"), wait: true };
  if (lenderRead === "?") return { words: tr`This validator couldn't read the identity that granted this proxy TDH, ${lc(gr.grantor)}, so it can't check this change yet. It asks again in a moment.` };
  if (lenderRead === false) return { words: tr`This validator doesn't know the identity that granted this proxy TDH, ${lc(gr.grantor)}, so it can't check this change.` };
  const n = tdhDayIn(N, gr.grantor);
  if (n === null) return { words: tr("This validator doesn't have today's TDH day yet, so it can't check this change. Try again later.") };
  const was = Number(gr.endDay), e = Number(b.endDay);
  if (was !== 0 && was <= n) return { words: tr`This proxy TDH's end day, ${dayText(was)}, has come, so it can't be changed any more and the chain would refuse this change.` };
  if (!lender && was !== 0 && (e === 0 || e > was)) {
    return { words: tr`Only the identity that granted this proxy TDH, ${identityWords(gr.grantor, N)}, can make it last longer, so the chain would refuse this change.` };
  }
  if (!(e >= n + 1 && e <= n + MAX_END_DAYS)) {
    return { words: tr`Proxy TDH's new end day must be from ${dayText(n + 1)} to ${dayText(n + MAX_END_DAYS)}, so the chain would refuse ${e === 0 ? "proxy TDH with no end day" : dayText(e)}.` };
  }
  return null;
}
// Today's TDH day as the node gives it with an identity (level.tdhDay), or
// null when it isn't read or the identity has no level.
function tdhDayIn(N, id) {
  const v = (N.ids || {})[lc(id)];
  const day = v && typeof v === "object" && v.level ? Number(v.level.tdhDay) : NaN;
  return Number.isInteger(day) && day > 0 ? day : null;
}
// What the wallet shows for the body, line by line, and what each means
// (cosign.js checkLines): [field, value, meaning]. A recipient's own
// amount sits beside it.
export function ptdhRequestCheck(d, N = {}) {
  const b = bodyOf(d);
  const tail = (x) => `…${String(x || "").slice(-4).toLowerCase()}`;
  if (d.opName === "PTDH_END_SET") {
    const gr = N.grant && typeof N.grant === "object" ? N.grant : null;
    return [["grantId", tail(b.grantId), gr ? `the ${tdhText(gr.amount)} proxy TDH granted by ${lenderWords(gr, handleIn(N))} to ${partyWords(gr.grantee, handleIn(N))}` : `the proxy TDH ${lc(b.grantId)}`],
      ["endDay", String(b.endDay), `${dayText(b.endDay)}, the day it ends`]];
  }
  const sc = b.scope || { flags: 0 };
  const objects = N.objects || {};
  const lines = [["flags", String(sc.flags), flagsMeaning(sc)]];
  for (const c of sc.categories || []) lines.push(["categories", tail(c), tr`REP in the category with ID ${lc(c)}`]);
  for (const w of sc.repWaves || []) lines.push(["repWaves", tail(w), tr`wave REP in ${objectWords("wave", w, objects)}`]);
  for (const w of sc.waves || []) lines.push(["waves", tail(w), tr`votes in ${objectWords("wave", w, objects)}`]);
  for (const x of sc.decisions || []) lines.push(["decisions", tail(x), tr`votes in ${objectWords("decision", x, objects)}`]);
  lines.push(["endDay", String(b.endDay), `${dayText(b.endDay)}, the day it ends`]);
  const gs = b.grantees || [];
  const a = amountsOf(b);
  const own = a.ok && !a.shared;
  gs.forEach((g, i) => {
    lines.push(["kind", String(g.kind), Number(g.kind) === GRANTEE.IDENTITY ? "an identity" : "a wallet"]);
    lines.push(["id", tail(g.id), shortGrantee(g, N)]);
    if (own) lines.push(["amounts", String(a.each[i]), tr`${tdhText(a.each[i])} TDH for ${shortGrantee(g, N)}`]);
  });
  if (a.ok && a.shared) lines.push(["amounts", String(a.each[0]), tr`${tdhText(a.each[0])} TDH${gs.length > 1 ? " for each" : ""}`]);
  if (!a.ok) for (const x of b.amounts || []) lines.push(["amounts", String(x), tr`one of ${a.count} amounts for ${a.n} recipients, which the chain refuses`]);
  return lines;
}
