import { tr } from "./language.js";
// The 6529 wallet's talk with this validator (wallet.js draws the screens):
// what this computer remembers of its wallets, the chain's reads, and the
// draft, approve and submit pipeline for passkey and recovery-code signers.
//
// Routes. Drafts and submits go through the identity routes the Identity
// page already uses (`/api/v1/chain/id/draft`, `/submit`, `/tx/{id}`),
// with keyType 5 and 6 signers (chain-api draft.rs, wallet drafts). Two routes are new:
//   GET  /api/v1/chain/id/wallets/{address}   a wallet's rules, lock, bucket, waiting change
//                                             (API mode's /v1/wallets/{W})
//   POST /api/v1/chain/id/hold                a signed payment the node sends at its time
//                                             (not served yet: the page sends it while open)
// What this computer remembers (its passkeys' credential ids and public
// keys, names, saved recipients) goes to the validator's own memory
// (`POST /api/v1/ui {wallets}`, node-ui memory.rs, not yet there) and,
// until it is, to this browser's storage. A lost record is found again
// from one approval (passkey.js findPasskey).

import { getJson, postJson, store } from "./lib.js";
import { eip712Digest, txTypeOf, opCodeOf, TX_HEADER, TX_TYPES, TX_TYPES_V2, CHAMPION_FORMS, championReview, STRUCT_OPTIONAL, MAINNET_NETWORK_ID, MAX_WINDOW_MS, MIN_WAITING, WAITING_DAYS, HELD_FROM_RULE_VERSION, SIGN_FIRST_ONLY } from "./chain.js";
import { approve, recoverySigner, sortIds, BROWSER_WORDS } from "./passkey.js";
import { fromHex } from "./p256.js";
import { meets, runOf, wordAddress, MONEY, POLICY, RECOVERY, STOP } from "./wallet-rules.js";

// The app's currency, in every sentence that names it (wallet-words.js
// re-exports it).
export const CUR = "$fake6529";

export const ID_API = "/api/v1/chain/id";
export const DRAFT = `${ID_API}/draft`;
export const SUBMIT = `${ID_API}/submit`;
export const WALLETS = `${ID_API}/wallets`;
export const HOLD = `${ID_API}/hold`;
// The at-name's limits from the head's rules (the spec writer's read, a
// branch from the 0.31.0 merge): {minTdh, seasonDays, claimWaitDays,
// shortNamesOpen, minLength}, or null before rule version 8.
export const HANDLE_RULES = `${ID_API}/handle-rules?at=head`;
export const OP = {
  IDENTITY_CREATE: 0x0101, HANDLE_CLAIM: 0x0103, POLICY_SET: 0x0105, RECOVERY_START: 0x0106, POLICY_CANCEL: 0x010b,
  WALLET_LOCK: 0x0140, CAPABILITY_REVOKE: 0x0303, BALANCE_TRANSFER: 0x0901, PENDING_CLAIM: 0x0903,
};
// WALLET_LOCK's actions as the node's tx view names them (chain-api
// tx_ops.rs wallet_lock: `op.action`); its body says 1 and 2.
export const LOCK_ACTION = { on: "lock", off: "unlock" };
export const ROLE = { SIGNER: 0, COSIGNER: 2, JOINER: 4, NEW_SIGNER: 6 };   // NEW_SIGNER: in rule version 9's wallet rules
// Lanes (DESIGN B4): recoveries, stops and locks on 8 to 15, so a phone
// thief can't use up their nonce; held payments on a lane of their own.
// The phone's solo stop goes on a lane of its own among 0 to 7 (not a safety
// lane: DESIGN 12:22).
// A lock sent beside a recovery takes a second safety lane, so neither waits
// on the other's nonce.
export const LANE = { EVERYDAY: 0, SOLO_STOP: 2, HELD: 3, SAFETY: 8, SAFETY_LOCK: 9 };
const lc = (a) => String(a || "").toLowerCase();

// ---------------------------------------------------------------- what this computer remembers
const KEY = "6529.wallets.v1";
// The family pack: where this computer signs for two or more identities,
// each one's wallets are its own, in this browser and on the node. The
// identity the switch picks (family.js PICK) keeps them by its address; the
// first keeps the record it always had (KEY here, `wallets` on the node),
// which a release before 0.31.7 reads. Each record names its owner, the
// identity's address: when another identity becomes first (a Remove, or the
// node naming another first), the old first's record moves to its own
// address and the new first's comes up (ownRecords; memory.rs owned on the
// node). Anyone who uses this computer can still pick any identity.
const PICK = "validator.account";
// The identities here, the first first: the status's list with two or
// more, else its one identity; none before the node knows it.
export function identitiesHere(S) {
  const st = S && S.status;
  const list = (st && st.accounts) || [];
  if (list.length >= 2) return list;
  return st && st.account && st.account.address ? [st.account] : [];
}
const holds = (i, a) => !!i && !!a && [i.address, ...(i.wallets || [])].some((w) => lc(w) === lc(a));
const identityOf = (S, a) => identitiesHere(S).find((i) => holds(i, a)) || null;
export function walletIdentity(S) {
  const list = (S && S.status && S.status.accounts) || [];
  if (list.length < 2) return null;
  const p = lc(store(PICK));
  if (!p || p === "all") return null;
  const a = list.find((x) => [x.address, ...(x.wallets || [])].some((w) => lc(w) === p)) || list[0];
  return lc(a.address) === lc(list[0].address) ? null : lc(a.address);
}
// Whose record the pages read now: the picked identity's address, the
// first's for the first, for All identities and with one identity; null
// before the node knows its identity.
export function whose(S) {
  const first = identitiesHere(S)[0];
  return walletIdentity(S) || (first ? lc(first.address) : null);
}
// The identity the last read or save was for, whose copy this browser reads.
let scope = null;
const keyNow = () => (scope ? `${KEY}.${scope}` : KEY);
const readJson = (k) => { try { return JSON.parse(store(k) || "null"); } catch (_) { return null; } };
// This browser's copies as owned by the identities here: KEY is the first
// identity's, named by its address; each other identity's sits under its
// current address. A copy without an owner (from before 0.31.7) is the
// first's. A KEY copy another identity owns (the first was removed, or the
// node named another first) moves under its owner's address, and the first
// identity's own copy comes up into KEY; it has none, KEY is empty.
export function ownRecords(S) {
  const here = identitiesHere(S);
  const first = here[0];
  if (!first) return;
  const f = lc(first.address);
  for (const id of here.slice(1)) {
    const k = `${KEY}.${lc(id.address)}`;
    if (store(k)) continue;
    const old = (id.wallets || []).map((w) => `${KEY}.${lc(w)}`).find((x) => x !== k && store(x));
    if (old) { store(k, store(old)); store(old, null); }
  }
  const rec = readJson(KEY);
  const o = rec && typeof rec === "object" ? lc(rec.owner) : "";
  if (rec && typeof rec === "object" && (!o || holds(first, o))) {
    if (o !== f) store(KEY, JSON.stringify({ ...rec, owner: f }));
    return;
  }
  if (rec && typeof rec === "object") {
    const at = lc((identityOf(S, o) || { address: o }).address);
    store(`${KEY}.${at}`, JSON.stringify({ ...rec, owner: at }));
  }
  const mine = [first.address, ...(first.wallets || [])].map((w) => `${KEY}.${lc(w)}`).find((k) => store(k));
  const up = mine ? readJson(mine) : null;
  store(KEY, up && typeof up === "object" ? JSON.stringify({ ...up, owner: f }) : null);
  if (mine) store(mine, null);
}
// The node's record of the identity `who` (an address; null: the record
// the node keeps first): `wallets` where its owner is that identity, else
// its record among `identity_wallets`.
function nodeRecord(S, who) {
  const sess = S && S.session;
  if (!sess) return null;
  if (!who) return sess.wallets || null;
  const me = identityOf(S, who) || { address: who, wallets: [] };
  const owner = sess.wallets_owner;
  if (sess.wallets && (owner ? holds(me, owner) : !walletIdentity(S))) return sess.wallets;
  const all = sess.identity_wallets || {};
  const k = Object.keys(all).find((x) => holds(me, x));
  return k ? all[k] : null;
}
// Whether the wallet pages' state (S.wl) is the picked identity's: a state
// made without a scope is the first identity's, as before 0.31.7, and one
// whose memory names another owner (the first identity changed) isn't.
export const wlIsPicked = (S) => !!(S && S.wl) && (S.wl.scope || null) === walletIdentity(S)
  && !(S.wl.mem && S.wl.mem.owner && whose(S) && lc(S.wl.mem.owner) !== whose(S));
// This browser keeps the whole record (activity, held transactions, a
// sign-up in progress, the wallets it helps); the node keeps its public part
// (S4): each wallet's
// address, at-name, signers and recipients. Loading merges the node's into the
// browser's by wallet address, so another browser gets the public part and
// this one keeps the rest.
export function loadMemory(S) {
  ownRecords(S);
  scope = walletIdentity(S);
  const who = whose(S);
  const mine = ownMemory();
  const fromNode = nodeRecord(S, who);
  const m = fromNode && typeof fromNode === "object" && Array.isArray(fromNode.wallets) ? mergeMemory(mine, fromNode) : mine;
  return who ? { ...m, owner: who } : m;
}
// Where this browser keeps the identity `who`'s copy: KEY for the first
// identity (or while the identities aren't known), else KEY.<its address>.
function keyOf(S, who) {
  const first = identitiesHere(S)[0];
  return !who || !first || holds(first, who) ? KEY : `${KEY}.${lc((identityOf(S, who) || { address: who }).address)}`;
}
const recordAt = (k) => { const m = readJson(k); return m && typeof m === "object" && Array.isArray(m.wallets) ? m : { ...(m && typeof m === "object" ? m : {}), wallets: [] }; };
// The memory of the identity `who` (an address), whichever identity the
// switch picks now: a wallet flow that began under one identity reads it
// after its waits, and saveMemory saves it to that identity (its `owner`).
export function memoryOf(S, who) {
  ownRecords(S);
  const fromNode = nodeRecord(S, who);
  const mine = recordAt(keyOf(S, who));
  const m = fromNode && typeof fromNode === "object" && Array.isArray(fromNode.wallets) ? mergeMemory(mine, fromNode) : mine;
  return who ? { ...m, owner: lc(who) } : m;
}
// This browser's own record, from its own storage, never merged with the
// node's copy. A signer the node's copy brought in carries `fromNode` and
// is never one this browser knows (E33: trustedRules).
export function ownMemory() {
  let mine;
  try { mine = JSON.parse(store(keyNow()) || "null"); } catch (_) { mine = null; }
  if (!mine || typeof mine !== "object" || !Array.isArray(mine.wallets)) mine = { ...(mine && typeof mine === "object" ? mine : {}), wallets: [] };
  return mine;
}
// The signers of a wallet record this browser knows itself: those it
// saved, never those the node's copy brought in.
export const knownSigners = (w) => ((w && w.signers) || []).filter((x) => x && !x.fromNode && typeof x.keyAddress === "string");
export function mergeMemory(mine, node) {
  const byAddr = (list, key) => {
    const out = [], seen = new Map();
    for (const x of list) {
      const k = lc(x && x[key]);
      if (!k) continue;
      if (seen.has(k)) out[seen.get(k)] = { ...out[seen.get(k)], ...x };
      else { seen.set(k, out.length); out.push(x); }
    }
    return out;
  };
  const wallets = [...(mine.wallets || [])];
  // a signer only the node's copy names is marked so: never one this
  // browser knows; one this browser saved keeps no mark
  const theirs = (list) => (list || []).filter((x) => x && typeof x === "object").map((x) => ({ ...x, fromNode: true }));
  const ours = (list) => (list || []).map((x) => { if (!x || typeof x !== "object") return x; const { fromNode, ...rest } = x; return fromNode ? x : rest; });
  for (const nw of node.wallets || []) {
    if (!nw || !nw.address) continue;
    const i = wallets.findIndex((w) => lc(w.address) === lc(nw.address));
    // a wallet only the node's copy knows: its public part alone, its
    // signers marked as the node's; nothing else of it counts here
    if (i < 0) { wallets.push({ address: nw.address, handle: nw.handle || null, ...(nw.name ? { name: nw.name } : {}), signers: theirs(nw.signers), recipients: Array.isArray(nw.recipients) ? nw.recipients : [] }); continue; }
    const w = wallets[i];
    const own = new Set((w.signers || []).filter((x) => x && !x.fromNode).map((x) => lc(x.keyAddress)));
    wallets[i] = {
      ...w,
      handle: w.handle || nw.handle || null,
      ...(w.name || nw.name ? { name: w.name || nw.name } : {}),
      // the node's first, this browser's over them: its labels are the person's own
      signers: byAddr([...theirs(nw.signers), ...ours(w.signers)], "keyAddress").map((x) => {
        if (!own.has(lc(x.keyAddress))) return x;
        const { fromNode, ...rest } = x;
        return rest;
      }),
      recipients: byAddr([...(nw.recipients || []), ...(w.recipients || [])], "address"),
    };
  }
  // a sign-up in progress: the node's word once it keeps one, so every window
  // of this node sees the same; but a sign-up this browser holds the passkey
  // for and didn't end itself stays this browser's, whatever the node keeps
  // (a save to the node that failed, another window that saved first, or
  // made a wallet of its own there), and the node's record never brings
  // back one this browser ended (a stale tab's save reached it)
  const ownLive = mine.pending && mine.pending.address && holdsPasskey(mine, mine.pending.address) && !endedHere(mine, mine.pending);
  const nodeLive = node.pending && !endedHere(mine, node.pending) ? node.pending : null;
  return { ...mine, wallets, ...("pending" in node ? { pending: ownLive ? mine.pending : nodeLive } : {}) };
}
// Whether this browser itself saved a passkey for wallet `a` (not one only the
// node's copy names): the only place its sign-up can be finished.
export function holdsPasskey(mem, a) {
  const w = ((mem && mem.wallets) || []).find((x) => x && lc(x.address) === lc(a));
  return !!(w && (w.signers || []).some((x) => x && x.keyType === 6 && !x.fromNode));
}
// A sign-up ended here (done, or given up): null, and which one and when,
// so neither this browser's stored copy nor another tab's save brings it
// back; one started again later is a new one.
export const clearPending = (mem) => ({ ...mem, pending: null, pendingCleared: mem && mem.pending && mem.pending.address ? { address: lc(mem.pending.address), at: Date.now() } : (mem && mem.pendingCleared) || null });
// A sign-up set (started, or taken up again): the record, and no mark of an
// earlier one ended, so the guards below keep it.
export const setPending = (mem, address, startedMs = Date.now()) => ({ ...mem, pending: { address, startedMs }, pendingCleared: null });
// Whether this browser ended sign-up `p` itself: its mark names that wallet,
// set at or after the sign-up started (an older mark, a bare address, is an
// earlier sign-up's).
export function endedHere(mem, p) {
  const m = mem && mem.pendingCleared;
  if (!m || !p || !p.address) return false;
  const at = typeof m === "object" ? Number(m.at) : 0;
  return lc(typeof m === "object" ? m.address : m) === lc(p.address) && at >= Number(p.startedMs || 0);
}
// What the node keeps (S4): this shape only, anything else refused. Names
// that could read as a code or a key aren't sent at all.
const HEX40 = /^0x[0-9a-fA-F]{40}$/;
export function nameOk(t) {
  if (typeof t !== "string" || !t || t.length > 40 || /[\u0000-\u001f\u007f]/.test(t)) return false;
  const bare = t.replace(/[\s-]+/g, "");
  if ((bare.match(/[0-9A-Za-z]{16,}/g) || []).some((run) => /[0-9]/.test(run))) return false;
  return !/[0-9a-fA-F]{32}/.test(t);
}
export function projectMemory(mem) {
  const nm = (t) => (nameOk(t) ? t : undefined);
  const signer = (x) => {
    if (!x || ![1, 5, 6].includes(x.keyType) || !HEX40.test(String(x.keyAddress || ""))) return null;
    const o = { keyType: x.keyType, keyAddress: lc(x.keyAddress) };
    if (nm(x.label)) o.label = x.label;
    if (typeof x.contact === "boolean") o.contact = x.contact;
    if (Number.isFinite(x.createdMs)) o.createdMs = x.createdMs;
    if (x.keyType === 6) {
      if (typeof x.credentialId === "string" && /^[0-9a-fA-F]+$/.test(x.credentialId) && x.credentialId.length % 2 === 0) o.credentialId = "0x" + x.credentialId.toLowerCase();
      else if (typeof x.credentialId === "string" && /^(0x[0-9a-fA-F]+|[A-Za-z0-9_-]+)$/.test(x.credentialId)) o.credentialId = x.credentialId;
      if (/^0x[0-9a-fA-F]{1,64}$/.test(String(x.x || "")) && /^0x[0-9a-fA-F]{1,64}$/.test(String(x.y || ""))) { o.x = x.x; o.y = x.y; }
      if (typeof x.rpId === "string" && /^[a-z0-9.-]{1,253}$/i.test(x.rpId)) o.rpId = x.rpId;
      if (x.aaguid === null || (typeof x.aaguid === "string" && /^[0-9a-fA-F-]{32,36}$/.test(x.aaguid))) o.aaguid = x.aaguid;
      if (typeof x.synced === "boolean") o.synced = x.synced;
    }
    return o;
  };
  const recipient = (x) => {
    if (!x || !HEX40.test(String(x.address || ""))) return null;
    const o = { address: lc(x.address), name: nm(x.name) || null };
    if (Number.isFinite(x.savedMs)) o.savedMs = x.savedMs;
    return o;
  };
  return {
    wallets: (mem.wallets || []).filter((w) => w && HEX40.test(String(w.address || ""))).slice(0, 8).map((w) => {
      const o = { address: lc(w.address), handle: nm(w.handle) || null };
      if (w.name !== undefined) o.name = nm(w.name) || null;
      o.signers = (w.signers || []).map(signer).filter(Boolean).slice(0, 16);
      o.recipients = (w.recipients || []).map(recipient).filter(Boolean).slice(0, 64);
      return o;
    }),
    // a sign-up in progress: its wallet's address and when it started; null
    // once it is done or given up
    pending: mem.pending && HEX40.test(String(mem.pending.address || "")) ? { address: lc(mem.pending.address), startedMs: Number.isSafeInteger(Number(mem.pending.startedMs)) && Number(mem.pending.startedMs) >= 0 ? Number(mem.pending.startedMs) : 0 } : null,
  };
}
// This browser's copy: the oldest records and settled held transactions go
// first. Public records only: credential ids, public keys, key addresses,
// names, signed transactions; never a code.
export const MEMORY_MOST = 30 * 1024;
// What a wallet record keeps of what it took off: request marks taken off
// by wallet.js unmarkRequest (`unmarked`: {txId, at}), and held
// transactions cancelled or sent (`doneHeld`: txIds), so another tab's
// older copy, saved later, doesn't put them back (mergeStored), and held
// transactions a page here posted itself (`postedHeld`: txIds), so a node's
// cancel is never read as stopping that copy too (wallet.js pagePosted).
export const TOMB_MOST = 100;
// A held transaction this page is handing to the node: `handing` (when it
// started) later than `handOut` (when the node's answer was definite).
export const handingActive = (x) => !!x && Number(x.handing) > Number(x.handOut || 0);
// A Send now under way: `resending` (when it began) later than `resendOut`
// (when it stopped without sending), and begun within RESEND_OPEN_MS: one
// whose page closed before it sent or stopped is over by then. Once it
// goes, `attempted` stands.
export const RESEND_OPEN_MS = 5 * 60_000;
export const resendActive = (x) => !!x && Number(x.resending) > Number(x.resendOut || 0) && Date.now() - Number(x.resending) < RESEND_OPEN_MS;
// Tombstones, one per txId with its latest time, oldest first, at most
// TOMB_MOST.
export function tombsOf(list) {
  const at = new Map();
  for (const x of list || []) if (x && x.txId) at.set(lc(x.txId), Math.max(at.get(lc(x.txId)) || 0, Number(x.at) || 0));
  return [...at].map(([txId, t]) => ({ txId, at: t })).sort((a, b) => a.at - b.at).slice(-TOMB_MOST);
}
// The stored copy, or null when this browser's storage can't be read (a
// private window, blocked site data).
export function storedMemory() {
  try { const raw = window.localStorage.getItem(keyNow()); return raw ? JSON.parse(raw) : { wallets: [] }; } catch (_) { return null; }
}
export function fitMemory(mem) {
  const size = (m) => new TextEncoder().encode(JSON.stringify(m)).length;
  const done = (w) => (w.held || []).filter((x) => x && (x.cancelled || x.sentByPage) && x.txId).map((x) => lc(x.txId));
  const posted = (w) => (w.held || []).filter((x) => x && (x.attempted || x.sentByPage) && x.txId).map((x) => lc(x.txId));
  let m = { ...mem, wallets: (mem.wallets || []).map((w) => ({ ...w, held: (w.held || []).filter((x) => !x.cancelled && !x.sentByPage).map(({ posting, asking, ...x }) => x), activity: (w.activity || []).slice(0, 30),
    ...(done(w).length || w.doneHeld ? { doneHeld: [...new Set([...(w.doneHeld || []), ...done(w)])].slice(-TOMB_MOST) } : {}),
    ...(posted(w).length || w.postedHeld ? { postedHeld: [...new Set([...(w.postedHeld || []), ...posted(w)])].slice(-TOMB_MOST) } : {}) })) };
  while (size(m) > MEMORY_MOST && m.wallets.some((w) => (w.activity || []).length)) {
    m = { ...m, wallets: m.wallets.map((w) => ({ ...w, activity: (w.activity || []).slice(0, Math.max(0, (w.activity || []).length - 5)) })) };
  }
  return m;
}
// A tab's memory, saved over the stored copy another tab may have saved
// since this tab read it: nothing the stored copy holds is lost. Payment
// records are kept by txId (the one further along wins: in a block, then
// settled, then refused, then gone, then sent, then held); a request mark
// comes off only where unmarkRequest took it off after the mark was made
// (`unmarked`), and one put back later (its payment in a block after all,
// `back`) stays; held transactions are kept by txId, flags joined, unless
// cancelled or sent (`doneHeld`).
const stepOf = (x) => (!x ? -1 : x.state === "in" ? 6 : x.settled || x.state === "cancelled" ? 5 : x.state === "failed" ? 4 : x.state === "gone" ? 3 : x.state ? 2 : 1);
const txOf = (x) => (x && x.txId ? lc(x.txId) : null);
// Which of two copies of one record is further along. A record sent again
// after it was gone (the sign-up's rules sent again: wallet.js
// resendRules) is "sent" with a newer sentAt than its "gone" copy, and
// that copy is the one further along; an older "sent" copy (from before it
// was gone) has the same sentAt or an older one, so it never is. Payments
// are never sent again this way, and keep the plain order, as every other
// pair does: settled, cancelled, in a block or refused there stay ahead.
// This holds only while a "gone" record keeps the sentAt it was sent with:
// nothing may stamp sentAt anew when it marks a record gone.
const sentAgain = (x, y) => x.kind !== "payment" && x.state === "sent" && !x.settled && y.state === "gone" && !y.settled && Number(x.sentAt) > Number(y.sentAt || 0);
const ahead = (x, y) => (sentAgain(x, y) ? true : sentAgain(y, x) ? false : stepOf(x) > stepOf(y));
function mergeWallet(mine, old) {
  const tombs = tombsOf([...(old.unmarked || []), ...(mine.unmarked || [])]);
  const tombAt = new Map(tombs.map((x) => [x.txId, x.at]));
  const doneHeld = [...new Set([...(old.doneHeld || []), ...(mine.doneHeld || [])].map(lc))];
  const postedHeld = [...new Set([...(old.postedHeld || []), ...(mine.postedHeld || [])].map(lc))];
  const best = new Map();
  for (const x of [...(mine.activity || []), ...(old.activity || [])]) {
    const k = txOf(x);
    if (k && (!best.has(k) || ahead(x, best.get(k)))) best.set(k, x);
  }
  const activity = [];
  const seen = new Set();
  for (const x of [...(mine.activity || []), ...(old.activity || [])]) {
    const k = txOf(x);
    if (!k) { if ((mine.activity || []).includes(x)) activity.push(x); continue; }
    if (!seen.has(k)) { seen.add(k); activity.push(best.get(k)); }
  }
  activity.sort((a, b) => Number(b.at || b.sentAt || 0) - Number(a.at || a.sentAt || 0));
  // one copy of each mark, the one put back latest
  const byMark = new Map();
  for (const x of [...(mine.paidRequests || []), ...(old.paidRequests || [])]) {
    if (!x) continue;
    const k = txOf(x) || `${lc(x.id)}|${x.at}`;
    const y = byMark.get(k);
    if (!y || Number(x.back || 0) > Number(y.back || 0)) byMark.set(k, x);
  }
  const marks = [...byMark.values()].filter((x) => {
    const off = txOf(x) ? tombAt.get(txOf(x)) : undefined;
    return off === undefined || Number(x.back) > off;
  });
  const held = [];
  const heldAt = new Map();
  for (const x of [...(mine.held || []), ...(old.held || [])]) {
    const k = txOf(x);
    if (!k || doneHeld.includes(k)) continue;
    const y = heldAt.get(k);
    if (y) {
      for (const f of ["cancelled", "sentByPage", "attempted", "byNode", "noRoute", "selfSend"]) if (x[f]) y[f] = true;
      for (const f of ["handing", "handOut", "cancelling", "resending", "resendOut"]) if (Number(x[f]) > Number(y[f] || 0)) y[f] = x[f];
      if (x.lastState && !y.lastState) y.lastState = x.lastState;
      continue;
    }
    const z = { ...x };
    heldAt.set(k, z);
    held.push(z);
  }
  // each list only where either copy has it, so a record keeps its shape
  const has = (f) => mine[f] !== undefined || old[f] !== undefined;
  return { ...old, ...mine, ...(has("activity") ? { activity } : {}), ...(has("paidRequests") ? { paidRequests: marks } : {}), ...(has("held") ? { held } : {}),
    ...(tombs.length ? { unmarked: tombs } : {}), ...(doneHeld.length ? { doneHeld: doneHeld.slice(-TOMB_MOST) } : {}),
    ...(postedHeld.length ? { postedHeld: postedHeld.slice(-TOMB_MOST) } : {}) };
}
export function mergeStored(mine, stored) {
  if (!stored || !Array.isArray(stored.wallets) || !stored.wallets.length) return mine;
  // never another identity's copy
  if (mine && mine.owner && stored.owner && lc(mine.owner) !== lc(stored.owner)) return mine;
  const wallets = (mine.wallets || []).map((w) => { const o = stored.wallets.find((x) => x && lc(x.address) === lc(w.address)); return o ? mergeWallet(w, o) : w; });
  // a wallet another tab added stays (this tab's own first, so the one it
  // shows stays first)
  const added = stored.wallets.filter((o) => o && o.address && !(mine.wallets || []).some((w) => lc(w.address) === lc(o.address)));
  const out = { ...stored, ...mine, wallets: [...wallets, ...added] };
  // a sign-up another tab started stays, unless this tab ended that very one
  if (!mine.pending && stored.pending && stored.pending.address && !endedHere(mine, stored.pending)) out.pending = stored.pending;
  // and one another tab ended stays ended, with its mark, when a tab that
  // still holds it saves (one started again later is a new one)
  if (mine.pending && endedHere(stored, mine.pending)) { out.pending = null; out.pendingCleared = stored.pendingCleared; }
  return out;
}
// A memory is saved to the identity it was read for (its `owner`, from
// loadMemory or memoryOf), not to whichever the switch picks when the save
// comes: a flow that waited on the node or a passkey while the switch
// changed, in this tab or another, still saves to the identity it began
// under. A memory without one is the picked identity's.
export async function saveMemory(S, mem) {
  ownRecords(S);
  const who = mem && mem.owner ? lc(mem.owner) : whose(S);
  const k = keyOf(S, who);
  const id = k === KEY ? null : k.slice(KEY.length + 1);
  if (who === whose(S)) scope = walletIdentity(S);
  mem = fitMemory(mergeStored(who ? { ...mem, owner: who } : mem, recordAt(k)));
  store(k, JSON.stringify(mem));
  const pub = projectMemory(mem);
  const sess = S && S.session;
  if (sess && id) sess.identity_wallets = { ...(sess.identity_wallets || {}), [id]: pub };
  else if (sess) { sess.wallets = pub; if (who) sess.wallets_owner = who; }
  try {
    const r = await postJson("/api/v1/ui", who ? { wallets: pub, identity: who } : { wallets: pub });
    // the node's answer is its whole memory: the records as it owns them
    if (r && sess && typeof r === "object" && "key_names" in r) {
      sess.wallets = r.wallets || null;
      sess.wallets_owner = r.wallets_owner || null;
      sess.identity_wallets = r.identity_wallets || {};
    } else if (r && sess && id) sess.identity_wallets = r.identity_wallets || {};
    else if (r && r.wallets && sess) sess.wallets = r.wallets;
  } catch (_) { /* the node refused or isn't there: this browser keeps it all */ }
  return mem;
}
export const walletOf = (mem, address) => (mem.wallets || []).find((w) => lc(w.address) === lc(address)) || null;
// A wallet's record set: in its place in the list, so the wallet the pages
// show (the first) stays first whatever record changes; a new wallet goes
// at the end.
export function upsertWallet(mem, w) {
  const list = mem.wallets || [];
  const i = list.findIndex((x) => x && lc(x.address) === lc(w.address));
  return { ...mem, wallets: i < 0 ? [...list, w] : list.map((x, j) => (j === i ? w : x)) };
}
// A passkey record as kept: hex fields only, so it survives JSON.
export const keepPasskey = (pk, label) => ({
  keyType: 6, credentialId: pk.credentialId, x: "0x" + pk.q[0].toString(16), y: "0x" + pk.q[1].toString(16),
  keyAddress: pk.keyAddress, rpId: pk.rpId, label, synced: !!pk.synced, aaguid: pk.aaguid || null, createdMs: Date.now(),
  ...(pk.userName ? { userName: pk.userName } : {}),
});
// The name a wallet's prompt shows: the one its passkey was saved with, else
// the at-name's (passkeys made before names were kept), else none.
export const passkeyNameOf = (mem) => { const k = ((mem && mem.signers) || []).find((x) => x.keyType === 6 && x.label === "This computer"); return (k && k.userName) || null; };
export const passkeyOf = (kept) => ({ credentialId: kept.credentialId, q: [BigInt(kept.x), BigInt(kept.y)], rpId: kept.rpId, keyAddress: kept.keyAddress });

// ---------------------------------------------------------------- reads
// A wallet as the chain holds it at the head: {address, balance, policy,
// lock, lockCooldown, pending, everyday: {used, atMs}, identity}. The rules
// route is new (stubbed): without it, the balance alone, and `rules`
// unknown (null policy, `known: false`). A wallet the node says has no
// rules (404 `no_rules`) is `noRules` too.
export const noRules = (e) => !!e && e.status === 404 && e.code === "no_rules";
export async function readWallet(address) {
  const a = lc(address);
  const [rules, acct] = await Promise.all([
    getJson(`${WALLETS}/${a}?at=head`).then((r) => ({ known: true, ...(r.data || {}) })).catch((e) => (e && e.status === 404 ? { known: false, noRules: noRules(e) } : { known: false, failed: true })),
    getJson(`/api/v1/chain/account/${a}`).catch(() => null),
  ]);
  const balance = rules.balance !== undefined ? rules.balance : acct && acct.spendable !== undefined ? acct.spendable : null;
  return { address: a, balance, ...rules };
}

// ---------------------------------------------------------------- drafts
// A draft request for wallet W (draft format): `signer` names the wallet W; `member` the key address that
// signs entry 0 when it isn't W's own key; co-signers and new signers as
// {signer, keyType, proofBytes}. Signers here are {keyType, keyAddress,
// rpId?}. `batch`: how many transactions the passkeys approve together, for
// the proof's size (the fee reserves for it; only what is used is charged).
// `principal`: an identity, or null for the wallet's own address account.
// `maxFee`: the fee limit the page showed, so the node drafts that limit.
export const PROOF_BYTES_5 = 33;
// A passkey whose rpId this computer doesn't know (another person's, or
// one read from the chain's rules) is sized for the longest rpId, 64 bytes;
// with the 160-byte tail and a batch of 8 that is the spec's largest proof,
// 535 bytes (never left to the draft's default).
export const RPID_MOST = 64;
export function proofBytesOf(s, batch = 1) {
  if (s.keyType === 5) return PROOF_BYTES_5;
  if (s.keyType !== 6) return undefined;
  const kd = 35 + (s.rpId ? s.rpId.length : RPID_MOST);
  return 4 + kd + 1 + 4 + 1 + 2 + 4 + (batch > 1 ? 32 * batch : 0) + 4 + 160;
}
// The changes that take new signers' entries: a POLICY_SET or a
// RECOVERY_START at opVersion 2 (chain-api draft.rs refuses a request's
// `newSigners` on any other operation, 400, so it isn't sent there).
export const takesNewSigners = (op, opVersion = 1) => Number(opVersion) === 2 && [OP.POLICY_SET, OP.RECOVERY_START].includes(opCodeOf(op));
// `op` is the operation's code or its chain name. `variantCase` names a
// variant body's case (SERVING_GRANT's). `feeMode` and `sponsorRef`,
// `tipPerRu`, `ethRefNumber` and `ethRefHash`: only a screen that offers a
// sponsor, a tip or an Ethereum read sets them, and the check holds the
// draft to them (by default: the signer's own fee, no sponsor, no tip, no
// read).
export function draftRequest({ op, opVersion = 1, variantCase, wallet, signer, cosigners = [], newSigners = [], principal = null, lane = LANE.EVERYDAY, nonce, notBefore, validForMs, expiresAt, maxFee, batch = 1, body, feeMode, sponsorRef, tipPerRu, ethRefNumber, ethRefHash }) {
  const takes = takesNewSigners(op, opVersion);
  if (!takes && newSigners && newSigners.length) throw new Error("newSigners: only on a POLICY_SET or RECOVERY_START at opVersion 2");
  const byAddress = (x, y) => (lc(x.keyAddress) < lc(y.keyAddress) ? -1 : 1);
  const row = (s) => {
    const r = { signer: lc(s.keyAddress), keyType: s.keyType };
    const pb = proofBytesOf(s, batch);
    if (pb !== undefined) r.proofBytes = pb;
    return r;
  };
  const req = {
    opType: op, opVersion, principal, keyType: signer.keyType, signer: lc(wallet),
    cosigners: [...cosigners].sort(byAddress).map(row),
    ...(takes ? { newSigners: [...(newSigners || [])].sort(byAddress).map(row) } : {}),
    nonceLane: lane, body,
  };
  if (lc(signer.keyAddress) !== lc(wallet)) req.member = lc(signer.keyAddress);
  const pb = proofBytesOf(signer, batch);
  if (pb !== undefined) req.proofBytes = pb;
  if (nonce !== undefined) req.nonce = nonce;
  if (notBefore !== undefined) req.notBefore = notBefore;
  if (validForMs !== undefined) req.validForMs = validForMs;
  if (expiresAt !== undefined) req.expiresAt = expiresAt;
  // the fee limit the page showed: the node signs it as given
  if (maxFee !== undefined) req.maxFee = String(maxFee);
  if (variantCase !== undefined) req.variantCase = Number(variantCase);
  if (feeMode !== undefined) req.feeMode = Number(feeMode);
  if (sponsorRef !== undefined) req.sponsorRef = lc(sponsorRef);
  if (tipPerRu !== undefined) req.tipPerRu = String(tipPerRu);
  if (ethRefNumber !== undefined) req.ethRefNumber = String(ethRefNumber);
  if (ethRefHash !== undefined) req.ethRefHash = lc(ethRefHash);
  return req;
}
// ---------------------------------------------------------------- the one whole draft check
// What the page asked for, checked in the node's draft before anything
// signs it: the one whole draft check (3 Dec), which
// every screen's drafts go through: the Wallet tab, Sign a request, the
// Identity page and every family screen. A passkey and a recovery code
// sign the txId alone, and MetaMask the typed data whose digest the txId
// is, so every part of the typed data is checked here, not only what the
// page asked:
//   - the kind of change: primaryType and every type exactly the chain's
//     for the request's opType, opVersion and variant case (chain.js
//     TX_TYPES, one table held to schema.rs), with no other type;
//   - the network: the domain's name, version and salt, this chain's;
//   - the change itself: exactly the body's fields, each as asked, deep
//     and in order, signed integers too, an optional field left out as its
//     zero, and nothing in the message its types don't name;
//   - who signs and pays: the wallet, the identity (or none), a wallet's
//     kind of signer (keyType 1, 5 or 6), no Auto-approve key, the lane
//     asked and one this kind of change uses, the fee mode and sponsor the
//     screen chose (by default the signer's own fee and no sponsor), a tip
//     and an Ethereum read only as the screen asked (by default none), and
//     the chain's rule version;
//   - a wallet with its own rules (`o.walletRules`): on lanes 8 to 15 a
//     lock, or signers meeting its POLICY, RECOVERY or STOP rule; a tip only
//     from signers meeting MONEY (chain-tx wallet_rules.rs lane_rule and
//     tip_rule);
//   - the limits: the fee limit at most what the page showed (`o.mostFee`)
//     and within the work the node quoted at the chain's fees, and the time
//     window the one asked for or the node's default from now, with the
//     node's clock near this computer's;
//   - the txId is the typed data's digest.
// `o`: { chain (GET /chain: network_id, rule_version, fees), mainnet, now
// (the node's time, ms), clock (this computer's, ms), mostFee (base units:
// the fee the page showed), walletRules (the signing wallet's own rules as
// the chain holds them, {members, nodes}; null for a wallet without),
// sizeBytes (only for a draft with no unsigned bytes), maxWork (the most
// work the page takes), strict (the strict entries below set it: a missing
// mostFee, or rules a request needs, is refused) }. Returns the problems
// in words, first the one to show; empty means it is the change the page
// shows and nothing else.
const ZERO32 = "0x" + "0".repeat(64);
const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];
// The window a draft has when none is asked (chain-api draft.rs VALID_MS).
export const DRAFT_VALID_MS = 3_600_000;
// How far the node's clock may be from this computer's.
export const CLOCK_ROOM_MS = 600_000;
// The chain's fees may rise between this page's read of them and the
// draft: up to an eighth a full block (P61 6.2). The node's fee limit is
// 2.25 times the worst case at its fees (node-api transfer_most); the
// page takes up to FEE_ROOM times that at the fees it read.
export const FEE_ROOM = 4n;
// A signature entry's most bytes: role and key type, a 65-byte signature
// and the spec's largest proof, 535 bytes, with their lengths.
export const SIG_ENTRY_MOST = 700;
// A transfer's unsigned bytes at most, for Send's own-wallet route, which
// gives none: the envelope's framing and network, a header with no grant
// (about 250 bytes) and the body with a memo (114), with room.
export const TRANSFER_BYTES_MOST = 512;
// What a draft that isn't what was asked shows, in one sentence; the
// reason (`detail`, its first problem) goes under Details.
export const MISMATCH_WORDS = "Your validator prepared something other than what you asked for. Nothing was signed.";
// A refusal for the clocks alone: the node's time more than CLOCK_ROOM_MS
// from this computer's is no sign the draft is wrong, and the fix is the
// time. `minutes`: how far apart, rounded.
export const clockWords = (minutes) => (Number.isFinite(minutes)
  ? tr`This computer's clock is about ${minutes} minute${minutes === 1 ? "" : "s"} off from your validator's. Set this computer's time, then try again.`
  : tr("This computer's clock doesn't agree with your validator's. Set this computer's time, then try again."));
const CLOCK_PROBLEM = "your validator's clock is more than ten minutes from this computer's";
const plain = (x) => !!x && typeof x === "object" && !Array.isArray(x);
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => plain(list[i]) && list[i].name === n && list[i].type === t);
const exactKeys = (obj, fields) => plain(obj) && Object.keys(obj).length === fields.length && fields.every(([n]) => Object.prototype.hasOwnProperty.call(obj, n));
// A whole number as the typed data carries it: a JSON number (32 bits or
// less) or a decimal string; else null.
const whole = (x) => (typeof x === "number" && Number.isSafeInteger(x) && x >= 0 ? BigInt(x) : typeof x === "string" && /^\d{1,78}$/.test(x) ? BigInt(x) : null);
// A signed one (an intN): the same, a minus allowed.
const signedInt = (x) => (typeof x === "number" && Number.isSafeInteger(x) ? BigInt(x) : typeof x === "string" && /^-?\d{1,78}$/.test(x) ? BigInt(x) : null);
// A value of an EIP-712 type as it compares: integers in decimal, signed
// ones with their sign, bytes and addresses in lower case, structs by
// their fields in order, lists item by item; null for a value that isn't
// of its type.
export function canonValue(type, v, structs = {}) {
  if (type.endsWith("[]")) {
    if (!Array.isArray(v)) return null;
    const xs = v.map((x) => canonValue(type.slice(0, -2), x, structs));
    return xs.includes(null) ? null : `[${xs.join(",")}]`;
  }
  if (Object.prototype.hasOwnProperty.call(structs, type)) {
    if (!exactKeys(v, structs[type])) return null;
    const xs = structs[type].map(([n, t]) => canonValue(t, v[n], structs));
    return xs.includes(null) ? null : `{${xs.join(",")}}`;
  }
  let m;
  if ((m = /^uint(\d+)$/.exec(type))) { const n = whole(v); return n !== null && n < 1n << BigInt(m[1]) ? n.toString() : null; }
  if ((m = /^int(\d+)$/.exec(type))) { const n = signedInt(v), lim = 1n << BigInt(Number(m[1]) - 1); return n !== null && n >= -lim && n < lim ? n.toString() : null; }
  if (type === "string") return typeof v === "string" ? JSON.stringify(v) : null;
  if (type === "bool") return typeof v === "boolean" ? String(v) : null;
  if (type === "address") return typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v) ? v.toLowerCase() : null;
  if ((m = /^bytes(\d+)$/.exec(type))) return typeof v === "string" && v.length === 2 + 2 * Number(m[1]) && /^0x[0-9a-fA-F]*$/.test(v) ? v.toLowerCase() : null;
  if (type === "bytes") return typeof v === "string" && /^0x([0-9a-fA-F]{2})*$/.test(v) ? v.toLowerCase() : null;
  return null;
}
// The zero of a type, which an optional field left out or null is (the
// chain's Registry::zero): structs of zeros, empty lists, bytes and text.
function zeroOf(type, structs = {}) {
  if (type.endsWith("[]")) return [];
  if (Object.prototype.hasOwnProperty.call(structs, type)) return Object.fromEntries(structs[type].map(([n, t]) => [n, zeroOf(t, structs)]));
  const m = /^bytes(\d+)$/.exec(type);
  if (m) return "0x" + "00".repeat(Number(m[1]));
  if (/^u?int\d+$/.test(type)) return "0";
  if (type === "address") return "0x" + "0".repeat(40);
  if (type === "bytes") return "0x";
  if (type === "string") return "";
  if (type === "bool") return false;
  return null;
}
// What the page asked for `fields`, with each optional field it left out
// or gave as null its type's zero, deep: inside structs too (chain.js
// STRUCT_OPTIONAL). Anything else as given.
const optionalOf = (struct) => (Object.prototype.hasOwnProperty.call(STRUCT_OPTIONAL, struct) ? STRUCT_OPTIONAL[struct] : []);
function filledValue(type, v, structs) {
  if (type.endsWith("[]")) return Array.isArray(v) ? v.map((x) => filledValue(type.slice(0, -2), x, structs)) : v;
  if (!Object.prototype.hasOwnProperty.call(structs, type) || !plain(v)) return v;
  return filledFields(structs[type], optionalOf(type), v, structs);
}
function filledFields(fields, optional, v, structs) {
  const out = { ...v };
  for (const [n, t] of fields) {
    if ((out[n] === undefined || out[n] === null) && optional.includes(n)) out[n] = zeroOf(t, structs);
    else if (Object.prototype.hasOwnProperty.call(out, n)) out[n] = filledValue(t, out[n], structs);
  }
  return out;
}
// What a body field is, in the words a refusal names it by.
const FIELD_WORDS = {
  version: "its rules aren't the ones you asked for", members: "its signers aren't the ones you asked for", nodes: "its rules aren't the ones you asked for",
  dailyLimit: "its daily limit isn't the one you asked for", recoveryDelayDays: "its recovery delay isn't the one you asked for",
  soloStop: "it changes who may stop a recovery alone", starters: "it changes who starts the recovery",
  action: "it isn't the lock or unlock you asked for", kind: "it stops another change than the one you chose", proposalId: "it stops another change than the one you chose",
  assetId: "it pays in another currency", amount: "its amount isn't the one you entered", recipientKind: "it pays someone else", recipient: "it pays someone else", memo: "it pays for another request",
  legacyId: "its identity isn't the one you asked for", handle: "its identity isn't the one you asked for", profileDocCid: "its identity isn't the one you asked for",
  grantId: "it ends a different permission than the one you chose", expectedVersion: "it ends a different permission than the one you chose", p2pSeqCutoff: "it ends a different permission than the one you chose",
};
const fieldWords = (n) => FIELD_WORDS[n] || "one of its details isn't the one you asked for";
// The signature entries a request names: entry 0, its co-signers and new
// signers, IDENTITY_JOIN's joiner and IDENTITY_MERGE's other side; all 16
// a transaction may carry when a change that takes new signers leaves them
// to the node, and 16 for a merge's other side left to it. Any other
// change has none, and its request no `newSigners` (draftRequest).
const entriesOf = (req) => {
  const code = opCodeOf(req.opType);
  const cos = Array.isArray(req.cosigners) ? req.cosigners.length : 15;
  const more = (code === 0x010f ? 1 : 0) + (code === 0x0113 ? (Array.isArray(req.mergeSources) ? req.mergeSources.length : 16) : 0);
  if (Array.isArray(req.newSigners)) return 1 + cos + req.newSigners.length + more;
  return (takesNewSigners(code, req.opVersion || 1) ? 16 : 1 + cos) + more;
};
// A wallet must not sign a cap that cannot cover the current base fee.
// Keep the header limit. An unsigned estimate can stop a request, never
// raise that limit. Recheck a kept draft against today's fee resources.
const OTHER_RULES = "it is for other rules than the chain's";
const NEW_DRAFT = "This draft doesn't match the current network rules. Refresh the page, then review a new draft before signing.";
const LOW_FEE = "your limit is below the fee required at current prices";
const LOW_FEE_WORDS = "Your fee limit is too low at current prices. Refresh the estimate and review your limit before signing.";
function belowBaseFee(d, req, fees, work, size, cap) {
  const quoted = plain(d.fee) ? whole(d.fee.worst) : null;
  if (quoted !== null && quoted > cap) return true;
  if (!Array.isArray(fees?.base) || typeof d.unsigned !== "string") return false;
  // Only unambiguous rates. The exact direct-wallet signature list is a
  // count of four bytes followed by a 65-byte signature and ten bytes of
  // framing. Other keys and co-signers use the node's signed-size estimate.
  const rate = (kind) => {
    const rows = fees.base.filter((row) => plain(row) && row.kind === kind);
    return rows.length === 1 ? whole(rows[0].per_unit) : null;
  };
  const ru = rate("ru"), bytes = rate("bytes");
  if (ru === null || bytes === null) return false;
  const signedSize = keyTypeOf(req) === 1 ? size + 4 + 10 + 65 : size;
  return BigInt(signedSize) * bytes + work * ru > cap;
}
// The most fee a draft of `maxWork` and `sizeBytes` may name at the
// chain's base fees `fees` (GET /chain fees.base): FEE_ROOM times 2.25
// times its worst case.
export function feeCeiling(maxWork, sizeBytes, fees) {
  const per = (kind) => ((fees && Array.isArray(fees.base) && fees.base) || []).filter((x) => plain(x) && x.kind === kind).reduce((a, x) => a + (whole(x.per_unit) || 0n), 0n);
  const worst = BigInt(maxWork) * per("ru") + BigInt(sizeBytes) * per("bytes");
  return (worst * 2n + worst / 4n) * FEE_ROOM;
}
// The lanes each kind of change goes on (DESIGN B4): recoveries, stops and
// locks on the safety lanes, 8 to 15, so a thief can't use up their nonce;
// the phone's solo stop on lane 2 of its own; payments on the everyday
// lane, or lane 3 when held. Every other operation goes on the everyday
// lanes, 0, 1 and 4 to 7 (Settle spreads its requests over 1 and 4 to 7),
// never on 2 or 3. A wallet's removal may also take a safety lane, so a
// stolen wallet's removal has a line of its own; a NONCE_SKIP any lane,
// since it is sent from another namespace than the gap it fills. A wallet
// with its own rules limits lanes 8 to 15 further (rulesProblem).
const SAFETY_LANES = [8, 9, 10, 11, 12, 13, 14, 15];
export const EVERYDAY_LANES = [0, 1, 4, 5, 6, 7];
export const LANES = {
  0x0101: [LANE.EVERYDAY], 0x0105: [LANE.EVERYDAY], 0x0106: SAFETY_LANES, 0x010b: [LANE.SOLO_STOP, ...SAFETY_LANES],
  0x0140: SAFETY_LANES, 0x0303: [LANE.EVERYDAY, ...SAFETY_LANES], 0x0901: [LANE.EVERYDAY, LANE.HELD],
  0x0110: [...EVERYDAY_LANES, ...SAFETY_LANES], 0x0201: [...Array(16).keys()],
  // taking in money sent before the wallet signed: an everyday change
  // (chain-tx wallet_rules.rs EVERYDAY_OPS)
  [OP.PENDING_CLAIM]: [LANE.EVERYDAY],
  // a member's approval of a shared wallet's proposal (rule version 15):
  // a payment's on the everyday lane, a stop's or a recovery's on a safety
  // lane (memberapprove.js)
  0x0109: [LANE.EVERYDAY, ...SAFETY_LANES],
};
export const lanesOf = (op) => (Object.prototype.hasOwnProperty.call(LANES, opCodeOf(op)) ? LANES[opCodeOf(op)] : EVERYDAY_LANES);
const WALLET_LOCK_OP = 0x0140;
// The members of a wallet's own rules that sign a request: entry 0's key
// (`member`, else the wallet's own) and its co-signers, by member index
// (chain-tx WalletPolicy set_of: a key that is no member counts for
// nothing). New signers sign only their own entries.
function signerSet(rules, req) {
  const keys = [req.member || req.signer, ...(Array.isArray(req.cosigners) ? req.cosigners.map((c) => c && (c.signer || c.keyAddress)) : [])].filter((k) => typeof k === "string");
  const set = new Set();
  rules.members.forEach((m, i) => { if (i < 16 && plain(m) && typeof m.id === "string" && keys.some((k) => same(wordAddress(m.id), k))) set.add(i); });
  return set;
}
// A wallet's own rules (rule version 9, chain-tx wallet_rules.rs): on lanes
// 8 to 15 a lock, or signers meeting POLICY, RECOVERY or STOP (POLICY when
// the rules have no STOP), as lane_rule; a tip only from signers meeting
// MONEY, as tip_rule. `o.walletRules`: the rules, or null for a wallet
// with none. Not given: the strict entries refuse a request that
// needs them; the Wallet tab's own draft() reads them at its port.
function rulesProblem(op, req, lane, tip, o) {
  const safety = lane >= 8 && op !== WALLET_LOCK_OP;
  if (!safety && !tip) return null;
  const rules = o.walletRules;
  if (rules === null) return null;
  if (rules === undefined) return o.strict ? (safety ? "this page doesn't know whether its signers may use the line kept for recoveries and stops" : "this page doesn't know whether its signers may add a tip") : null;
  const unread = "its wallet's rules couldn't be read";
  if (!plain(rules) || !Array.isArray(rules.members) || !Array.isArray(rules.nodes) || !rules.nodes.every((n) => plain(n) && Array.isArray(n.inputs))) return unread;
  try {
    const set = signerSet(rules, req);
    const stop = runOf(rules, STOP).length ? STOP : POLICY;
    if (safety && ![POLICY, RECOVERY, stop].some((c) => meets(rules, c, set))) return "its signers can't use the line kept for recoveries and stops";
    if (tip && !meets(rules, MONEY, set)) return "its signers can't add a tip";
  } catch (_) { return unread; }
  return null;
}
// What a request asks of the header beyond its signer, line and window:
// the fee mode and sponsor (by default 3, the signer's own fee, and no
// sponsor), a tip and an Ethereum read (by default none). Null when it
// asks something the chain doesn't take: a fee mode above 3, or a sponsor
// with any fee mode but 1 and 2 (P40 2.1, header rule 12).
function headerAsks(req) {
  const given = (k) => req[k] !== undefined && req[k] !== null;
  const fm = given("feeMode") ? whole(req.feeMode) : 3n;
  const sp = given("sponsorRef") ? canonValue("bytes32", req.sponsorRef) : ZERO32;
  const tip = given("tipPerRu") ? whole(req.tipPerRu) : 0n;
  const en = given("ethRefNumber") ? whole(req.ethRefNumber) : 0n;
  const eh = given("ethRefHash") ? canonValue("bytes32", req.ethRefHash) : ZERO32;
  if (fm === null || fm > 3n || sp === null || (sp !== ZERO32) !== (fm === 1n || fm === 2n)) return null;
  if (tip === null || tip >= 1n << 128n || en === null || en >= 1n << 64n || eh === null) return null;
  return { feeMode: fm, sponsorRef: sp, tip, ethRefNumber: en, ethRefHash: eh };
}
// A request's kind of signer: a wallet's, 1 (an Ethereum wallet) when the
// request names none, as the node takes it.
const keyTypeOf = (req) => (req.keyType === undefined || req.keyType === null ? 1 : Number(req.keyType));
const WALLET_KEY_TYPES = [1, 5, 6];
// A value of an EIP-712 type as the node writes it, for the page's own
// copy of the typed data: integers of 32 bits or less as numbers, wider
// ones as decimal strings, bytes and addresses in lower case.
function nodeValue(type, v, structs) {
  if (type.endsWith("[]")) return v.map((x) => nodeValue(type.slice(0, -2), x, structs));
  if (Object.prototype.hasOwnProperty.call(structs, type)) return Object.fromEntries(structs[type].map(([n, t]) => [n, nodeValue(t, v[n], structs)]));
  const u = /^uint(\d+)$/.exec(type);
  if (u) return Number(u[1]) <= 32 ? Number(whole(v)) : whole(v).toString();
  const s = /^int(\d+)$/.exec(type);
  if (s) return Number(s[1]) <= 32 ? Number(signedInt(v)) : signedInt(v).toString();
  if (type === "string" || type === "bool") return v;
  return String(v).toLowerCase();
}
// The typed data the page builds itself for request `req`, from the
// request's own values and the chain's, with the node's choices only
// where the request leaves them to it (its number, window and limits,
// already checked): what every signer signs, never the node's copy.
function pageTyped(spec, req, hd, chain) {
  const structs = { TxHeader: TX_HEADER, [`${spec.primary}Body`]: spec.body, ...(spec.structs || {}) };
  const asked = filledFields(spec.body, spec.optional || [], plain(req.body) ? req.body : {}, structs);
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, nodeValue(t, asked[n], structs)]));
  const word = (a) => "0x" + "0".repeat(24) + lc(a).slice(2);
  const ask = headerAsks(req);
  const header = nodeValue("TxHeader", {
    ruleVersion: String(chain.rule_version), principal: req.principal ? lc(req.principal) : ZERO32, keyType: String(keyTypeOf(req)), keyId: word(req.signer), authRef: ZERO32,
    nonceLane: String(req.nonceLane || 0), nonce: String(whole(hd.nonce)), notBefore: String(whole(hd.notBefore)), expiresAt: String(whole(hd.expiresAt)),
    ethRefNumber: String(ask.ethRefNumber), ethRefHash: ask.ethRefHash, feeMode: String(ask.feeMode), sponsorRef: ask.sponsorRef, maxFee: String(whole(hd.maxFee)), maxWork: String(whole(hd.maxWork)), tipPerRU: String(ask.tip),
  }, structs);
  const f = (list) => list.map(([name, type]) => ({ name, type }));
  const types = { EIP712Domain: f(DOMAIN_TYPE), [spec.primary]: f([["header", "TxHeader"], ["body", `${spec.primary}Body`]]), ...Object.fromEntries(Object.entries(structs).map(([k, v]) => [k, f(v)])) };
  return { domain: { name: "6529 Network", version: "1", salt: lc(chain.network_id) }, primaryType: spec.primary, types, message: { header, body } };
}
// The node's draft `d` of `req`, checked field by field (below) and then
// against the typed data the page builds itself (pageTyped): { problems,
// typed (the page's own typed data), txId (its digest, the only ID a
// signer here signs) }. The node's txId must be that digest.
export function rebuildDraft(d, req, o = {}) {
  const problems = checkFields(d, req, o);
  if (problems.length) return { problems };
  const spec = txTypeOf(req.opType, req.opVersion || 1, req.variantCase, req.body);
  const typed = pageTyped(spec, req, d.typedData.message.header, o.chain);
  const structs = { TxHeader: TX_HEADER, [`${spec.primary}Body`]: spec.body, [spec.primary]: [["header", "TxHeader"], ["body", `${spec.primary}Body`]], ...(spec.structs || {}) };
  // every field of the node's copy is the page's own
  const sameAs = canonValue(spec.primary, d.typedData.message, structs) === canonValue(spec.primary, typed.message, structs)
    && canonValue("EIP712Domain", d.typedData.domain, { EIP712Domain: DOMAIN_TYPE }) === canonValue("EIP712Domain", typed.domain, { EIP712Domain: DOMAIN_TYPE });
  if (!sameAs) return { problems: ["it isn't the change you asked for"] };
  const txId = eip712Digest(typed);
  if (!txId || !same(txId, d.txId)) return { problems: ["what you would approve isn't this change"] };
  return { problems: [], typed, txId };
}
export const checkDraft = (d, req, o = {}) => rebuildDraft(d, req, o).problems;
// This computer's clock for a check: `o.clock` when the caller gives it as
// a number, else this browser's, always: no value of the field (undefined,
// null, text) turns the clock rule off.
const clockOf = (o) => (o && typeof o.clock === "number" && Number.isFinite(o.clock) ? o.clock : Date.now());
// Match every byte of an imported request before signing. All accepted
// Champion wallet headers omit authRef, the Ethereum read and sponsorRef.
function championBytes(typed, spec) {
  const { header, body } = typed.message;
  const encode = (type, value) => {
    if (type.endsWith("[]")) return encode("uint32", value.length) + value.map((v) => encode(type.slice(0, -2), v)).join("");
    if (type.startsWith("uint")) return BigInt(value).toString(16).padStart(Number(type.slice(4)) / 4, "0");
    if (type === "bool") return value ? "01" : "00";
    if (type === "bytes32") return value.slice(2);
    if (type === "bytes") return encode("uint32", value.length / 2 - 1) + value.slice(2);
    return fields(spec.structs[type], value);
  };
  const fields = (layout, row) => layout.map(([k, type]) => encode(type, row[k])).join("");
  const head = TX_HEADER.map(([k, type]) => {
    if (k === "authRef" || k === "ethRefNumber" || k === "sponsorRef") return "00";
    if (k === "ethRefHash") return "";
    return encode(type, header[k]);
  }).join("");
  return ("0x40010001" + typed.domain.salt.slice(2) + head + encode("uint16", spec.op)
    + encode("uint16", spec.version) + fields(spec.body, body)).toLowerCase();
}

function checkFields(d, req, o) {
  if (!plain(d) || !plain(d.typedData) || typeof d.txId !== "string") return ["it isn't a draft"];
  const spec = plain(req) ? txTypeOf(req.opType, req.opVersion || 1, req.variantCase, req.body) : null;
  if (!spec) return ["this app doesn't sign that kind of change"];
  const p = [];
  const typed = d.typedData, c = plain(o.chain) ? o.chain : {};
  // the kind of change, written exactly as the chain writes it
  if ((d.opType !== undefined && Number(d.opType) !== spec.op) || (d.opVersion !== undefined && Number(d.opVersion) !== Number(req.opVersion || 1)) || typed.primaryType !== spec.primary) p.push("it is another kind of change");
  const bodyName = `${spec.primary}Body`;
  const want = { EIP712Domain: DOMAIN_TYPE, [spec.primary]: [["header", "TxHeader"], ["body", bodyName]], TxHeader: TX_HEADER, [bodyName]: spec.body, ...(spec.structs || {}) };
  const t = typed.types;
  if (!plain(t) || Object.keys(t).length !== Object.keys(want).length || !Object.entries(want).every(([k, f]) => Object.prototype.hasOwnProperty.call(t, k) && sameFields(t[k], f))) p.push("it isn't written the way the chain writes this change");
  // the network
  const dom = typed.domain;
  if (!plain(dom) || Object.keys(dom).sort().join(",") !== "name,salt,version" || dom.name !== "6529 Network" || dom.version !== "1") p.push("it isn't for the 6529 network");
  else if (!c.network_id || !same(dom.salt, c.network_id)) p.push("it is for another network");
  if (o.mainnet && !same(c.network_id, MAINNET_NETWORK_ID)) p.push("this validator names another network than the main one");
  // the change: exactly its fields, each as asked, an optional one left
  // out as its zero
  const m = typed.message, hd = plain(m) ? m.header : null, b = plain(m) ? m.body : null;
  if (!exactKeys(m, [["header"], ["body"]]) || !exactKeys(hd, TX_HEADER) || !exactKeys(b, spec.body)) {
    p.push("it carries something you didn't ask for, or leaves out part of the change");
    if (!plain(hd) || !plain(b)) return p;
  }
  if (CHAMPION_FORMS.includes(spec)) {
    if (!o.championRequest || !championReview(typed, spec, d.championFunding, d.committee, d.txId)) {
      p.push("this Champion action needs a complete signing request and cost review");
    } else if (typeof d.unsigned !== "string" || d.unsigned.toLowerCase() !== championBytes(typed, spec)) {
      p.push("the request bytes differ from the Champion action you reviewed");
    }
  }
  const raw = plain(req.body) ? req.body : {};
  if (Object.keys(raw).some((k) => !spec.body.some(([n]) => n === k))) p.push("this page asked for something the chain doesn't take");
  const structs = spec.structs || {};
  const asked = filledFields(spec.body, spec.optional || [], raw, structs);
  for (const [n, ty] of spec.body) {
    const w = canonValue(ty, asked[n], structs);
    const g = canonValue(ty, b[n], structs);
    if (w === null || g === null || g !== w) p.push(fieldWords(n));
  }
  // who signs, for whom, and who pays
  const word = (a) => "0x" + "0".repeat(24) + lc(a).slice(2);
  if (!/^0x[0-9a-f]{40}$/.test(lc(req.signer)) || !same(hd.keyId, word(req.signer))) p.push("it acts for another wallet");
  if (!same(hd.principal, req.principal ? lc(req.principal) : ZERO32)) p.push(req.principal ? "it acts for another identity" : "it acts for an identity, not this wallet");
  const kt = keyTypeOf(req);
  if (!WALLET_KEY_TYPES.includes(kt) || whole(hd.keyType) === null || Number(hd.keyType) !== kt) p.push("it would be signed by another kind of signer");
  if (!same(hd.authRef, ZERO32)) p.push("it would be signed with an Auto-approve key");
  const lane = Number(req.nonceLane || 0);
  if (!lanesOf(spec.op).includes(lane)) p.push("it would wait in another line than this kind of change uses");
  if (whole(hd.nonceLane) === null || Number(hd.nonceLane) !== lane) p.push("it would wait in another line than the one asked");
  if (whole(hd.nonce) === null || (req.nonce !== undefined && whole(hd.nonce) !== whole(String(req.nonce)))) p.push("its number isn't the one asked for");
  const ask = headerAsks(req);
  if (!ask) p.push("this page asked for a fee or a reading the chain doesn't take");
  else {
    const own = ask.feeMode === 3n && ask.sponsorRef === ZERO32;
    if (whole(hd.feeMode) !== ask.feeMode || !same(hd.sponsorRef, ask.sponsorRef)) p.push(own ? "its fee isn't paid by this wallet" : "its fee isn't paid the way you chose");
    if (whole(hd.tipPerRU) !== ask.tip) p.push(ask.tip === 0n ? "it adds a tip" : "its tip isn't the one you chose");
    if (whole(hd.ethRefNumber) !== ask.ethRefNumber || !same(hd.ethRefHash, ask.ethRefHash)) p.push(ask.ethRefNumber === 0n && ask.ethRefHash === ZERO32 ? "it depends on Ethereum" : "it reads another Ethereum block than the one asked");
  }
  // a wallet with its own rules: lanes 8 to 15 and a tip
  const rp = rulesProblem(spec.op, req, lane, !!ask && ask.tip > 0n, o);
  if (rp) p.push(rp);
  const rv = Number(c.rule_version);
  if (c.rule_version == null || c.rule_version === "" || !Number.isInteger(rv) || whole(hd.ruleVersion) === null || Number(hd.ruleVersion) !== rv) p.push(OTHER_RULES);
  // the limits
  const work = whole(hd.maxWork), fee = whole(hd.maxFee);
  const quoted = plain(d.fee) && d.fee.maxWork !== undefined ? whole(String(d.fee.maxWork)) : undefined;
  const mostWork = o.maxWork === undefined || o.maxWork === null ? undefined : whole(String(o.maxWork));
  if (work === null || (req.maxWork !== undefined && work !== whole(String(req.maxWork))) || (quoted !== undefined && work !== quoted) || (mostWork !== undefined && (mostWork === null || work > mostWork))) p.push("its limits don't match your validator's own figures");
  // the bytes it is sent as: the node's, or for a route that gives none
  // (Send's own wallet's), the size the page says it is at most
  const size = typeof d.unsigned === "string" && /^0x([0-9a-fA-F]{2})+$/.test(d.unsigned) ? (d.unsigned.length - 2) / 2
    : d.unsigned === undefined && Number.isSafeInteger(o.sizeBytes) && o.sizeBytes > 0 ? o.sizeBytes : null;
  const shown = o.mostFee === undefined || o.mostFee === null ? undefined : whole(String(o.mostFee));
  if (fee === null || (req.maxFee !== undefined && fee !== whole(String(req.maxFee)))) p.push("its fee limit isn't the one asked for");
  else if (shown === null || (shown === undefined && o.strict)) p.push("this page didn't show its fee limit");
  else if (shown !== undefined && fee > shown) p.push("its fee limit is higher than this page showed");
  else if (work === null || size === null || fee > feeCeiling(work, size + entriesOf(req) * SIG_ENTRY_MOST, c.fees)) p.push("its fee limit is far above the network's fees");
  else if ([0x0101, 0x1010, 0x1012, 0x1013].includes(spec.op) && belowBaseFee(d, req, c.fees, work, size, fee)) p.push(LOW_FEE);
  // the time window: the one asked, else the node's default from now
  const nb = whole(hd.notBefore), ex = whole(hd.expiresAt);
  const nowOk = Number.isFinite(Number(o.now)), now = nowOk ? BigInt(Math.floor(Number(o.now))) : 0n;
  // the node's time, which places the window, is this computer's time to
  // ten minutes (`o.clock`, else this browser's clock, always: clockOf): a
  // node that says it is later can't have a change signed now that only
  // runs then
  if (nowOk && Math.abs(Number(o.now) - clockOf(o)) > CLOCK_ROOM_MS) p.push(CLOCK_PROBLEM);
  const valid = BigInt(req.validForMs !== undefined ? Math.floor(Number(req.validForMs)) : DRAFT_VALID_MS);
  if (nb === null || ex === null || ex <= nb || !nowOk) p.push("its time window isn't one the chain takes");
  else if (ex - nb > MAX_WINDOW_MS) p.push("its time window is longer than the chain allows");
  else if (req.notBefore !== undefined ? nb !== whole(String(req.notBefore)) : nb > now + 60_000n) p.push("its start time isn't the one asked for");
  else if (req.expiresAt !== undefined ? ex !== whole(String(req.expiresAt)) : ex > now + valid + 120_000n || ex < now + valid - 600_000n) p.push("its end time isn't the one asked for");
  return [...new Set(p)];
}
// The words a refused draft shows on the Wallet tab, its first problem in
// them (the Wallet tab moves to MISMATCH_WORDS when it moves to draftTx).
export const draftWords = (problems) => problems[0] === LOW_FEE ? LOW_FEE_WORDS : tr`What your validator prepared isn't what you asked for: ${problems[0]}. Nothing was signed.`;
// The most a draft's fee can be: its signed header's maxFee, never the
// node's unsigned figures.
export const maxFeeOf = (d) => BigInt(d.typedData.message.header.maxFee);
// The fee the chain holds back when it admits draft `d` (its fee
// reservation): the least of its fee limit and its worst case at the
// chain's base fees (GET /chain fees.base) for its bytes, with `entries`
// signatures of at most SIG_ENTRY_MOST bytes each, and its work. Here a
// quarter more, for the base fees moving before it lands, and never above
// its fee limit; with no base fees read, the fee limit itself.
export function reservationOf(d, fees, entries = 2) {
  const limit = maxFeeOf(d);
  const base = fees && Array.isArray(fees.base) ? fees.base.filter(plain) : [];
  const per = (kind) => base.filter((x) => x.kind === kind).reduce((a, x) => a + (whole(x.per_unit) || 0n), 0n);
  const work = whole(d.typedData && d.typedData.message && d.typedData.message.header ? d.typedData.message.header.maxWork : null);
  const size = typeof d.unsigned === "string" && /^0x([0-9a-fA-F]{2})*$/.test(d.unsigned) ? BigInt((d.unsigned.length - 2) / 2) : null;
  if (!base.length || work === null || size === null) return limit;
  const worst = work * per("ru") + (size + BigInt(entries) * BigInt(SIG_ENTRY_MOST)) * per("bytes");
  const held = worst + worst / 4n;
  return held < limit ? held : limit;
}
// A refusal because the account can't cover the fee it would hold back
// (0x0305): nothing was sent or charged, and the same signed transaction
// can go once enough arrives.
export const feeUncovered = (e) => /^0x0305\b/i.test(String((e && e.data && e.data.error && e.data.error.message) || (e && e.message) || ""));
// A checked draft can't be changed after its check: frozen, its typed
// data too, so what MetaMask is given is what was checked.
function deepFreeze(x) {
  if (x && typeof x === "object" && !Object.isFrozen(x)) { Object.freeze(x); for (const v of Object.values(x)) deepFreeze(v); }
  return x;
}
// The drafts this page checked, each with the ID it computed itself (the
// digest of the typed data it built, rebuildDraft): the only IDs a
// passkey, a recovery code or MetaMask is asked to sign here. Every one
// was checked whole (rebuildDraft): no other path registers a draft here.
// (0.31.1's checkedTyped, which registered typed data after checking only
// its types and its digest, is gone: Sign a request's reading goes through
// checkDescribed.) KEPT holds what each was checked against, for
// keepDraft; STRICT the drafts a strict entry checked, which MetaMask signs
// only through browserSigner (approveDrafts).
const CHECKED = new WeakMap();
const KEPT = new WeakMap();
// Follow the page's latest chain reading through copies of its check context.
// A held draft records its inputs only. Restoring it uses the new page's reading.
const CURRENT_CHAIN = Symbol("current chain");
const STRICT = new WeakSet();
export function idOf(d) {
  const id = d && typeof d === "object" ? CHECKED.get(d) : undefined;
  if (!id) throw Object.assign(new Error("a draft this page didn't check"), { words: tr("This app didn't check that change, so nothing was signed.") });
  return id;
}
// ---------------------------------------------------------------- the strict entries
// What a screen calls to draft and check (3 Dec): each returns a
// checked draft, the node's with the page's own typed data and txId in
// place of the node's, frozen and the only kind approveDrafts signs; or
// throws a refusal of one of two kinds, each with its own words and the
// reason (`detail`, its first problem) for Details:
//   - a mismatch, { words: MISMATCH_WORDS, detail, problems, mismatch: true };
//   - the clocks, when this computer's and the node's are more than ten
//     minutes apart: { words: clockWords(minutes), detail, problems,
//     clock: true }, whatever else is wrong (the window's checks lean on
//     the node's time).
// A node's refusal of the draft request itself is thrown as postJson threw
// it, for each screen's own words.
const mismatch = (problems) => Object.assign(new Error(problems.join("; ")), { words: problems[0] === LOW_FEE ? LOW_FEE_WORDS : MISMATCH_WORDS, detail: problems[0], problems, mismatch: true });
// A stale draft can be prepared again. Keep the usual refusal when the
// draft names future rules, the version is missing or anything else differs.
function differentRules(header, chain) {
  const draft = whole(header.ruleVersion), current = whole(chain?.rule_version);
  const err = mismatch([OTHER_RULES]);
  if (draft !== null && draft > 0n && current !== null && draft < current) err.words = NEW_DRAFT;
  return err;
}
// How far apart the node's time and this computer's clock are, in whole
// minutes, over the contexts checked; null when no context says.
const skewMinutes = (...os) => {
  const xs = os.map((x) => Math.abs(Number(x.now) - Number(clockOf(x)))).filter(Number.isFinite);
  return xs.length ? Math.max(1, Math.round(Math.max(...xs) / 60_000)) : null;
};
function refusal(problems, ...os) {
  if (!problems.includes(CLOCK_PROBLEM)) return mismatch(problems);
  return Object.assign(new Error(problems.join("; ")), { words: clockWords(skewMinutes(...os)), detail: CLOCK_PROBLEM, problems, clock: true });
}
const copyOf = (x) => { try { return JSON.parse(JSON.stringify(x)); } catch (_) { return null; } };
// The whole check of `d` against `req`, then `more(out)`'s problems (a
// held draft's or a described request's own, checked at `cur`), and the
// checked draft. `wallet`: the Wallet tab's own draft(), whose words stay
// its 0.31.1 ones (draftWords) until it moves to draftTx.
function checkedOrThrow(d, req, o, { wallet = false, more = () => [], cur = o } = {}) {
  const out = rebuildDraft(d, req, o);
  const problems = out.problems.length ? out.problems : more(out);
  if (problems.length) {
    if (problems.length === 1 && problems[0] === OTHER_RULES) throw differentRules(d.typedData.message.header, o.chain);
    if (wallet) throw Object.assign(new Error(problems.join("; ")), { words: draftWords(problems), detail: problems[0], problems, mismatch: true });
    throw refusal(problems, o, cur);
  }
  const mine = deepFreeze({ ...d, typedData: out.typed, txId: out.txId });
  CHECKED.set(mine, out.txId);
  KEPT.set(mine, { req: copyOf(req), at: { now: o.now, clock: clockOf(o), mostFee: o.mostFee === undefined || o.mostFee === null ? null : String(o.mostFee) } });
  if (o[CURRENT_CHAIN]) KEPT.get(mine).current = o[CURRENT_CHAIN];
  if (o.strict) STRICT.add(mine);
  return mine;
}
// The check's context for a page: this chain as the page read it (GET
// /chain), the node's time (S.now, in seconds) and this computer's clock,
// read at the call and never from S (a test fixes it by fixing Date.now).
// `extra`: mostFee, walletRules, sizeBytes, maxWork, firstNonce, shared;
// it can't replace the chain, the times or the network.
export const draftCtx = (S, extra = {}) => ({
  ...extra,
  [CURRENT_CHAIN]: () => S && S.chain,
  chain: S && S.chain, mainnet: !!(S && S.session && S.session.network === "mainnet"),
  now: Math.round((S && typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000), clock: Date.now(),
});
// The Wallet tab's draft (its words until it moves to draftTx).
export async function draft(req, o = {}) {
  const r = await postJson(DRAFT, req);
  return checkedOrThrow(r && r.data, req, o, { wallet: true });
}
// A draft the adapter fetched itself (Send's own-wallet route, through
// fromTransferDraft), checked whole.
export const checkedDraft = (d, req, o = {}) => checkedOrThrow(d, req, { ...o, strict: true });
// The node's draft of `req` (POST /api/v1/chain/id/draft), checked whole.
export async function draftTx(req, o = {}) {
  const r = await postJson(DRAFT, req);
  return checkedDraft(r && r.data, req, o);
}
// Send's own-wallet route (POST /api/v1/transfers/draft, chain-api
// send.rs): its answer { draft_id, typed_data, tx_id, fee } in the
// identity route's shape. It has no unsigned bytes, so its check takes
// `sizeBytes: TRANSFER_BYTES_MOST`; its submit names `draft_id`, kept.
export const fromTransferDraft = (r) => (plain(r) ? { draft_id: r.draft_id, typedData: r.typed_data, txId: r.tx_id, ...(r.fee !== undefined ? { fee: r.fee } : {}) } : r);
// Several transactions from one signer and lane (a namespace), drafted in
// order with explicit consecutive numbers: n0 is `o.firstNonce` when given
// (rules.js nextNonces, then the nonce tracker), else the first draft's
// own; each later one asks for the next. The node takes a number from
// its head when none is asked (chain-api draft.rs), so drafts made before
// the first lands would share one, and at most one would land.
export async function draftRun(reqs, o = {}) {
  if (!Array.isArray(reqs) || !reqs.length) throw mismatch(["it isn't a draft"]);
  const first = o.firstNonce === undefined || o.firstNonce === null ? null : whole(String(o.firstNonce));
  if (first === null && o.firstNonce !== undefined && o.firstNonce !== null) throw mismatch(["its number isn't the one asked for"]);
  const out = [];
  let n = first;
  for (const r of reqs) {
    if (!plain(r)) throw mismatch(["it isn't a draft"]);
    if (n !== null && r.nonce !== undefined && r.nonce !== null && whole(String(r.nonce)) !== n) throw mismatch(["its changes aren't numbered one after another"]);
    const d = await draftTx(n === null ? r : { ...r, nonce: n.toString() }, o);
    out.push(d);
    n = whole(String(d.typedData.message.header.nonce)) + 1n;
  }
  const p = checkRun(out, o);
  if (p.length) throw mismatch(p);
  return out;
}
// Checked drafts `ds` as one run: one namespace (principal, entry 0's
// keyId, or 0 for a shared account when `o.shared`, and lane) and numbers
// one after another, with no gap, repeat or other order. [] when it is.
export function checkRun(ds, o = {}) {
  if (!Array.isArray(ds) || !ds.length) return ["it isn't a draft"];
  try { ds.forEach(idOf); } catch (_) { return ["a draft this page didn't check"]; }
  const hs = ds.map((d) => d.typedData.message.header);
  const space = (h) => `${lc(h.principal)}|${o.shared ? ZERO32 : lc(h.keyId)}|${Number(h.nonceLane)}`;
  if (hs.some((h) => space(h) !== space(hs[0]))) return ["its changes wouldn't wait in one line"];
  const n0 = whole(String(hs[0].nonce));
  if (n0 === null || hs.some((h, i) => whole(String(h.nonce)) !== n0 + BigInt(i))) return ["its changes aren't numbered one after another"];
  return [];
}
// A checked draft to keep in storage while it waits for another signer (a
// join, a merge, a held signing-rules change): plain JSON with what it was
// checked against and when.
export function keepDraft(d) {
  idOf(d);
  const k = KEPT.get(d);
  if (!k || !plain(k.req)) throw mismatch(["a draft this page didn't check"]);
  const kept = { typedData: d.typedData, txId: d.txId };
  for (const f of ["unsigned", "fee", "draft_id", "opType", "opVersion"]) if (d[f] !== undefined) kept[f] = d[f];
  return copyOf({ req: k.req, draft: kept, checkedAt: k.at });
}
// A kept draft (keepDraft) checked whole again, at the time it was first
// checked, then still good now: inside its window at the node's time
// `o.now`, with this computer's clock near it. `o.mostFee`, when given, is
// the fee the page shows now; else the one first shown.
export function restoreDraft(rec, o = {}) {
  if (!plain(rec) || !plain(rec.req) || !plain(rec.draft) || !plain(rec.checkedAt)) throw mismatch(["it isn't a draft"]);
  const at = rec.checkedAt;
  const then = { ...o, now: at.now, clock: at.clock, mostFee: o.mostFee !== undefined && o.mostFee !== null ? o.mostFee : at.mostFee, strict: true };
  return checkedOrThrow(rec.draft, rec.req, then, { more: (out) => stillGood(out.typed, o), cur: o });
}
function stillGood(typed, o) {
  const now = Number(o.now), clock = clockOf(o);
  if (!Number.isFinite(now) || !Number.isFinite(Number(clock)) || Math.abs(now - Number(clock)) > CLOCK_ROOM_MS) return [CLOCK_PROBLEM];
  if (whole(String(typed.message.header.expiresAt)) <= BigInt(Math.floor(now))) return ["its time ran out"];
  return [];
}
// A request's header as its unsigned bytes hold it (chain-tx
// Envelope::unsigned_bytes, TxHeader::encode): schema 0x4001 version 1,
// the network, then the rule version, principal, key type, keyId, authRef
// (a 0, or a 1 and 32 bytes), nonceLane, nonce, notBefore and expiresAt
// (ms). Null for other bytes. (rules.js headerOfUnsigned's reading, which
// rules.js can take from here.)
export function headerOfBytes(u) {
  const x = String(u || "").toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]+$/.test(x) || !x.startsWith("40010001")) return null;
  const at = (i, n) => x.slice(2 * i, 2 * (i + n));
  const word = (i) => BigInt(`0x${at(i, 8)}`).toString();
  const ref = at(105, 1);
  const off = ref === "00" ? 106 : ref === "01" ? 138 : 0;
  if (!off || x.length < 2 * (off + 28)) return null;
  return { networkId: `0x${at(4, 32)}`, principal: `0x${at(40, 32)}`, keyId: `0x${at(73, 32)}`, nonceLane: parseInt(at(off, 4), 16), nonce: word(off + 4), notBefore: word(off + 12), expiresAt: word(off + 20) };
}
// The table's entry whose primary type is `primary`: { op, version,
// variantCase? }, or null.
function specOfPrimary(primary) {
  if (typeof primary !== "string") return null;
  for (const x of Object.values(TX_TYPES)) {
    if (x.primary === primary) return { op: x.op, version: 1 };
    for (const [k, y] of Object.entries(x.cases || {})) if (y.primary === primary) return { op: x.op, version: 1, variantCase: Number(k) };
  }
  for (const x of CHAMPION_FORMS) if (x.primary === primary) return { op: x.op, version: x.version };
  for (const x of Object.values(TX_TYPES_V2)) if (x.primary === primary) return { op: x.op, version: x.version };
  return null;
}
// Sign a request: the node's reading `{ typedData, txId, unsigned }` of a
// pasted request, where this page asked nothing. Its request is read from
// the typed data itself, so the check holds what isn't "as asked": exactly
// the table's types, this network and the chain's rule version, a wallet's
// kind of signer and no Auto-approve key, a lane its kind of change uses
// (and a wallet's own rules on 8 to 15, with `o.walletRules`), no sponsor,
// tip or Ethereum read, a window the chain takes that starts now (no later
// than a minute ahead, as the page's own drafts do: a co-signature for a
// change months away would outlive what it was asked for) and hasn't ended,
// the node's clock near this computer's, a fee within the network's
// ceiling (and at most `o.mostFee` when given), the typed header the
// bytes' own, and the txId its digest. cosign.js keeps its own request
// checks and what it shows.
export function checkDescribed(x, o = {}) {
  const typed = plain(x) ? x.typedData : null;
  const m = plain(typed) && plain(typed.message) ? typed.message : null;
  const hd = m && plain(m.header) ? m.header : null;
  const found = plain(typed) ? specOfPrimary(typed.primaryType) : null;
  if (!found) throw mismatch(["this app doesn't sign that kind of change"]);
  // a proposal's steps are signed only on the proposal's own pages
  // (chain.js SIGN_FIRST_ONLY), never as a pasted request
  if (SIGN_FIRST_ONLY.some((k) => TX_TYPES[k] && TX_TYPES[k].op === found.op)) throw mismatch(["a proposal's steps are signed only on the proposal's own page"]);
  if (!hd || !plain(m.body)) throw mismatch(["it isn't a draft"]);
  const key = canonValue("bytes32", hd.keyId);
  if (!key || !/^0x0{24}[0-9a-f]{40}$/.test(key)) throw mismatch(["it would be signed by another kind of signer"]);
  const req = {
    opType: found.op, opVersion: found.version, ...(found.variantCase ? { variantCase: found.variantCase } : {}),
    principal: same(hd.principal, ZERO32) ? null : hd.principal, keyType: whole(hd.keyType) === null ? -1 : Number(hd.keyType), signer: "0x" + key.slice(26),
    nonceLane: whole(hd.nonceLane) === null ? -1 : Number(hd.nonceLane), nonce: String(hd.nonce), notBefore: String(hd.notBefore), expiresAt: String(hd.expiresAt),
    maxFee: String(hd.maxFee), maxWork: String(hd.maxWork), body: m.body,
  };
  const shown = o.mostFee !== undefined && o.mostFee !== null ? o.mostFee : String(hd.maxFee);
  return checkedOrThrow({ typedData: typed, txId: x.txId, unsigned: x.unsigned, championFunding: x.championFunding, committee: x.committee }, req, { ...o, mostFee: shown, strict: true, championRequest: true },
    { more: (out) => [...bytesProblems(x.unsigned, out.typed), ...startsNow(out.typed, o), ...stillGood(out.typed, o)] });
}
// A reading's window starts now: no later than a minute after the node's
// time `o.now`.
function startsNow(typed, o) {
  const now = Number(o.now);
  return Number.isFinite(now) && whole(String(typed.message.header.notBefore)) > BigInt(Math.floor(now)) + 60_000n ? ["its start time isn't now"] : [];
}
function bytesProblems(u, typed) {
  const b = headerOfBytes(u), h = typed.message.header;
  if (!b) return ["its bytes aren't a 6529 transaction"];
  const n = (v) => String(whole(String(v)));
  if (!same(b.networkId, typed.domain.salt) || !same(b.principal, h.principal) || !same(b.keyId, h.keyId) || b.nonceLane !== Number(h.nonceLane)
    || b.nonce !== n(h.nonce) || b.notBefore !== n(h.notBefore) || b.expiresAt !== n(h.expiresAt)) return ["its bytes aren't the change it describes"];
  return [];
}
// MetaMask (keyType 1) as a signer in approveDrafts' plans: it signs a
// draft this page checked, over that draft's own typed data (the page's,
// whose digest is the ID approveDrafts signs by), and nothing else. The
// only keyType 1 signer approveDrafts takes for a draft a strict entry
// checked: each one is frozen and kept in BROWSER_SIGNERS, so no screen's
// own `ethSign` signs anything else in its place.
// `provider`: an EIP-1193 provider, or a function that gives one when it
// signs (window.ethereum, read then). `words`, when given: { missing,
// failed, bad }, and a refused prompt (4001) is `kind: "cancelled"` with no
// words, any other failure `kind: "failed"` with `words.failed`; without
// it the provider's own errors come through as they are. `normalize`: the
// signature as the chain takes it (the Wallet tab's v of 00 or 01 to 1b or
// 1c), or null for one it can't use.
const BROWSER_SIGNERS = new WeakSet();
const NO_METAMASK = "There's no wallet app in this browser. Open this page where your wallet app is.";
const BAD_SIGNATURE = "Your wallet app gave an approval the 6529 network can't use. Nothing was sent.";
export function browserSigner(provider, address, { normalize, words } = {}) {
  const s = Object.freeze({
    keyType: 1, keyAddress: lc(address),
    ethSign: async (d) => {
      idOf(d);
      const eth = typeof provider === "function" ? provider() : provider;
      if (!eth || typeof eth.request !== "function") throw Object.assign(new Error("no wallet in this browser"), { words: (words && words.missing) || NO_METAMASK });
      let sig;
      try {
        sig = await eth.request({ method: "eth_signTypedData_v4", params: [address, JSON.stringify(d.typedData)] });
      } catch (e) {
        if (!words) throw e;
        throw Object.assign(new Error("not approved"), { kind: e && e.code === 4001 ? "cancelled" : "failed", words: e && e.code === 4001 ? null : words.failed || null });
      }
      if (!normalize) return sig;
      const n = normalize(sig);
      if (!n) throw Object.assign(new Error("a signature the chain can't use"), { words: (words && words.bad) || BAD_SIGNATURE });
      return n;
    },
  });
  BROWSER_SIGNERS.add(s);
  return s;
}
// The words a keyType 1 signer that isn't browserSigner's gets, for a
// draft a strict entry checked.
const OWN_SIGNER = "This app signs with a wallet app only through its own check, so nothing was signed.";

// ---------------------------------------------------------------- approvals
// Signs drafts `ds` (in submit order) with the signers each needs: `plan`
// per draft {signer, cosigners, newSigners} of signer objects, each either
// {keyType: 6, passkey} or {keyType: 5, code} (a recoverySigner). Every
// passkey approves all its drafts in ONE prompt (a batch, B3 check 4);
// the code signs without one. Returns per draft the signature list in the
// chain's order: entry 0, co-signers ascending, new signers ascending.
// Each draft is signed by the ID the page computed for it when it checked
// it (idOf): an unchecked draft, or a node's txId, is never signed, by a
// passkey, the recovery code or MetaMask. MetaMask signs a draft a strict
// entry checked only as browserSigner's signer: any other keyType 1
// signer, with its own `ethSign`, is refused before anything is signed.
// The Wallet tab's own draft() keeps its own MetaMask signer (wallet.js
// everydaySigner, a wallet protected on 6529) until that tab moves to
// draftTx, where it becomes browserSigner(() => window.ethereum,
// address, { normalize, words }).
export async function approveDrafts(ds, plans, o = {}) {
  const ids = ds.map(idOf);
  // Check every draft before the first prompt. A later draft can still be
  // waiting for another signer when the page reads a new set of rules.
  for (const d of ds) {
    const current = KEPT.get(d).current;
    if (!current) continue;
    const chain = current();
    if (!chain || !chain.network_id || whole(chain.rule_version) === null) {
      const err = mismatch(["this page couldn't read the current network rules"]);
      err.words = "Wait for your validator to read the network rules, then review the draft again.";
      throw err;
    }
    if (!same(chain.network_id, d.typedData.domain.salt)) throw mismatch(["it is for another network"]);
    const header = d.typedData.message.header;
    if (whole(chain.rule_version) !== whole(header.ruleVersion)) throw differentRules(header, chain);
  }
  ds.forEach((d, i) => {
    const signers = [plans[i].signer, ...(plans[i].cosigners || [])];
    if (STRICT.has(d) && signers.some((s) => s && s.keyType === 1 && !BROWSER_SIGNERS.has(s))) throw Object.assign(new Error("a MetaMask signer that isn't browserSigner's"), { words: OWN_SIGNER });
  });
  const byPasskey = new Map();
  plans.forEach((pl, i) => {
    for (const s of [pl.signer, ...(pl.cosigners || []), ...(pl.newSigners || [])]) {
      if (s.keyType !== 6) continue;
      const k = lc(s.keyAddress);
      if (!byPasskey.has(k)) byPasskey.set(k, { s, ids: [] });
      byPasskey.get(k).ids.push(ids[i]);
    }
  });
  const sigs = new Map();
  for (const [k, { s, ids }] of byPasskey) {
    for (let i = 0; i < ids.length; i += 8) {
      const out = await approve(s.passkey, ids.slice(i, i + 8), o);
      for (const r of out) sigs.set(`${k}:${lc(r.txId)}`, r);
    }
  }
  // an Ethereum wallet (MetaMask) signs each draft's typed data, the page's
  // own, whose digest is the ID
  const eth = new Map();
  for (let i = 0; i < ds.length; i++) {
    for (const s of [plans[i].signer, ...(plans[i].cosigners || [])]) if (s.keyType === 1) eth.set(`${lc(s.keyAddress)}:${lc(ids[i])}`, { sig: await s.ethSign(ds[i]), proof: undefined });
  }
  const one = (s, txId) => {
    if (s.keyType === 6) return sigs.get(`${lc(s.keyAddress)}:${lc(txId)}`);
    if (s.keyType === 5) return s.code.sign(txId);
    if (s.keyType === 1) return eth.get(`${lc(s.keyAddress)}:${lc(txId)}`);
    throw new Error("an unknown signer");
  };
  const asc = (list) => [...(list || [])].sort((x, y) => (lc(x.keyAddress) < lc(y.keyAddress) ? -1 : 1));
  return ds.map((d, i) => {
    const pl = plans[i];
    const entry = (s, role) => { const r = one(s, ids[i]); return r.proof === undefined ? { role, keyType: s.keyType, sig: r.sig } : { role, keyType: s.keyType, sig: r.sig, proof: r.proof }; };
    return [entry(pl.signer, ROLE.SIGNER), ...asc(pl.cosigners).map((s) => entry(s, ROLE.COSIGNER)), ...asc(pl.newSigners).map((s) => entry(s, ROLE.NEW_SIGNER))];
  });
}
export const codeSigner = (raw) => { const c = recoverySigner(raw); return { keyType: 5, keyAddress: c.keyAddress, keyDesc: c.keyDesc, code: c }; };
export const passkeySigner = (kept) => ({ keyType: 6, keyAddress: kept.keyAddress, rpId: kept.rpId, passkey: passkeyOf(kept) });

// Submits in order; returns per draft {txId, ok, error}. A refusal stops
// the rest: later drafts of a batch depend on the earlier ones (the rules
// before the identity, B5 "Batches").
export async function submitAll(ds, sigLists) {
  const out = [];
  for (let i = 0; i < ds.length; i++) {
    try {
      const r = await postJson(SUBMIT, { unsigned: ds[i].unsigned, signatures: sigLists[i] });
      out.push({ txId: (r && r.data && r.data.txId) || ds[i].txId, ok: true });
    } catch (e) {
      out.push({ txId: ds[i].txId, ok: false, lost: !!(e && e.lost), error: e });
      if (!(e && e.lost)) break;
    }
  }
  return out;
}
// The Auto-approve keys of the identity a wallet is bound to (the spec
// writer's route): {principalId, timeMs, keys: [{keyId, status, grantId,
// grant: {grantId, version, expiresAt, live, ops, ...}}], more}; null when
// the wallet is in no identity or the route isn't there.
export const readKeys = (address) => getJson(`${WALLETS}/${lc(address)}/keys?at=head`).then((r) => (r && r.data) || null, () => null);
// The read's answer: its object, null (no limits), or undefined when the
// node has no such read or didn't answer (the words then carry no figures).
export const readHandleRules = () => getJson(HANDLE_RULES).then((r) => (r && "data" in r ? r.data : undefined), () => undefined);
export const txStatus = (id) => getJson(`${ID_API}/tx/${lc(id)}`).then((r) => r.data).catch((e) => (e && e.status === 404 ? null : undefined));

// A payment past what its wallet's limit lets it send now (0x042F, rule
// version 17), in the words the Wallet page, Sign a request and the
// Identity page all show.
export const OVER_WINDOW_WORDS = "That's more than this wallet can send at once, so nothing was sent. Send a smaller amount, or wait until its sending limit refills.";
// 0x0217 (OVER_DAILY_LIMIT), in the words the Wallet page, Auto-approve
// and the Identity page share, the currency (CUR) filled in when called.
// A payment's amount: over what's left of the daily limit, or more than
// the wallet can spend above its reserve.
export const overLimitWords = () => tr`That's more than this wallet can send right now. It's either over what's left of its daily limit, or it would leave less in the wallet than its rules keep back. Send less, wait until the daily limit refills, or add ${CUR} to the wallet.`;
// The fee (header field 13, maxFee): paying it would leave less than the
// reserve, whatever is sent.
export const feeReserveWords = () => tr`The fee would leave less in this wallet than its rules keep back. Add ${CUR} to the wallet, then try again.`;
// By the field the refusal's detail names ("0xNNNN NAME, detail D" as
// chain-api writes it, D = field << 16 | item, header field n as field
// 0x100 + n): header field 13 the fee's words; a payment's amount (body
// field 2, 4 or 6), or a detail not read, the payment's.
const FEE_FIELD = 0x100 + 13;
export function dailyLimitWords(msg) {
  const d = /detail (\d+)/.exec(String(msg || ""));
  return d && Math.floor(Number(d[1]) / 65536) === FEE_FIELD ? feeReserveWords() : overLimitWords();
}
// The plain words for a refusal from the chain or the page's own check.
// `dev`: the wallet's everyday signer by its name ("this computer", or
// "MetaMask" for a wallet protected on 6529). `ctx`, when the caller has
// it: `op`, the refused transaction's operation, and `rows`, its
// signature list ([{ role, keyType, signer }]).
export function refusalWords(e, dev = "this computer", ctx = {}) {
  if (!e) return tr("That didn't go through. Nothing was sent.");
  if (e.words) return e.words;
  if (e.kind === "cancelled") return tr("Not approved. Nothing was sent and nothing was charged.");
  if (e.kind === "unsupported") return BROWSER_WORDS;
  const msg = String((e.data && e.data.error && e.data.error.message) || e.message || "");
  const m = /^(0x[0-9a-fA-F]{4})/.exec(msg);
  const code = m ? m[1].toLowerCase() : null;
  // a merge's later entry whose wallet has its own rules, and whose key
  // alone doesn't meet their POLICY part (P61 rule version 10 under wallet
  // rules): the wallet the refusal names
  if (code === "0x2212" && ctx.op === "IDENTITY_MERGE") { const r = refusedRow(msg, ctx.rows); return mergeRuleWords(r && r.signer); }
  const known = {
    "0x0305": "This wallet doesn't hold enough $fake6529 for the fee yet. Nothing was sent or charged.",
    "0x0216": `Your wallet is locked, so ${dev} can't pay alone. Your recovery code can approve with it.`,
    "0x0217": dailyLimitWords(msg),
    "0x042f": OVER_WINDOW_WORDS,
    "0x0218": "That lock can't be made now: the same signer locked it in the last 7 days, or it changes nothing.",
    "0x0212": `This needs another signer too: ${dev} with your recovery code. Nothing was sent.`,
    "0x2212": "Your identity's own rules already cover this wallet, so it can't have rules of its own. Nothing was sent.",
  };
  return (code && known[code]) || tr("That didn't go through. Nothing was sent.");
}
const shortAddr = (a) => `${String(a).slice(0, 6)}…${String(a).slice(-4)}`.toLowerCase();
// A merge's wallet whose own signing rules its key alone doesn't meet, in
// words (the merge page's check before any draft, and the chain's 0x2212).
export const mergeRuleWords = (w) => tr`${w ? shortAddr(w) : "A wallet that signs"} has its own signing rules, and its key alone can't approve this merge. Nothing was sent.`;
// The entry a refusal names: a signature list's item (field 0x200 of the
// detail, as chain-api writes it: "0xNNNN NAME, detail D"), counted from
// 1, read against the list as drafted; null for any other refusal.
export function refusedRow(msg, rows) {
  const d = /detail (\d+)/.exec(String(msg || ""));
  if (!d || !Array.isArray(rows)) return null;
  const detail = Number(d[1]);
  if (Math.floor(detail / 65536) !== 0x200) return null;
  const row = rows[(detail % 65536) - 1];
  return row && /^0x[0-9a-fA-F]{40}$/.test(String(row.signer || "")) ? row : null;
}
// What the chain, the node or the browser said, for Details.
export const refusalDetail = (e) => (e ? (e.data && e.data.error && e.data.error.message) || e.message || null : null);

// ---------------------------------------------------------------- held payments
// A signed transaction the node sends at its time (Part C 3.2): {submit: the exact submit
// body, txId, notBeforeMs}, at most a day ahead. The node keeps it in memory
// only, so a restart forgets it: the page keeps the signed body too and says
// "Not sent" when the node's list no longer has it. Without the route
// (404), the page sends it while it is open.
export const HOLD_MOST_MS = 86_400_000;
// A 409 names what the node already has of this txId: already_held
// (waiting or sending: it holds it), already_cancelled (it cancelled it
// before sending it, from any page: `cancelled`), already_sent (sent, not
// confirmed, failed or not landed: `sent`). A 409 with no code, from an
// older node: it holds it.
export async function holdPayment({ submit, txId, notBeforeMs }) {
  try {
    const r = await postJson(HOLD, { submit, txId, notBeforeMs });
    return { byNode: true, ...(r && r.data) };
  } catch (e) {
    if (e && e.status === 404) return { byNode: false };
    if (e && e.status === 409) {
      const code = e.data && e.data.error && typeof e.data.error === "object" ? e.data.error.code : null;
      return { byNode: true, already: true, ...(code === "already_cancelled" ? { cancelled: true } : code === "already_sent" ? { sent: true } : {}) };
    }
    throw e;
  }
}
// The node's held transactions: [{txId, notBeforeMs, state, answer}], or
// null without the route.
export const listHeld = () => getJson(HOLD).then((r) => (r && r.data) || [], (e) => (e && e.status === 404 ? null : undefined));
// What the node said to a cancel: "cancelled" (it held it and took it out
// before sending it); "already_cancelled" (cancelled before, still before
// sending it); "already_sent", "already_refused" or "sending" (409: past
// waiting); "not_held" (404: it doesn't hold that txId, which an older node
// also answers for one it has sent already). Any other refusal is thrown.
export const CANCEL_LATE = ["already_sent", "already_refused", "already_cancelled", "sending"];
export async function cancelHeld(txId) {
  try { await postJson(`${HOLD}/cancel`, { txId }); return "cancelled"; } catch (e) {
    const code = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error.code : null;
    if (e && e.status === 404) return "not_held";
    if (e && e.status === 409) return CANCEL_LATE.includes(code) ? code : "sending";
    throw e;
  }
}

// ---------------------------------------------------------------- money waiting for a new wallet
// From rule version 11 (P61 "Held transfers from addresses"; chain-tx
// held_transfers.rs, chain-exec money.rs lands_at_once): money of at least
// MIN_WAITING sent to an address that has never signed anything waits for
// it, and goes back to the sender after WAITING_DAYS. The address takes it
// in with PENDING_CLAIM, whose fee comes out of what it takes in (chain-exec
// fees.rs payer_of, Payer::ClaimedTotal); no sponsor may pay it
// (chain-tx sponsor.rs NO_SPONSOR). Any transaction the address signs proves
// it, so later money lands at once (chain-exec tx.rs envelope_writes).
//
// The read: GET /v1/held/{address} (chain-api api_mode/held.rs), here under
// the identity routes. Of its answer the page takes only the money waiting
// for that address: each item's ID, amount and the time it goes back.
export const WAITING = `${ID_API}/held`;
// The most items one claim takes (chain-tx schema.rs: pendingIds, a set of
// at most 16; chain-api held.rs CLAIM_MAX_ITEMS).
export const CLAIM_MOST = 16;
// Rule version 11's figures (chain.js MIN_WAITING, WAITING_DAYS): the
// read's own minPendingAmount and pendingExpiryMs, when it gives them, win.
export { MIN_WAITING, WAITING_DAYS, HELD_FROM_RULE_VERSION };
const ID32 = /^0x[0-9a-f]{64}$/;
const DIGITS = /^\d{1,78}$/;
// The held read's answer `d` for `address`, checked: { items: [{pendingId,
// amount, expiresAt}] soonest to go back first, each holding more than 0,
// minWaiting, days }. null when it isn't that shape, or is another
// address's: then nothing is taken in from it.
export function waitingOf(d, address) {
  if (!d || typeof d !== "object" || !Array.isArray(d.waitingForYou)) return null;
  if (d.address !== undefined && lc(d.address) !== lc(address)) return null;
  const items = [], seen = new Set();
  for (const x of d.waitingForYou) {
    if (!x || typeof x !== "object") return null;
    const id = lc(x.pendingId), amount = String(x.amount), at = String(x.expiresAt);
    if (!ID32.test(id) || !DIGITS.test(amount) || !/^\d{1,16}$/.test(at)) return null;
    // a zero is nothing to take in (the read leaves those out, 1.10)
    if (BigInt(amount) === 0n || seen.has(id)) continue;
    seen.add(id);
    items.push({ pendingId: id, amount, expiresAt: Number(at) });
  }
  items.sort((a, b) => a.expiresAt - b.expiresAt || (a.pendingId < b.pendingId ? -1 : 1));
  const min = DIGITS.test(String(d.minPendingAmount)) ? BigInt(String(d.minPendingAmount)) : MIN_WAITING;
  const days = /^\d{1,16}$/.test(String(d.pendingExpiryMs)) ? Math.round(Number(d.pendingExpiryMs) / 86_400_000) : WAITING_DAYS;
  return { items, minWaiting: min.toString(), days };
}
// The read for `address`: its checked answer, null when this node has no
// such read (404, a node before rule version 11's release), or undefined
// when it didn't answer or answered something else.
export const readWaiting = (address) => getJson(`${WAITING}/${lc(address)}?at=head`).then(
  (r) => waitingOf(r && typeof r === "object" && "data" in r ? r.data : r, address) || undefined,
  (e) => (e && e.status === 404 ? null : undefined));
// What one claim takes of `items` (waitingOf's), leaving out `skip` (IDs a
// claim this page sent already takes): the soonest to go back, up to
// CLAIM_MOST. { ids (ascending, as the chain keeps a set), total, soonest
// (the earliest time one goes back), key (the set, to see a change) }.
export function claimPick(items, skip = []) {
  const out = (items || []).filter((x) => !skip.includes(x.pendingId)).slice(0, CLAIM_MOST);
  const ids = out.map((x) => x.pendingId).sort();
  return { ids, total: out.reduce((a, x) => a + BigInt(x.amount), 0n).toString(), soonest: out.length ? Math.min(...out.map((x) => x.expiresAt)) : null, key: ids.join(",") };
}
// The claim's body, from this page's own template: the IDs, ascending.
export const claimBody = (ids) => ({ pendingIds: [...new Set(ids.map(lc))].sort() });
// Every draft of a batch has its whole signature list, each entry signed:
// entry 0, its co-signers and its new signers (approveDrafts' order). The
// page sends nothing unless this holds for all of them.
export function signedWhole(plans, sigLists) {
  if (!Array.isArray(sigLists) || sigLists.length !== plans.length) return false;
  return plans.every((pl, i) => {
    const want = 1 + (pl.cosigners || []).length + (pl.newSigners || []).length;
    const got = sigLists[i];
    return Array.isArray(got) && got.length === want && got.every((x) => x && typeof x.sig === "string" && /^0x[0-9a-fA-F]+$/.test(x.sig));
  });
}
// Waits until transaction `id` is in a block on this node's chain: "in" (in
// a block or final), "failed" (in a block, refused there), "gone" (neither
// a block nor the pool holds it, read twice), or "late" past `mostMs`.
export async function waitInBlock(id, { everyMs = 3000, mostMs = 600_000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), clock = () => Date.now() } = {}) {
  const until = clock() + mostMs;
  let missing = 0;
  for (;;) {
    const s = await txStatus(id);
    if (s && (s.status === "in_block" || s.status === "final")) return { state: "in", status: s };
    if (s && s.status === "failed") return { state: "failed", status: s };
    if (s === null && ++missing >= 2) return { state: "gone" };
    if (clock() >= until) return { state: "late" };
    await sleep(everyMs);
  }
}
export { sortIds, fromHex };
