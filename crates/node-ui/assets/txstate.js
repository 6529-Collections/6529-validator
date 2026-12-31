import { tr } from "./language.js";
// A transaction's progress in the words every screen uses. It is done as
// soon as a block on the chain holds it with a result that went through,
// with a small note until that block is final, the way sites show a
// transaction once it is in a block. A block that held it and then wasn't
// kept says so plainly: the transaction waits for a later block, and past
// its expiry the page says to look for it before sending it again.
//
// What the node does with such a block (chain-node shell/run.rs): every
// transaction of a block the head move took off the chain goes back to the
// pool, and a later block can take it until its expiresAt. Each block runs
// on its parent's state, so nothing the dropped block did, its fee
// included, is on the kept chain.

import { getJson } from "./lib.js";

export const DONE = "Done";
export const FAILED = "Failed";
export const WAITING = "Waiting for a block";
export const FINAL_SOON = "Final in a few minutes";
export const NOT_KEPT = "The block it was in wasn't kept.";
// Past its expiresAt.
export const NOT_KEPT_CHECK = "The block it was in wasn't kept. Check whether it appears here before you send it again.";
// The agreed words for one that can never land. No screen shows them yet:
// a 404 from GET /v1/tx doesn't prove that while the node's index can
// have a gap (an index write that failed stops it recording blocks,
// chain-node read/ports.rs; a rebuild leaves a block whose bytes it
// couldn't read without its transactions). They wait for the node to
// answer 503 while its index has such a gap.
export const GONE = "Didn't go through";
export const NOT_KEPT_GONE = "The block it was in wasn't kept, so nothing changed and no fee was taken. You can send it again.";

// The note beside Done until its block is final: the time where the page
// has an estimate (already written in the page's time, "14:32"), else a
// few minutes.
export const finalNote = (at) => (at ? tr`Final at about ${at}` : FINAL_SOON);

const num = (x) => (x == null || x === "" || !Number.isFinite(Number(x)) ? null : Number(x));

// Whether the page's time (`now`, ms) is at or past expiresAt (`until`,
// ms), when no new block can take it.
const ended = (until, now) => {
  const u = num(until);
  return u != null && u > 0 && (num(now) ?? Date.now()) >= u;
};
// The note for one that waits again: until when a later block can still
// take it, its expiresAt written by `at` in the page's time; without a
// known expiresAt, that a later block still can; and past expiresAt,
// until the check below is sure, to look for it before sending it again.
export function waitNote(until, now, at) {
  const u = num(until);
  if (ended(u, now)) return NOT_KEPT_CHECK;
  return u != null && u > 0 && at ? tr`${NOT_KEPT} It can still go into a later block until ${at(u)}.` : tr`${NOT_KEPT} It can still go into a later block.`;
}

// The states an answer has once a block on the chain holds it: GET
// /v1/tx's `status`, or a row's `state` (GET /chain/tx, an account's
// transfers).
const IN = new Set(["in_block", "final", "failed"]);
const key = (id) => String(id || "").toLowerCase();

// The blocks the page saw transactions in, kept in its state (S.txSeen)
// while the tab is open: by ID, { height, root, until, final, sure,
// askedAt }, `until` its expiresAt (ms) where the page knew it, `final`
// once seen in a final block (which no head move takes off the chain, so
// a later 404 there isn't a block that wasn't kept), `sure` what the check
// below found. A tab opened again starts with none, and then says
// only what the node says. Without a state, a list that keeps nothing.
export const memo = (S) => (S && typeof S === "object" ? S.txSeen || (S.txSeen = new Map()) : new Map());

// Notes in `m` an answer or a row that a block on the chain holds;
// anything else is left as it was. A new height with no root forgets the
// old root, which named another block. Final: a final row, or one whose
// block is final (a transaction that failed in a final block too).
export function see(m, id, t, until) {
  const st = t && (t.status || t.state);
  if (!id || !IN.has(st)) return;
  const was = m.get(key(id)) || {};
  const b = t.block && typeof t.block === "object" ? t.block : { root: t.block, height: t.height };
  const height = num(b.height), moved = height != null && was.height != null && height !== was.height;
  m.set(key(id), {
    height: height ?? was.height ?? null,
    root: b.root ? key(b.root) : moved ? null : was.root ?? null,
    until: num(until) > 0 ? num(until) : was.until ?? null,
    final: st === "final" || b.final === true || !!was.final,
    sure: null,
    askedAt: 0,
  });
}
export const seenBlock = (m, id) => m.get(key(id)) || null;

// Whether no block can take the transaction any more: the chain's last
// final block (`finalTime`, ms, GET /chain's finalized.time) is at or past
// its expiresAt (`until`, ms). A block takes a transaction only while its
// time is before expiresAt, and final blocks don't change.
export function pastExpiry(until, finalTime) {
  const u = num(until), f = num(finalTime);
  return u != null && u > 0 && f != null && f >= u;
}

// Before a page says anything more of a transaction whose block wasn't
// kept, past its expiry, it checks once, with three reads in this order,
// so each answer is newer than the one before:
// 1. GET /chain: the chain's final blocks are at or past its expiresAt
//    (where the page knows it; a row's send book has decided that itself);
// 2. GET /v1/tx/{id}: a 404, the node having read its chain and found it
//    neither in a block on it nor in its pool;
// 3. GET /chain/block/{height}: the chain's final block at the height the
//    page saw it at, with another root than the one it saw.
// The third rules out a block that was kept but whose transactions this
// node's index lacks: a rebuild from damaged files keeps a block whose
// bytes it couldn't read with no transactions (chain-node
// store/index/rebuild.rs), and the block route reads the stored chain.
// The same root: "kept", and the page says nothing more. Another root:
// "other", the block it was in is certainly not kept, and it isn't asked
// again; the page still says only to look for it (GONE above). Anything
// else, a 503 or no answer among it: not sure, asked again after a while.
// Without the seen block's height and root (an account's transfer rows
// name none) the page doesn't ask.
const ASK_AGAIN_MS = 30000;
async function check(id, s, redraw) {
  s.sure = "asking";
  s.askedAt = Date.now();
  let out = null;
  try {
    const c = s.until != null ? await getJson("/api/v1/chain") : null;
    if (s.until == null || pastExpiry(s.until, c && c.finalized && c.finalized.time)) {
      let t;
      try {
        t = await getJson(`/api/v1/chain/id/tx/${key(id)}`);
      } catch (e) {
        t = e && e.status === 404 ? null : undefined;
      }
      if (t === null && s.height != null && s.root) {
        const b = await getJson(`/api/v1/chain/block/${s.height}`);
        if (b && b.state === "final" && b.root) out = key(b.root) === s.root ? "kept" : "other";
      }
    }
  } catch (_) {
    out = null;
  }
  s.sure = out;
  if (out && redraw) redraw();
}
// What the check found: "kept", or null otherwise (and it asks, unless it
// is asking, asked within ASK_AGAIN_MS, or found another root).
function sureOf(id, s, redraw) {
  if (s.sure === "kept") return "kept";
  if (s.sure === "other" || s.height == null || !s.root) return null;
  if (s.sure !== "asking" && Date.now() - s.askedAt >= ASK_AGAIN_MS) check(id, s, redraw);
  return null;
}

// What became of a transaction this page saw in a block, from GET
// /v1/tx/{id}: `answer` its body, null for a 404 (the node has read its
// chain, and neither a block on it nor its pool holds it), undefined for
// no answer (a 503, a timeout, an error); o: { finalTime (GET /chain's
// finalized.time), until (its expiresAt, ms), redraw (draws the page
// again once the check knows) }. Gives
// - "waiting": no block on the chain holds it now (afterWords tells
//   before and after its expiresAt);
// - null: nothing to add (a block holds it now, this page never saw it
//   in one, the check found its block kept, or there was no answer, which
//   never moves a state on).
export function afterBlock(m, id, answer, o = {}) {
  if (answer === undefined) return null;
  if (answer && IN.has(answer.status)) {
    see(m, id, answer, o.until);
    return null;
  }
  const s = seenBlock(m, id);
  if (!s || s.final) return null;
  if (num(o.until) > 0) s.until = num(o.until);
  if (answer === null && pastExpiry(s.until, o.finalTime) && sureOf(id, s, o.redraw) === "kept") return null;
  return s.sure === "kept" ? null : "waiting";
}

// The same for a row of GET /chain/tx/{id} or of an account's transfers,
// which says more: a row only a block off the chain holds comes back as
// waiting_for_block with that block in `block`, and this computer's own
// transfer has its send book's state (waiting_for_block, then expired or
// replaced once the chain's final blocks say it can't go in). Only for
// this computer's own (`o.own`): the page remembers nothing of anyone
// else's, and says no more of it than the node's row does, since whether
// it waits in a pool isn't known here.
// - "waiting": only a block off the chain holds it, or this page saw it
//   in a block and it waits again;
// - "unsure": this page saw it in a block, and the send book says it
//   expired;
// - null: anything else, and an expired one the check found kept. One the send book says another transaction
//   replaced keeps the screen's own words: another transaction used its
//   number in a final block, so it never can land, but the other one went
//   through, and sending this one again could pay twice.
// o: { own, until (its expiresAt, ms, where the page knows it), redraw }.
export function rowAfterBlock(m, t, o = {}) {
  if (!t || !o.own) return null;
  if (IN.has(t.state)) {
    if (t.block) see(m, t.id, t, o.until);
    return null;
  }
  const s = seenBlock(m, t.id);
  // seen in a final block: no head move takes that off the chain
  if (s && s.final) return null;
  if (s && num(o.until) > 0) s.until = num(o.until);
  if (t.state === "waiting_for_block" && (t.block || s)) return s && s.sure === "kept" ? null : "waiting";
  if (t.state === "expired" && s) {
    return sureOf(t.id, s, o.redraw) === "kept" ? null : "unsure";
  }
  return null;
}

// The label and note for one of those: { label, note }, or null. o: {
// now (the page's time, ms), at (writes a time in the page's time) }.
// Past its expiresAt and not yet certain, no label: the screen keeps its
// own state and expiry words, with the note to look for it first.
export function afterWords(m, k, id, o = {}) {
  const s = seenBlock(m, id);
  if (k === "unsure" || (k === "waiting" && ended(s && s.until, o.now))) return { label: null, note: NOT_KEPT_CHECK };
  if (k !== "waiting") return null;
  return { label: WAITING, note: waitNote(s && s.until, o.now, o.at) };
}
