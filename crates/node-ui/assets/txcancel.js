import { tr } from "./language.js";
// Cancel waiting transactions (/transactions/cancel, 4 Dec): the
// transactions this validator sent that no block has taken yet, and a way
// to stop them before one does.
//
// What it lists: the changes this browser sent and still keeps on their
// way (pending.js pendingSent), any tab's, with the number each took in its
// namespace (principal, the signing wallet, its line). The node has no read
// of another sender's waiting transactions, so the page says "this
// validator sent" and nothing more. One sent whose answer never came may
// be in a pool all the same: it is listed as waiting, never as cancelled.
//
// How it stops them: one NONCE_SKIP (0x0201) that moves the namespace's
// next number past them, so none of them can go through any more. The
// chain takes it only where it can:
// - for an identity, signed by the wallet that sent them, from another of
//   its lines: never in the namespace it skips (signed there, its own
//   number comes after the ones it cancels, so it would wait behind them,
//   and once they were in, its range check would refuse it, 0x2201);
// - never for a wallet's own transactions (principal zero: the chain's
//   header check takes NONCE_SKIP from an identity or a shared wallet
//   only, chain-tx envelope.rs check 2): those end by themselves at their
//   time;
// - a shared wallet's needs its members to sign together, and a 6529
//   wallet's signs with its own keys: both come in a later update.
// Cancelling one also cancels every one before it from the same wallet and
// line: they go out in order. The review lists each one it cancels in full.
//
// It is said done only once the skip is in a block, and then counts only
// those no block took first: one a block took before it isn't cancelled.

import { h, icon, btn, postJson, opsOpen, whenHere, lostAnswer } from "./lib.js";
import { feeAmount, isAddress } from "./chain.js";
import { pendingSent, skipsOnWay, nonceSpace, heldIn, reserveNumbers, freeNumbers, noteSent, noteSkipped, staleWhy, waitNote, askAbout, spaceOfHeader, unsentWait } from "./pending.js";
import { draftCtx, checkedDraft, loadMemory, DRAFT, SUBMIT, EVERYDAY_LANES } from "./wallet-api.js";
import { signChecked, refusalOf, nodeNow, whyFold, FEE_NOT_SHOWN } from "./send.js";
import { normalizeSig, refusalWords } from "./identity.js";
import { chooseWallet, listen } from "./cosign.js";
import { discover } from "./grant.js";
import { opAsk, OP_CODE } from "./records.js";
import { identityOf } from "./holdings.js";

export const CANCEL_PATH = "/transactions/cancel";
const ZERO32 = "0x" + "0".repeat(64);
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const big = (x) => { try { return x === null || x === undefined || x === "" ? null : BigInt(String(x)); } catch (_) { return null; } };
const short = (a) => `${String(a).slice(0, 6)}…${String(a).slice(-4)}`.toLowerCase();
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const sec = (ms) => Math.floor(Number(ms) / 1000);

// ---------------------------------------------------------------- the words
export const NOTHING_WAITING = "Nothing this validator sent is waiting.";
export const OWN_WALLET_WORDS = "A wallet's own transactions can't be cancelled on the 6529 chain. Each ends by itself if no block takes it by its end time.";
export const SHARED_WORDS = "A shared wallet's transactions are cancelled by its members signing together. That comes in a later update. Each ends by itself if no block takes it by its end time.";
export const WALLET_6529_WORDS = "Cancelling from a 6529 wallet comes in a later update. Each ends by itself if no block takes it by its end time.";
export const UNNUMBERED_WORDS = "This validator didn't keep the place of one of these, so it can't cancel them safely. Each ends by itself if no block takes it by its end time.";
export const NO_LINE_WORDS = "This wallet has other transactions waiting, so it can't cancel these now. Try again once one is in a block.";
export const GOING_WORDS = "A cancel of these is already on its way.";
// `until`: when that tab's hold lapses (ms), as it does for a tab closed
// at the prompt.
export const goingPressWords = (until) => tr`A cancel of these is waiting for its signature in another tab. Sign or cancel it there${whenWords(until) ? `, or wait until ${whenWords(until)}` : ""}.`;
// The words for a line another cancel from here covers: `going`, those
// skipsOnWay gives for it.
const goingWords = (going, all) => (going.every((x) => x.press) ? goingPressWords(Math.max(...going.map((x) => Number(x.until) || 0))) : all ? GOING_WORDS : GOING_SOME_WORDS);
export const GOING_SOME_WORDS = "A cancel of earlier ones from this wallet isn't final yet. These can be cancelled once it is.";
export const IN_ORDER_WORDS = "They go out in order, so cancelling one also cancels the ones before it.";
// Where the cancel stands, in the app's words for a transaction (4 Dec):
// in a block or final, "Done", with "Final in a few minutes." until it is
// final; refused in its block, "Failed", with its fee paid; seen in a
// block that wasn't kept, "Waiting for a block" (never "didn't go
// through": that needs more than one answer, and it can still go in).
export const DONE = "Done";
export const FAILED = "Failed";
export const WAITING_BLOCK = "Waiting for a block";
export const FINAL_SOON = "Final in a few minutes.";
// `when`: its end time in words, or null when none is known (the first
// sentence alone: it can't be told when it has run out); `past`: that end
// time has passed. A block made before it may still become final, so it
// is never said not to have gone through.
export const CHECK_BEFORE_AGAIN = "Check whether it appears here before you send it again.";
export const unkeptWords = (when, past = false) => tr`The block it was in wasn't kept.${!when ? "" : past ? ` ${CHECK_BEFORE_AGAIN}` : ` It can still go into a later block until ${when}.`}`;
export const cancelledWords = (n) => tr`You cancelled ${n} waiting transaction${n === 1 ? "" : "s"}.`;
// One a block took before the cancel, whether the chain did it or refused
// it there, isn't cancelled: these say only that.
export const wentThroughWords = (n) => tr`${n === 1 ? "One" : n} of them ${n === 1 ? "was" : "were"} already in a block, so ${n === 1 ? "it wasn't" : "they weren't"} cancelled.`;
// A cancel refused because its line had already moved past it (0x2201): a
// block took them, or another cancel went first.
export const NOTHING_CANCELLED = "The transactions had already gone through or been cancelled, so there was nothing left to cancel. Its fee was paid.";
export const NOT_TAKEN = "The chain didn't take the cancel, so nothing was cancelled. Its fee was paid.";

// ---------------------------------------------------------------- what waits
// The namespace a store key names: "principal|keyId|line".
function parseSpace(space) {
  const [p, k, l] = String(space || "").split("|");
  return /^0x[0-9a-f]{64}$/.test(p || "") && /^0x[0-9a-f]{64}$/.test(k || "") && /^\d+$/.test(l || "") ? { principal: p, keyId: k, lane: Number(l) } : null;
}
// A change's kind, as its record asks it ("Claim a handle"), from the name
// a screen noted it under; "A change" when the page has no words for it.
export function changeWords(op) {
  const name = String(op || "").toLowerCase() === "send" ? "balance_transfer" : String(op || "").toLowerCase();
  const ask = Object.prototype.hasOwnProperty.call(OP_CODE, name) ? opAsk(name, {}, {}) : null;
  return ask ? `${ask.charAt(0).toUpperCase()}${ask.slice(1)}` : tr("A change");
}
// The transactions this browser sent that no block has taken yet, by the
// wallet and line they wait on: [{ space, principal (null for a wallet's
// own), keyId, address, lane, items: [{ txId, nonce, op, at, until }]
// (in their order, each with `going`: a cancel of it from here may still
// go in), can, why }]. `can`: whether this page can cancel them (an
// identity's, signed by a browser wallet, every number known, no cancel of
// that line from here on its way); `why`: the words when it can't.
export function waitingGroups(S, now = nodeNow(S)) {
  const by = new Map();
  // the ones this tab's cancel in a block has stopped are told in its card
  // until its block is final (then they end in the store)
  const sent = S.txc && S.txc.sent;
  const st = sent ? cancelState(S, sent) : null;
  const stopped = st && st.kind === "done" ? { space: sent.space, below: big(sent.newNext) } : null;
  // a cancel from here, any tab's, that may still go in, or is in a block
  // not final yet, or another tab's at its wallet's prompt: a second one of
  // the same line would be refused and its fee paid, so none is picked
  // there until it is final, or the press is dropped
  const going = skipsOnWay(S, now);
  const reach = (space) => going.filter((x) => x.space === space).reduce((m, x) => (m === null || x.newNext > m ? x.newNext : m), null);
  for (const [id, r] of pendingSent(S, now)) {
    const sp = parseSpace(r.space);
    // a cancel on its way isn't one to cancel: it ends at its time
    if (!sp || r.op === "NONCE_SKIP") continue;
    if (stopped && r.space === stopped.space && big(r.nonce) !== null && stopped.below !== null && big(r.nonce) < stopped.below) continue;
    const g = by.get(r.space) || { space: r.space, principal: sp.principal === ZERO32 ? null : sp.principal, keyId: sp.keyId, address: "0x" + sp.keyId.slice(26), lane: sp.lane, items: [] };
    const below = reach(r.space);
    g.items.push({ txId: lc(id), nonce: big(r.nonce), op: r.op || null, at: Number(r.at) || null, until: Number(r.until) || null, going: below !== null && big(r.nonce) !== null && big(r.nonce) < below });
    by.set(r.space, g);
  }
  const mine6529 = new Set(((loadMemory(S) || {}).wallets || []).map((w) => lc(w && w.address)));
  const out = [...by.values()].map((g) => {
    g.items.sort((a, b) => (a.nonce === null ? 1 : b.nonce === null ? -1 : a.nonce < b.nonce ? -1 : a.nonce > b.nonce ? 1 : 0));
    const why = !g.principal ? OWN_WALLET_WORDS
      : g.keyId === ZERO32 ? SHARED_WORDS
        : mine6529.has(g.address) ? WALLET_6529_WORDS
          : reach(g.space) !== null ? goingWords(going.filter((x) => x.space === g.space), g.items.every((x) => x.going))
            : g.items.some((x) => x.nonce === null) ? UNNUMBERED_WORDS
              : null;
    return { ...g, can: !why, why };
  });
  return out.sort((a, b) => (a.can === b.can ? 0 : a.can ? -1 : 1));
}
// The line the cancel is sent from: another everyday line of the same
// wallet and identity, where this browser holds no number (pending.js
// heldIn), never the line it skips. Null when every one is in use.
export function cancelLine(S, g, now = nodeNow(S)) {
  for (const lane of EVERYDAY_LANES) {
    if (lane === g.lane) continue;
    const space = nonceSpace({ principal: g.principal, signer: g.address, lane });
    if (space && !heldIn(S, space, false, now).length) return lane;
  }
  return null;
}
// The cancel as asked, for group `g` up to its item `upto` (that one and
// every one before it): NONCE_SKIP of the skipped namespace (its keyId and
// line) to the number after the last cancelled, signed by the wallet that
// sent them, for the same identity, from line `lane`.
export function skipRequest(g, upto, lane) {
  const last = g.items[upto];
  return {
    opType: "NONCE_SKIP", opVersion: 1, keyType: 1, signer: g.address, principal: g.principal, nonceLane: lane,
    body: { keyId: g.keyId, lane: g.lane, newNext: (last.nonce + 1n).toString() },
  };
}
// Whether a request skips its own namespace, or a wallet's own: the two
// that can't work (behind the ones it skips, then nonce_skip.rs check 2;
// principal zero, envelope.rs check 2).
export const skipsItself = (req) => !req || !req.principal || same(req.principal, ZERO32) || (Number(req.nonceLane) === Number(req.body && req.body.lane) && same(req.body && req.body.keyId, "0x" + "0".repeat(24) + lc(req.signer).slice(2)));

// ---------------------------------------------------------------- the flow
// S.txc: { req, phase ("idle", "drafting", "connecting", "signing",
// "sending"), pick: { space, txId }, probe: { key, state, maxFee, lane,
// payer }, wallet, account, msg, why, gone, live, sent: { txId, space,
// newNext, items, until, seenAt, block, ended } }.
const flowOf = (S) => S.txc || (S.txc = { req: 0, phase: "idle", pick: null, probe: null, wallet: null, account: null, msg: null, why: null, gone: null, sent: null });
// Said when the transaction picked left the list before Sign (a block took
// it, or it ended): the pick is dropped, never moved to another.
export const PICK_GONE = "The transaction you picked isn't waiting any more, so there's nothing to cancel for it. Pick again from the list if others still wait.";
// The group and its items a pick names: the transaction picked, by its ID,
// found again in the list as it is now, and every one before it there.
// Null when it isn't waiting any more, or its group can't be cancelled now.
function picked(S, groups) {
  const F = flowOf(S);
  const g = F.pick && groups.find((x) => x.space === F.pick.space && x.can);
  const i = g ? g.items.findIndex((x) => x.txId === F.pick.txId) : -1;
  return i >= 0 ? { g, upto: i, items: g.items.slice(0, i + 1) } : null;
}
// Drops a pick that names nothing cancellable now, and says so when the
// transaction itself left the list (a group that can't be cancelled says
// why in its own line).
function dropStale(S, groups) {
  const F = flowOf(S);
  // a press under way keeps what it showed (F.live) until it ends
  if (!F.pick || F.phase !== "idle" || picked(S, groups)) return;
  const still = groups.some((g) => g.items.some((x) => x.txId === F.pick.txId));
  Object.assign(F, { pick: null, probe: null, msg: null, why: null, gone: still ? null : PICK_GONE });
}
// A draft's fee limit as its header signs it (never the node's unsigned
// figures), or null.
const signedMost = (d) => big(d && d.typedData && d.typedData.message && d.typedData.message.header ? d.typedData.message.header.maxFee : null);
// The fee to show: the node's draft of the cancel, made as the pick is
// made (nothing is signed), its signed fee limit and who pays.
function probe(S, A, g, upto) {
  const F = flowOf(S);
  const lane = cancelLine(S, g);
  if (lane === null) { F.probe = { key: null, state: "noline" }; return; }
  const ask = skipRequest(g, upto, lane);
  const key = JSON.stringify(ask);
  if (F.probe && F.probe.key === key) return;
  F.probe = { key, state: "wait", lane };
  postJson(DRAFT, ask).then((r) => {
    const d = r && r.data;
    if (!F.probe || F.probe.key !== key) return;
    const most = signedMost(d);
    F.probe = most === null ? { key, state: "fail", lane } : { key, state: "ok", lane, maxFee: most.toString(), payer: d.feePayer || null };
    A.rerender();
  }, (e) => {
    if (!F.probe || F.probe.key !== key) return;
    F.probe = { key, state: "fail", lane, words: refusalWords(e) };
    A.rerender();
  });
}
export function pick(S, A, g, upto) {
  const F = flowOf(S);
  F.req++;
  Object.assign(F, { pick: { space: g.space, txId: g.items[upto].txId }, msg: null, why: null, gone: null, phase: "idle" });
  probe(S, A, g, upto);
  A.rerender();
}

// Signs and sends the cancel picked: drafted at the node, checked whole
// (wallet-api.js checkedDraft) against the request and the fee the page
// showed, its number chosen and held as one across the tabs (pending.js
// reserveNumbers), signed by the browser wallet over the page's own copy,
// then kept on its way (noteSent).
export async function signCancel(S, A) {
  const F = flowOf(S);
  const groups = waitingGroups(S);
  const p = picked(S, groups);
  if (!p) { dropStale(S, groups); return A.rerender(); }
  if (F.phase !== "idle") return;
  const req = ++F.req;
  const token = {};
  F.live = p;
  try { return await signing(S, A, p, req, token); } finally { freeNumbers(S, token); if (F.req === req) F.live = null; }
}
async function signing(S, A, p, req, token) {
  const F = flowOf(S);
  const name = (F.wallet && F.wallet.info && F.wallet.info.name) || "your wallet";
  if (!opsOpen(S, "NONCE_SKIP")) { Object.assign(F, { msg: tr("The chain's rules don't run cancelling now, so nothing was signed.") }); return A.rerender(); }
  if (!F.wallet || !same(F.account, p.g.address)) return A.rerender();
  const shown = F.probe && F.probe.state === "ok" ? big(F.probe.maxFee) : null;
  // the line chosen at the pick, while nothing else holds a number there
  // now; else chosen again
  let lane = F.probe && Number.isInteger(F.probe.lane) ? F.probe.lane : null;
  const held = lane === null ? null : nonceSpace({ principal: p.g.principal, signer: p.g.address, lane });
  if (lane !== null && (!held || heldIn(S, held, false, nodeNow(S)).length)) lane = null;
  if (lane === null) lane = cancelLine(S, p.g);
  if (lane === null) { Object.assign(F, { msg: NO_LINE_WORDS }); return A.rerender(); }
  let ask = skipRequest(p.g, p.upto, lane);
  if (skipsItself(ask)) { Object.assign(F, { msg: tr("This would be refused, so nothing was signed.") }); return A.rerender(); }
  const own = { op: "NONCE_SKIP", principal: p.g.principal, signer: p.g.address, nonceLane: lane };
  // a change holding a number unsent on that line stops it before any draft
  const wait = unsentWait(S, own, token, () => A.rerender());
  if (wait) { Object.assign(F, { msg: wait }); return A.rerender(); }
  Object.assign(F, { phase: "drafting", msg: null, why: null });
  A.rerender();
  let d, ck;
  for (;;) {
    try { d = (await postJson(DRAFT, ask)).data; } catch (e) {
      if (F.req !== req) return;
      Object.assign(F, { phase: "idle", msg: refusalWords(e) });
      return A.rerender();
    }
    if (F.req !== req) return;
    // the fee shown first, and signed at the next press when it rose
    const dm = signedMost(d);
    if (shown === null || (dm !== null && dm > shown)) {
      if (dm !== null) F.probe = { key: JSON.stringify(skipRequest(p.g, p.upto, lane)), state: "ok", lane, maxFee: dm.toString(), payer: d.feePayer || null };
      Object.assign(F, { phase: "idle", msg: shown === null ? FEE_NOT_SHOWN : tr`Fees went up. The fee can now be as much as ${feeAmount(dm.toString(), true)} ${curOf(S)}. Check it, then sign again.` });
      return A.rerender();
    }
    try { ck = checkedDraft(d, ask, draftCtx(S, { mostFee: shown.toString() })); } catch (e) {
      const r = refusalOf(e);
      Object.assign(F, { phase: "idle", msg: r.words, why: r.why });
      return A.rerender();
    }
    const hd = ck.typedData.message.header;
    const stale = staleWhy(S, hd);
    if (stale) { Object.assign(F, { phase: "idle", msg: refusalOf(null, stale).words, why: stale }); return A.rerender(); }
    // its hold names the line it skips, so another tab doesn't cancel it too
    const next = await reserveNumbers(S, own, hd, 1, { token, F, req, skips: { space: p.g.space, newNext: ask.body.newNext } }, () => A.rerender());
    if (F.req !== req) return;
    if (next.wait) { Object.assign(F, { phase: "idle", msg: waitNote(F, next) }); return A.rerender(); }
    // another tab's cancel of this line, held or sent while this one was
    // drafted (each tab checked before the other's hold was there): this
    // one stops before any prompt, its numbers freed
    const rival = skipsOnWay(S).filter((x) => x.space === p.g.space);
    if (rival.length) {
      freeNumbers(S, token);
      Object.assign(F, { phase: "idle", msg: goingWords(rival, true) });
      return A.rerender();
    }
    if (big(next.nonces[0]) === big(hd.nonce)) break;
    ask = { ...ask, nonce: next.nonces[0] };
  }
  Object.assign(F, { phase: "signing" });
  A.rerender();
  let sig;
  try { sig = normalizeSig(await signChecked(F.wallet, F.account, ck)); } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: e && (e.code === 4001 || e.kind === "cancelled") ? tr`You cancelled in ${name}. Nothing was changed.` : (e && e.words) || tr`${name} didn't sign. Nothing was changed.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", msg: tr`${name} gave a signature the chain can't use. Nothing was changed.` }); return A.rerender(); }
  Object.assign(F, { phase: "sending" });
  A.rerender();
  const hd = ck.typedData.message.header;
  // with what it skips, so its numbers end as used once it is in a block,
  // whichever page is open then (pending.js settle)
  const rec = { op: "NONCE_SKIP", at: nodeNow(S), until: Number(hd.expiresAt), space: spaceOfHeader(hd), nonce: String(hd.nonce), skips: { space: p.g.space, newNext: ask.body.newNext } };
  const keep = () => {
    noteSent(S, ck.txId, rec);
    F.sent = { txId: lc(ck.txId), space: p.g.space, newNext: ask.body.newNext, items: p.items.map((x) => x.txId), until: rec.until, seenAt: null };
    Object.assign(F, { phase: "idle", pick: null, probe: null, msg: null, why: null });
  };
  try {
    await postJson(SUBMIT, { unsigned: ck.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    keep();
  } catch (e) {
    if (F.req !== req) return;
    // the answer didn't come: it may have gone out, so it is followed as sent
    if (lostAnswer(e)) keep();
    else Object.assign(F, { phase: "idle", msg: refusalWords(e) });
  }
  return A.rerender();
}

// ---------------------------------------------------------------- after it is sent
// Where the cancel stands, from what the node last said of it and of each
// transaction it cancels (pending.js's reads, every 15 s): "sent" until it
// is in a block; then, once each of those has an answer taken after that,
// "done" with how many it cancelled (those no block took first) and how
// many a block took first; "final" once its block is; "failed" when the
// chain refused it there; "unkept" when it was seen in a block and the
// node now holds it in its pool or doesn't know it (the block wasn't
// kept): it can still go into a later block.
const stateOf = (S, id) => { const t = S.idv && S.idv.tx ? S.idv.tx[lc(id)] : undefined; return t && typeof t === "object" ? t.status || t.state || null : t === null ? "gone" : undefined; };
export function cancelState(S, sent = flowOf(S).sent) {
  if (!sent) return null;
  const st = stateOf(S, sent.txId);
  if (st === "failed") {
    const t = S.idv.tx[sent.txId];
    return { kind: "failed", words: t && t.result && /^0x2201$/i.test(String(t.result.code || "")) ? NOTHING_CANCELLED : NOT_TAKEN };
  }
  if (st !== "in_block" && st !== "final") return { kind: sent.seenAt !== null && sent.seenAt !== undefined ? "unkept" : "sent" };
  const seen = sent.seenAt;
  const at = S.idv.txAt || {};
  const answered = seen !== null && sent.items.every((id) => Number(at[id]) >= seen);
  if (!answered) return { kind: "sent" };
  const through = sent.items.filter((id) => ["in_block", "final", "failed"].includes(stateOf(S, id))).length;
  return { kind: st === "final" ? "final" : "done", cancelled: sent.items.length - through, through };
}
// A cancel sent that may still go into a block: on its way, or seen in one
// that wasn't kept.
const onWay = (S) => { const st = cancelState(S); return !!st && (st.kind === "sent" || st.kind === "unkept"); };
// Once the cancel is in a block, each transaction it cancels is asked about
// again, so the count is told from answers taken after it; once its block
// is final, its namespace's earlier numbers are used (pending.js
// noteSkipped; settle does the same from any page).
function follow(S, A) {
  const F = flowOf(S);
  const sent = F.sent;
  if (!sent) return;
  const st = stateOf(S, sent.txId);
  // the block it is in, as the node names it: a new one (its first one not
  // kept) counts the cancelled ones again, from answers taken after it
  const t = S.idv && S.idv.tx ? S.idv.tx[sent.txId] : null;
  const block = t && typeof t === "object" ? t.block || (t.height != null ? `at ${t.height}` : null) : null;
  if ((st === "in_block" || st === "final") && (sent.seenAt === null || (block && block !== sent.block))) Object.assign(sent, { seenAt: nodeNow(S), block });
  // final: its block is kept, so the numbers it skipped are used
  if (st === "final" && !sent.ended) {
    sent.ended = true;
    noteSkipped(S, sent.space, sent.newNext);
  }
  if (sent.seenAt !== null) for (const id of sent.items) askAbout(S, id, nodeNow(S), () => A.rerender());
}

// ---------------------------------------------------------------- the page
const whenWords = (ms) => (Number.isFinite(ms) && ms > 0 ? whenHere(sec(ms)) : null);
function itemLine(x) {
  const sent = whenWords(x.at), ends = whenWords(x.until);
  return [h("b", changeWords(x.op)), h("span.sub", [sent ? tr`Sent ${sent}.` : tr("Sent from this validator."), ends ? tr` Ends ${ends} if no block takes it.` : "", x.going ? tr(" Being cancelled.") : ""].join(""))];
}
function groupView(S, A, g) {
  const F = flowOf(S);
  const me = identityOf(S);
  const whose = g.principal ? (me && same(me, g.principal) ? "for your identity" : `for identity ${short(g.principal)}`) : "for its own address";
  const head = g.keyId === ZERO32 ? tr`A shared wallet's, ${whose}` : tr`From ${short(g.address)}, ${whose}`;
  const on = F.pick && F.pick.space === g.space ? g.items.findIndex((x) => x.txId === F.pick.txId) : -1;
  // one cancel at a time: while one is on its way, nothing more is picked
  const onItsWay = onWay(S);
  const rows = g.items.map((x, i) => {
    const inner = [h("span.txp-i", icon("stop", "")), h("span.txp-m", itemLine(x))];
    if (!g.can || onItsWay) return h("li", h("div.txp-row.off", inner, h("span.chevgap")));
    return h("li", h(`button.txp-row.txc-pick${i <= on ? ".on" : ""}`, { type: "button", "aria-pressed": i <= on ? "true" : "false", onclick: () => pick(S, A, g, i) }, inner, h("span.chevgap")));
  });
  return h("section.txp-group", h("h2.label", head),
    h("ul.card.txp-list", rows),
    g.can && g.items.length > 1 ? h("p.cap", IN_ORDER_WORDS) : null,
    g.why ? h("p.cap", g.why) : null);
}
// The review of the pick, in one card: what happens (each transaction it
// cancels, in full), the fee and who pays it, who signs, when it applies,
// and what the wallet will show.
function review(S, A, p) {
  const F = flowOf(S);
  const n = p.items.length;
  const fee = F.probe && F.probe.state === "ok" ? `At most ${feeAmount(F.probe.maxFee, true)} ${curOf(S)}${F.probe.payer && F.probe.payer.kind === "identity" ? ", paid by the identity" : ""}.`
    : F.probe && F.probe.state === "noline" ? null
      : F.probe && F.probe.state === "fail" ? F.probe.words || "Your validator couldn't prepare it. Try again in a moment."
        : "Reading the fee…";
  const rows = [
    [tr("What happens"), h("div", h("p.m0", tr`${n === 1 ? tr("This transaction") : tr`These ${n} transactions`} won't go through:`), h("ul.txc-list", p.items.map((x) => h("li", changeWords(x.op), h("span.mono.exdim", ` ${short(x.txId)}`), whenWords(x.at) ? `, sent ${whenWords(x.at)}` : "")))),
      h("p.cap.m0", tr("If a block takes one of them before the cancel, that one isn't cancelled. Any other transaction this wallet has waiting before them stops too, even one sent from another computer."))],
    [tr("Fee"), fee],
    [tr("Who signs"), `${short(p.g.address)}, in your browser wallet.`],
    [tr("When it applies"), tr("Once a block takes it.")],
    [tr("What your wallet shows"), `NonceSkip, with newNext ${(p.items[n - 1].nonce + 1n).toString()} and lane ${p.g.lane}.`],
  ];
  const noLine = F.probe && F.probe.state === "noline";
  const connected = F.wallet && same(F.account, p.g.address);
  const wrong = F.wallet && F.account && !connected ? `Your browser wallet is connected as ${short(F.account)}. Switch it to ${short(p.g.address)}, which sent these.` : null;
  const busy = F.phase !== "idle";
  const words = { drafting: "Getting the cancel ready…", signing: `Check it, then sign in ${(F.wallet && F.wallet.info && F.wallet.info.name) || "your wallet"}.`, sending: "Sending…" }[F.phase];
  return h("div.card.txc-review", h("h3", tr`Cancel ${n === 1 ? "this transaction" : `these ${n} transactions`}`),
    h("dl.txc-rows", rows.map(([k, v]) => [h("dt", k), h("dd", v)])),
    noLine ? h("p.fielderr", icon("alert", "g"), NO_LINE_WORDS) : null,
    wrong ? h("p.fielderr", icon("alert", "g"), wrong) : null,
    F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
    F.why ? whyFold(F.why) : null,
    busy ? h("p.loading", words) : null,
    !F.wallet ? chooseWallet(S, A, F, null)
      : h("div.btns.mt12", btn(tr("Sign the cancel"), { on: () => signCancel(S, A), disabled: busy || !connected || noLine || !(F.probe && F.probe.state === "ok") })));
}
function sentView(S, A) {
  const F = flowOf(S);
  const st = cancelState(S);
  if (!st) return null;
  const link = h("a", { href: `/chain/tx/${F.sent.txId}`, "data-nav": "" }, tr("Its record"));
  const label = (cls, words) => h("p.m0", h(`span.txp-state.${cls}`, words));
  if (st.kind === "sent") return h("div.card.txc-sent", { role: "status" }, h("p.m0", tr("Sent. Confirming…")), h("p.cap.m0", link));
  if (st.kind === "unkept") {
    const until = Number(F.sent.until);
    return h("div.card.txc-sent", { role: "status" }, label("sent", WAITING_BLOCK), h("p.m0", unkeptWords(whenWords(until), until <= nodeNow(S))), h("p.cap.m0", link));
  }
  if (st.kind === "failed") return h("div.card.txc-sent", { role: "status" }, label("failed", FAILED), h("p.m0", st.words), h("p.cap.m0", link));
  return h("div.card.txc-sent", { role: "status" },
    label(st.kind === "final" ? "final" : tr("block"), DONE),
    h("p.m0", st.cancelled ? cancelledWords(st.cancelled) : NOTHING_CANCELLED.replace(" Its fee was paid.", "")),
    // none cancelled: the line above says it already
    st.through && st.cancelled > 0 ? h("p.cap.m0", wentThroughWords(st.through)) : null,
    st.kind === "done" ? h("p.cap.m0", FINAL_SOON) : null,
    h("p.cap.m0", link));
}
export function cancelPage(S, A) {
  discover(() => A.rerender());
  const F = flowOf(S);
  if (F.wallet) listen(S, A, F);
  follow(S, A);
  const groups = waitingGroups(S);
  dropStale(S, groups);
  const p = onWay(S) ? null : F.phase !== "idle" && F.live ? F.live : picked(S, groups);
  const c = S.chain;
  const off = c === null ? "This release of the validator doesn't run the 6529 chain."
    : c && (c.state === "off" || c.state === "stopped") ? "The 6529 chain isn't running on this computer now." : null;
  const body = off ? h("p.cap", off)
    : [F.sent ? sentView(S, A) : null,
      F.gone ? h("p.fielderr", { role: "status" }, icon("alert", "g"), F.gone) : null,
      groups.length ? groups.map((g) => groupView(S, A, g)) : h("p.cap", NOTHING_WAITING),
      p ? review(S, A, p) : null];
  return {
    top: { on: "transactions", crumb: tr("Cancel waiting transactions") },
    main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("div.txp-head", { "data-answer": "" },
      h("h1.display", tr("Cancel waiting transactions")),
      h("p.lede", tr("Transactions this validator sent that no block has taken yet. Cancelling stops them before one does."))), body)),
    tab: "transactions",
    title: tr("Cancel waiting transactions"),
  };
}

// ---------------------------------------------------------------- on Transactions
// Its entry under Money, while the chain runs NONCE_SKIP (txfamilies.js).
export function txEntries() {
  return { key: "money", label: "Money", entries: [{ route: CANCEL_PATH, glyph: "stop", name: "Cancel waiting transactions", line: tr("Stops transactions this validator sent that no block has taken yet. The wallet that sent them signs."), op: "NONCE_SKIP" }] };
}
