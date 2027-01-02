import { tr } from "./language.js";
// Held transfers (rule version 11, P61 "Held transfers from addresses").
// From that rule version, a wallet's transfer to an address that has never
// used the 6529 chain waits for that address to claim it. If it isn't
// claimed within 30 days, it comes back to the sender's wallet by itself.
// A transfer to an address that has used the chain arrives at once, and so
// does one under the chain's least held amount (1 $fake6529, proposed).
//
// Two screens use this module:
// - Send (send.js) asks here, before Sign, what happens at the recipient:
//   at once, or waiting until a date. It also checks the limits: 64 sends
//   waiting from a wallet, and 64 waiting for an address. For an address
//   this wallet hasn't sent to before, it shows the address in full and
//   asks "Is this the right address?" before the wallet opens.
// - Claim (/claim) lists what waits for the connected wallet and claims up
//   to 16 transfers at a time. It signs on escrow.js's signScreen, as
//   escrow's and the fee sponsors' screens do: the node drafts the claim,
//   the draft is checked against the transfers chosen before the wallet
//   sees it, and the fee shows as about and at most.
// Every figure comes from the node's held read
// (GET /api/v1/chain/id/held/{address}) and nothing else.

import { h, icon, btn, whenHere, short } from "./lib.js";
import { isHandle, displayHandle, amount, isAddress } from "./chain.js";
import { ID_API, refusalWords } from "./identity.js";
import { layout, nodeNow } from "./send.js";
import { signScreen, enterScreen, isBusy as escBusy } from "./escrow.js";

// ---------------------------------------------------------------- the routes
export const CLAIM_PATH = "/claim";
export const isHeldPath = (p) => p === CLAIM_PATH;
export const hasHeldScreen = (p) => p === CLAIM_PATH;

// ---------------------------------------------------------------- what the chain says
// The rule version that holds transfers (P61 "rule version 11"); the held
// read's `holdsNow` says whether the head's rules do.
export const HELD_FROM = 11;
export const heldRule = (c) => !!c && Number(c.rule_version) >= HELD_FROM;
export const MAX_CLAIM = 16;
export const LIMIT = 64;
const DAY_MS = 86_400_000;
export const EXPIRY_MS = 30 * DAY_MS;
// PENDING_CLAIM (chain-tx schema 0x0903; its type is chain.js's TX_TYPES
// entry): a set of 1 to 16 pending IDs, ascending. The draft check's words
// for its field:
export const CLAIM_SAY = { pendingIds: "the transfers it claims" };
const lc = (a) => String(a == null ? "" : a).toLowerCase();
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const isWord = (x) => /^0x[0-9a-f]{64}$/.test(lc(x));
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const dateOf = (ms) => whenHere(Math.floor(Number(ms) / 1000));
// An amount in a sentence: a whole number as it is ("1"), else two decimals.
const plain = (u) => (BigInt(u) % 10n ** 18n === 0n ? amount(String(u), { dp: 0 }) : amount(String(u)));

// One waiting transfer from the read: its other side is `side` ("sender"
// for one waiting for this address, "recipient" for one it sent). A
// sender is an address, or an account's 64-digit ID where the node gives
// that.
function item(x, side) {
  const other = String((x && x[side]) || "");
  if (!x || typeof x !== "object" || !isWord(x.pendingId) || !(isAddress(other) || (side === "sender" && isWord(other))) || !digits(x.amount) || !digits(String(x.expiresAt))) return null;
  return { pendingId: lc(x.pendingId), [side]: lc(x[side]), amount: String(x.amount), expiresAt: Number(x.expiresAt), sentAt: digits(String(x.sentAt)) ? Number(x.sentAt) : null, txId: isWord(x.txId) ? lc(x.txId) : null };
}
// The held read (GET /v1/held/{address}), checked:
// null when it isn't that shape. 64-bit figures come as decimal strings.
export function heldFacts(d) {
  if (!d || typeof d !== "object" || typeof d.usedChain !== "boolean") return null;
  const w = Array.isArray(d.waitingForYou) ? d.waitingForYou.map((x) => item(x, "sender")) : null;
  const s = Array.isArray(d.yourWaitingSends) ? d.yourWaitingSends.map((x) => item(x, "recipient")) : null;
  if (!w || !s || w.includes(null) || s.includes(null)) return null;
  const n = (v) => (v != null && Number.isSafeInteger(Number(v)) && Number(v) >= 0 ? Number(v) : null);
  const c = d.counts && typeof d.counts === "object" ? d.counts : {};
  // `limit` a sender's, `recipientLimit` a recipient's (the same 64 now)
  const counts = { asSender: n(c.asSender), asRecipient: n(c.asRecipient), limit: n(c.limit) || LIMIT, recipientLimit: n(c.recipientLimit) || n(c.limit) || LIMIT };
  if (counts.asSender === null || counts.asRecipient === null) return null;
  return {
    address: lc(d.address), usedChain: d.usedChain, holdsNow: d.holdsNow !== false, waitingForYou: w, yourWaitingSends: s, counts,
    minPending: digits(String(d.minPendingAmount)) ? String(d.minPendingAmount) : null,
    expiryMs: digits(String(d.pendingExpiryMs)) ? Number(d.pendingExpiryMs) : EXPIRY_MS,
    claimMax: Math.min(n(d.claimMaxItems) || MAX_CLAIM, MAX_CLAIM),
  };
}

// ---------------------------------------------------------------- reads
// Kept in S.held.ask: { [key]: { at, value } }; value undefined while
// asked, null when the node has no such read (404), "?" when it didn't say.
const flow = (S) => S.held || (S.held = { wallet: null, account: null, phase: "idle", msg: null, req: 0, pick: null, pickFor: null, ask: {}, pre: null, draft: null });
export function resetHeldFlow(S) { const F = S.held; if (F) Object.assign(F, { phase: "idle", msg: null, pick: null, pickFor: null, pre: null, draft: null }); }
function asked(S, A, key, load, ttl = 30000) {
  const F = flow(S), now = Date.now();
  const v = F.ask[key];
  if (v && "at" in v && now - v.at < ttl) return v.value;
  if (v && v.busy) return v.value;
  F.ask[key] = { busy: true, value: v && "value" in v ? v.value : undefined };
  load().then((value) => { F.ask[key] = { at: Date.now(), value }; A.rerender(); }, () => { F.ask[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return v && "value" in v ? v.value : undefined;
}
const read = (path) => fetch(path, { credentials: "same-origin", cache: "no-store" }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
const unwrap = (b) => (b && typeof b === "object" && "data" in b ? b.data : b);
const heldOf = (S, A, a) => asked(S, A, `h:${lc(a)}`, () => read(`${ID_API}/held/${lc(a)}?at=head`).then((r) => (r.status === 404 ? null : r.status === 200 ? heldFacts(unwrap(r.body)) || "?" : "?")), 15000);
const seenHeld = (S, a) => { const v = S.held && S.held.ask[`h:${lc(a)}`]; return v && "value" in v ? v.value : undefined; };
// A sender's name where the chain has one (its identity's handle).
const nameOf = (S, A, a) => asked(S, A, `n:${lc(a)}`, () => read(isAddress(a) ? `${ID_API}/identities/by-wallet/${lc(a)}?at=head` : `${ID_API}/identities/${lc(a)}?at=head`).then((r) => { const d = r.status === 200 ? unwrap(r.body) : null; return d && typeof d === "object" && typeof d.handle === "string" && isHandle(d.handle.toLowerCase()) ? displayHandle(d.handle) : null; }), 60000);

// ---------------------------------------------------------------- Send
// The reads Send needs for a transfer from `m.from` to `m.to`: the
// recipient's (has it used the chain, and what waits for it) and the
// sender's (what it has waiting). Asked while Send's form is drawn.
export function askHold(S, A, m) {
  if (!heldRule(S.chain) || !m || !m.toOk || !isAddress(m.to) || !isAddress(m.from)) return;
  heldOf(S, A, m.to);
  heldOf(S, A, m.from);
}
// What happens to Send's transfer at its recipient, read from what was
// asked: { state, note: [kind, words], block, check, until }. `block`
// keeps Sign off (still checking, or at a limit); `check` asks for the
// second look at the address before the wallet opens. `known`: Send knows
// this wallet has sent to the address before.
export function holdOf(S, m, known) {
  if (!heldRule(S.chain) || !m || !m.toOk || m.amt == null || !isAddress(m.to)) return { state: "off" };
  const cur = curOf(S);
  const R = seenHeld(S, m.to), F = seenHeld(S, m.from);
  const what = `${amount(m.amt.toString())} ${cur}`;
  if (R === undefined || F === undefined) return { state: "asking", block: true, note: ["dim", tr("Checking whether this address has used the 6529 chain…")] };
  const sentBefore = !!known || (F && typeof F === "object" && F.yourWaitingSends.some((x) => x.recipient === lc(m.to)));
  const check = !sentBefore;
  // A transfer that could wait is checked against both limits of 64
  // before Sign: with either read unknown it can't be, and one over a
  // limit fails on chain with its fee charged, so Sign waits.
  if (!R || typeof R !== "object") {
    return { state: "unknown", block: true, check, note: ["dim", tr`This validator didn't say whether this address has used the 6529 chain, so it can't tell whether the ${what} would wait for it. Try again in a minute.`] };
  }
  if (!R.holdsNow) return { state: "off" };
  if (R.usedChain) return { state: "at_once", check, note: ["ok", tr`${what} arrives at once.`] };
  if (R.minPending && m.amt < BigInt(R.minPending)) return { state: "small", check, note: ["ok", tr`This is under ${plain(R.minPending)} ${cur}, so it arrives at once.`] };
  if (R.counts.asRecipient >= R.counts.recipientLimit) return { state: "full", block: true, check, note: ["bad", tr`${short(lc(m.to))} already has ${R.counts.recipientLimit} transfers waiting to be claimed. Try again after some are claimed or come back.`] };
  if (!F || typeof F !== "object") {
    return { state: "unknown", block: true, check, note: ["dim", tr`This address has never used the 6529 chain, so the ${what} would wait for it, and this validator didn't say how many of this wallet's sends already wait. Try again in a minute.`] };
  }
  if (F.counts.asSender >= F.counts.limit) return { state: "full", block: true, check, note: ["bad", tr`This wallet already has ${F.counts.limit} sends waiting to be claimed. Try again after some are claimed or come back.`] };
  const until = nodeNow(S) + R.expiryMs;
  return { state: "waits", until, check, note: ["warn", tr`This address has never used the 6529 chain, so the ${what} waits for it to claim it. If it isn't claimed by ${dateOf(until)}, it comes back to your wallet.`] };
}
// The hold's note under Send's "what will happen" line.
export function holdNote(hold) {
  if (!hold || !hold.note) return null;
  const [kind, words] = hold.note;
  if (kind === "warn") return h("div.card.idwarn.mt16", { "data-hold": hold.state }, h("p.statehead", icon("info", "g"), h("span", tr("It waits to be claimed."))), h("p.small", words));
  return h("div", { class: `fnote ${kind}`, "data-hold": hold.state }, icon(kind === "ok" ? "checkc" : kind === "bad" ? "alert" : "info", "g"), h("span", words));
}
// The second look at a first-time address: which transfer it is for.
export const addressKey = (m) => `${lc(m.from)}>${lc(m.to)}`;
export const needsAddressCheck = (G, m) => !!(m && m.hold && m.hold.check) && G.addrOk !== addressKey(m);
export const checkingAddress = (G, m) => !!G.confirming && G.confirming === addressKey(m) && needsAddressCheck(G, m) && !!m.ready;
// The address in groups of four after its 0x, so it can be read against
// where it came from.
export const fullAddress = (a) => { const x = lc(a); return `0x ${x.slice(2).replace(/(.{4})(?=.)/g, "$1 ")}`; };
export function addressCheck(m, name, yes, no) {
  return h("div.card.replacecard", { role: "group", "data-addrcheck": "" },
    h("p.statehead", icon("alert", "g you"), h("b", tr("Is this the right address?"))),
    h("p.small", tr("This wallet hasn't sent to it before. Check every character against where you got it.")),
    h("p.mono.mt12", { "data-full": "" }, fullAddress(m.to)),
    h("div.btns.mt16", btn(tr`Yes, sign in ${name}`, { on: yes }), btn(tr("Change it"), { cls: "btn-ghost", on: no })));
}

// ---------------------------------------------------------------- signed again in the same place
// 0x290E SIGNED_BEFORE_HOLD: a transfer signed before held transfers whose
// credit would now wait is refused, free, and its signer signs it again.
// The new one takes the refused one's place (its nonce and nonce lane), so
// only one of the two can ever go through: the refused one keeps its
// number, and would become admissible if the recipient proved itself
// before it expired (M3). The same holds for a
// claim signed again after a refusal.
export const SIGNED_BEFORE_HOLD = "0x290e";
// The refusal's code: the local transfer route's `code`, or API mode's
// message, which starts with it.
export function refusalCode(e) {
  const d = e && e.data;
  if (d && typeof d.code === "string" && /^0x[0-9a-f]{4}$/i.test(d.code)) return lc(d.code);
  const m = d && d.error && typeof d.error === "object" ? /^0x[0-9a-fA-F]{4}/.exec(String(d.error.message || "")) : null;
  return m ? lc(m[0]) : null;
}
// A draft's place: its header's nonce and lane.
export function placeOf(typed) {
  const hd = typed && typed.message && typed.message.header;
  return hd && /^\d+$/.test(String(hd.nonce)) ? { nonce: String(hd.nonce), lane: Number(hd.nonceLane || 0) } : null;
}
// Keeps a refused transfer's place for the same transfer signed again.
export function keepPlace(G, m, typed, txId = null) {
  const p = placeOf(typed);
  // with the refused transfer's own ID, to look it up, and its expiry, after
  // which it can never land and the place can be let go
  const until = Number(typed && typed.message && typed.message.header && typed.message.header.expiresAt);
  G.resign = p ? { key: addressKey(m), amt: String(m.amt), ...p, ...(txId ? { tx: String(txId).toLowerCase() } : {}), ...(until > 0 ? { until } : {}) } : null;
}
export const placeFor = (G, m) => (G.resign && G.resign.key === addressKey(m) && G.resign.amt === String(m.amt) ? G.resign : null);
// Whether a new draft takes `place` (none kept: any).
export function samePlace(typed, place) {
  if (!place) return true;
  const p = placeOf(typed);
  return !!p && p.nonce === place.nonce && p.lane === place.lane;
}
// A refusal of the place itself (0x0301 NONCE, 0x0381 NONCE_WINDOW): another
// transaction took that number, so the refused one can never go through
// and nothing is kept.
export const placeGone = (e) => ["0x0301", "0x0381"].includes(refusalCode(e));
// The draft request's fields that take a kept place (API mode's draft).
export const placeFields = (place) => (place ? { nonce: place.nonce, nonceLane: place.lane } : {});
export const SIGN_AGAIN = "The chain's rules for new addresses changed after you signed this transfer, so it was refused and nothing was sent. Sign it again.";
export const LOST_PLACE = "This validator prepared the transfer as a new one instead of in place of the refused one, so both could go through. It never reached your wallet. Nothing was sent.";

// ---------------------------------------------------------------- Claim
const LEDE = "Transfers sent to your wallet before it used the 6529 chain wait here for you to claim them. Claim each one by its date, or it goes back to the sender.";
// The claim's body: the chosen pending IDs ascending (the chain keeps a set
// in that order and refuses any other).
export const claimBody = (ids) => ({ pendingIds: [...new Set(ids.map(lc))].sort() });
// What can be claimed: a transfer holding more than 0 (the switch burns a
// held transfer's old currency, and the read drops those; a 0 is never
// offered).
export const claimable = (list) => list.filter((x) => /^\d+$/.test(x.amount) && BigInt(x.amount) > 0n);
// The transfers a claim takes first: the soonest to go back, up to `max`.
export function soonestFirst(list) {
  return [...list].sort((a, b) => a.expiresAt - b.expiresAt || (a.pendingId < b.pendingId ? -1 : a.pendingId > b.pendingId ? 1 : 0));
}
// A claim of `chosen` at a fee of at most `most`: what arrives, or why it
// can't be claimed.
export function claimCheck(chosen, most, max = MAX_CLAIM) {
  if (!chosen.length) return { ok: false, why: tr("Tick at least one transfer to claim.") };
  if (chosen.length > max) return { ok: false, why: tr`A claim takes up to ${max} transfers. Untick some, then claim the rest after.` };
  const total = chosen.reduce((s, x) => s + BigInt(x.amount), 0n);
  if (most != null && total <= BigInt(most)) {
    const soon = soonestFirst(chosen)[0];
    return { ok: false, total, why: chosen.length === 1 ? tr`Too small to claim. It goes back to the sender on ${dateOf(soon.expiresAt)}.` : tr("Together these come to less than the most the fee can be. Tick more, or they go back to their senders by their dates.") };
  }
  return { ok: true, total };
}

const WORDS = {
  NOT_PENDING_RECIPIENT: "One of these transfers isn't waiting for this wallet any more.",
  CLAIM_CREDITS_EXCEEDED: "That's more transfers than one claim takes.",
  PENDING_TOO_SMALL: "These come to less than the claim's fee.",
  INSUFFICIENT_BALANCE: "These come to less than the claim's fee.",
};
export function heldRefusal(e) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(err ? String(err.message || "") : "");
  if (m && WORDS[m[1]]) return tr`${WORDS[m[1]]} Nothing was claimed.`;
  return refusalWords(e);
}

// Claim signs on escrow.js's signScreen (M6): one signing
// flow, its wallet, draft checks, fee and check table. This page gives the
// form (build()): the transfers to tick, and what the claim needs that a
// form doesn't (its fee taken from what it claims, a refused claim's
// place).
export function claimPage(S, A) {
  const main = (kids) => ({ top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "transactions", title: tr("Claim") });
  const head = [h("h1.h1", tr("Claim transfers.")), h("p.lede", LEDE)];
  const back = h("div.btns.mt16", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }));
  const c = S.chain;
  if (c === undefined) return main(layout(".idflow", head, [h("p.cap", tr("Reading the 6529 chain…"))], []));
  if (!heldRule(c)) return main(layout(".idflow", head, [h("p.cap", tr("The chain doesn't hold transfers yet, so nothing waits to be claimed.")), back], []));
  enterScreen(S);
  return main(signScreen(S, A, head, () => claimForm(S, A)));
}

// The claim's form for signScreen's connected wallet (S.esc).
function claimForm(S, A) {
  const W = S.esc, G = flow(S), cur = curOf(S);
  const acct = lc(W.account);
  const busy = escBusy(W);
  const back = h("div.btns.mt16", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }));
  const lines = [tr("This wallet signs its own claim."), tr("Only this wallet can claim what waits for it.")];
  const none = (kids) => ({ ok: false, fields: kids, walletLine: lines, spec: () => null, check: () => [] });
  const r = heldOf(S, A, acct);
  if (r === undefined) return none(h("p.cap", tr("Reading what waits for this wallet…")));
  if (r === null || r === "?") return none([h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", tr("This validator didn't answer. Try again in a minute.")))), back]);
  // a transfer burned at the currency's switch holds 0: nothing to claim
  const list = soonestFirst(claimable(r.waitingForYou));
  if (!list.length) {
    return none([h("div.card", h("p.statehead", icon("checkc", "g"), h("span", tr`Nothing is waiting for ${short(acct)}.`)),
      h("p.small.m0", r.usedChain ? tr("This wallet has used the 6529 chain, so transfers to it arrive at once.") : tr("Transfers sent to it before it signs anything on the 6529 chain wait here for it to claim them."))), back]);
  }
  // first the soonest to go back, up to a claim's most; each can be unticked
  if (G.pickFor !== acct || !G.pick) { G.pick = new Set(list.slice(0, r.claimMax).map((x) => x.pendingId)); G.pickFor = acct; }
  for (const id of [...G.pick]) if (!list.some((x) => x.pendingId === id)) G.pick.delete(id);
  const chosen = list.filter((x) => G.pick.has(x.pendingId));
  const from = (x) => { const nm = nameOf(S, A, x.sender); return typeof nm === "string" ? `@${nm}` : short(x.sender); };
  const rows = list.map((x) => {
    const on = G.pick.has(x.pendingId);
    const nm = nameOf(S, A, x.sender);
    return h("label.idrow.claimrow", { "data-pending": x.pendingId },
      h("input", { type: "checkbox", checked: on, disabled: busy || (!on && G.pick.size >= r.claimMax), "aria-label": tr`Claim ${amount(x.amount)} ${cur}`, onchange: () => { if (G.pick.has(x.pendingId)) G.pick.delete(x.pendingId); else G.pick.add(x.pendingId); W.msg = null; A.rerender(); } }),
      h("span.grow", h("b", `${amount(x.amount)} ${cur}`), " from ", typeof nm === "string" ? `@${nm}` : h("span.mono", short(x.sender)), x.sentAt ? `, sent ${dateOf(x.sentAt)}` : "",
        h("br"), h("small.dim", tr`Claim by ${dateOf(x.expiresAt)} or it goes back to the sender.`)));
  });
  const more = list.length > r.claimMax ? h("p.small.dim", tr`${list.length} transfers are waiting. A claim takes up to ${r.claimMax}, soonest to go back first. Claim these, then the rest.`) : null;
  const ids = claimBody(chosen.map((x) => x.pendingId)).pendingIds;
  const first = claimCheck(chosen, null, r.claimMax);
  const why = first.ok ? null : h("div.fnote.dim", icon("info", "g"), h("span", first.why));
  const fields = h("div.card.sendcard", rows, more, why, h("p.small.dim.mt12", tr("The money goes to this wallet. If it's one of an identity's wallets, the identity's balance includes it.")));
  // a claim signed again after a refusal takes the refused one's place
  const place = G.claimPlace && G.claimPlace.acct === acct ? G.claimPlace : null;
  const pre = W.pre && W.pre.state === "ok" ? W.pre : null;
  const cc = pre ? claimCheck(chosen, BigInt(pre.maxFee), r.claimMax) : first;
  const about = pre ? BigInt(pre.worst || pre.maxFee) : null;
  const byId = new Map(list.map((x) => [x.pendingId, x]));
  const n = chosen.length;
  return {
    ok: first.ok, fields, warnings: [], amount: null, payer: acct, walletLine: lines,
    // the fee comes from what is claimed: a claim under the most it can be waits
    feeFrom: { words: "taken from what you claim", short: (most) => { const k = claimCheck(chosen, most, r.claimMax); return k.ok ? null : k.why; } },
    what: cc.ok && about !== null ? `${n === 1 ? "1 transfer" : `${n} transfers`}, ${amount(cc.total.toString())} ${cur}. About ${amount((cc.total - about > 0n ? cc.total - about : 0n).toString(), { mode: "round" })} ${cur} arrives in this wallet after the fee.` : null,
    spec: () => ({ op: "PENDING_CLAIM", principal: null, signer: acct, body: { pendingIds: ids }, say: CLAIM_SAY, extra: placeFields(place) }),
    // the check table (M3): each pending ID the wallet shows, by its end
    check: () => [["pendingIds", null, n === 1 ? "the 1 transfer you ticked, below" : `the ${n} transfers you ticked, each below in the order the wallet lists them`],
      ...ids.map((id) => { const x = byId.get(id); return ["pendingIds", id.slice(-8), x ? `${amount(x.amount)} ${cur} from ${from(x)}` : "a transfer you ticked", true]; })],
    refusal: heldRefusal,
    draftCheck: (d) => (samePlace(d.typedData, place) ? null : "it is a new claim instead of one in place of the refused one, so both could go through"),
    // claimed: what waits here is read again when the page comes back
    sent: () => { delete G.ask[`h:${acct}`]; Object.assign(G, { pick: null, pickFor: null, claimPlace: null }); },
    // refused after it was signed: the next claim takes its place
    refused: (e, d) => { const kept = placeGone(e) ? null : placeOf(d.typedData); G.claimPlace = kept ? { acct, ...kept } : null; },
  };
}

// ---------------------------------------------------------------- the Transactions page's entry
// Listed only once the chain holds transfers: the node's rule version
// (`held`, heldRule) or /ops listing PENDING_CLAIM (`ops`).
export function heldEntries(has = hasHeldScreen, ops = null, held = false) {
  const runs = !!held || !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && o.name === "PENDING_CLAIM"));
  return runs && has(CLAIM_PATH) ? [{ route: CLAIM_PATH, glyph: "in", name: "Claim transfers", line: tr("Transfers sent to your wallet before it used the 6529 chain wait for you to claim them. Your wallet signs."), open: true }] : [];
}
