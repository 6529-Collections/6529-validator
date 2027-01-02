import { tr } from "./language.js";
// Transaction records (0.29.0; 29 Nov 2026: every transaction type
// gets "a beautiful explanatory transaction record"). One record for any
// transaction the node shows: what it does in one sentence of plain words,
// who signed it, its fee, its block and where it is, and why it was
// refused when it was. The explorer's transaction page and an account's
// history rows draw these.
//
// Its input is the node's own JSON, as GET /api/v1/chain/tx/{id} gives a
// transaction (node-api chain/explorer.rs, TxView) and GET
// /api/v1/chain/account/{account}/transfers gives a row (Transfer). For any
// type but a transfer, a list row gives the type's code, the account that
// signed and the result; a transaction's own page also gives its
// operation's fields (`op`, chain-api's tx_ops), which a type's record
// uses where it has them (the handle claimed, the wallet that joined, the
// votes given) and goes without where it doesn't. So a record never names
// a handle or a wallet the node didn't give. Every field, under a plain
// name, is the record's details list (txdetails.js); providers.js draws
// what the AI row's types set, and models.js what the model list's two
// set. A code this release doesn't know gets a neutral sentence. No code,
// field name or nonce is ever shown.
//
// A transfer is written in its own asset: the currency at 18 places, a
// created asset (rule version 12) at its own places with its symbol, and
// called a community asset, since anyone with an identity can make one
// with any symbol.
//
// A 64-digit account is called an identity, and named by its handle, only
// where the node's own identity route says so (ctx.name); else it is
// "account 0x…". Nothing is looked up anywhere else.

import { h, short, whenHere } from "./lib.js";
import { displayHandle, amount, feeAmount, pollChoices } from "./chain.js";
import { typeOf } from "./statements.js";
import { LOCK_ACTION } from "./wallet-api.js";
import { FLAG, tdhText, dayText, listWords, joinGroups, EVERYTHING_WORDS, ptdhRefused } from "./ptdh.js";
import { escrowIdOf, allowanceIdOf, currencyOfId } from "./ids.js";
import { DONE, finalNote, rowAfterBlock, afterWords, memo } from "./txstate.js";
// a poll's choices, chain.js's (txdetails.js and the page tests read them here)
export { pollChoices };

// ---------------------------------------------------------------- accounts
// An address is 0x and 40 hex digits; any other account (an identity, a
// shared wallet) is 0x and 64.
export const isIdentity = (a) => /^0x[0-9a-f]{64}$/i.test(String(a || ""));
const lc = (a) => String(a || "").toLowerCase();

// An account in a sentence: { acct, own, as }. `as` "identity" names a
// 64-digit account with its noun and handle; "actor" (the default)
// names it by its handle alone where it has one.
export const who = (acct, own, as = "actor") => ({ acct: lc(acct), own: own == null ? null : own, as });

// The words of an account in a sentence, and whether it is this
// computer's ("you"). A 64-digit account is an identity, or a shared
// account, only where the node's identity route says so (ctx.name(acct):
// { handle, kind } or null); otherwise it is "account 0x…".
export function accountWords(p, ctx = {}) {
  if (!p.acct) return { text: "someone" };
  const mine = !!(ctx.mine && ctx.mine(p.acct, p.own));
  if (!isIdentity(p.acct)) return mine ? { text: "you", you: true } : { text: short(p.acct) };
  const n = (ctx.name && ctx.name(p.acct)) || null;
  const noun = n && n.kind === "identity" ? "identity" : n && n.kind === "shared" ? "shared wallet" : "ID";
  if (mine) return { text: p.as === "identity" ? `your ${noun}` : "you", you: true };
  if (n && n.handle) return { text: p.as === "identity" ? `${noun} @${displayHandle(n.handle)}` : `@${displayHandle(n.handle)}`, handle: true };
  return { text: `${noun} ${short(p.acct)}` };
}
const upFirst = (t) => (/^[a-z]/.test(t) ? t.charAt(0).toUpperCase() + t.slice(1) : t);

// An amount in a sentence: every digit it has, at least two decimals, so 1
// base unit isn't "0.00" and 1.999 isn't "1.99".
export function exact(u) {
  return amount(u, { dp: 18 }).replace(/(\.\d\d\d*?)0+$/, "$1");
}
// The same for an asset of `d` places (0 to 18): a whole-unit asset's
// amount has no point; one of one place keeps its one.
export function exactAt(u, d = 18) {
  const places = Number.isInteger(d) && d >= 0 && d <= 18 ? d : 18;
  const v = BigInt(String(u)) * 10n ** BigInt(18 - places);
  if (places === 0) return amount(v, { dp: 0 });
  const t = amount(v, { dp: places });
  return places > 2 ? t.replace(/(\.\d\d\d*?)0+$/, "$1") : t;
}
// What a transfer's asset is called (TxAsset: symbol, decimals, kind): the
// currency by its symbol; a created asset by its symbol, marked as a
// community asset; a pool's shares as such. One the node couldn't name is
// written in its own whole units, never at a currency's places: its
// places aren't known, and its page (which the explorer links) shows them.
// `unit` is the chain's currency, for a row that names no asset.
export function assetOf(a, unit = "") {
  if (!a) return { sym: unit, d: 18, note: null, id: null, currency: true, named: true };
  if (!a.symbol) return { sym: "units of an asset this validator can't name", d: 0, note: null, id: a.id, currency: false, named: false };
  const d = Number.isInteger(a.decimals) ? a.decimals : 18;
  const kind = Number(a.kind);
  if (kind === 2) return { sym: a.symbol, d, note: "a community asset", id: a.id, currency: false };
  if (kind === 4) return { sym: "pool shares", d, note: null, id: a.id, currency: false };
  return { sym: a.symbol, d, note: null, id: a.id, currency: !a.kind || kind === 1 };
}
// A transfer's amount and asset as words: "10.00 MEME, a community asset,".
export function amountWords(t, unit = "") {
  const a = assetOf(t.asset, unit);
  return `${exactAt(t.amount, a.d)}${a.sym ? ` ${a.sym}` : ""}${a.note ? `, ${a.note},` : ""}`;
}

// ---------------------------------------------------------------- the types
// Each type the chain runs (chain-tx ops.rs `code`): its short label, and
// what it does after its subject, done ("claimed a handle") and as asked
// ("claim a handle"). `subject` is who the sentence starts with: the
// account that signed, unless the type says otherwise. Where the signer
// is this computer's account the words say "you": {its} reads "your",
// {it} "you", {it was} "you were", {it holds} "you hold", {it held}
// "you held". A done record says what its signer held. Any other record
// says only what was asked, never what its signer holds (txRecord): its
// refusal can say the signer didn't hold that proxy TDH. A list of kinds
// of transaction (opAsk, askWords) keeps {it holds}, as what a kind
// covers now. What waits until later is said only once it happened,
// never of one tried or only asked. Words only: a type's code is the key
// here and never shown.
const SIGNER = (t) => [who(t.from, ownOut(t))];
const A_WALLET = () => ["a wallet"];
const IDENTITY = (t) => who(t.from, ownOut(t), "identity");
const plain = (label, did, ask) => ({ label, did: () => [did], ask: () => [ask] });
// The identity extras' records name what the node decoded (TxView `op`,
// chain-api tx_ops.rs): the handle, the identity left, the holder of a
// delegation. Without its fields a record says what kind of change it was.
const opOf = (t) => (t && t.op && typeof t.op === "object" ? t.op : {});
const HOLDER = (t) => { const o = opOf(t); return o.holder ? who(o.holder, null, o.scope === "identity" ? "identity" : "actor") : null; };
const withOp = (label, has, said, bare) => ({ label, did: (t) => (has(t) ? said(t, 0) : [bare[0]]), ask: (t) => (has(t) ? said(t, 1) : [bare[1]]) });
// The lock's way, by its decoded action (wallet-api.js LOCK_ACTION): on or
// off; "on or off" for none (no block holds it yet) or one this page
// doesn't know, so a new action never reads as either.
const lockWay = (t) => { const a = t && t.op ? t.op.action : null; return a === LOCK_ACTION.on ? "on" : a === LOCK_ACTION.off ? "off" : "on or off"; };
// The validator seat's words, by its decoded account (chain-api tx_ops
// validator_seat_set): the wallet chosen, named as the page names a
// wallet, so an owner or a co-signer sees which; null, cleared; and
// both for none decoded yet, so neither is said of one the page can't
// read.
const seatWords = (t, did) => {
  const o = t && t.op;
  if (o && typeof o.account === "string" && o.account) return `${did ? "chose" : "choose"} wallet ${short(o.account)} for {its} identity's validator seat`;
  if (o && "account" in o && o.account === null) return `${did ? "cleared" : "clear"} {its} identity's validator seat`;
  return `${did ? "chose or cleared" : "choose or clear"} the wallet for {its} identity's validator seat`;
};
// A contract wallet's choice of the wallet that signs for it, by its
// decoded delegate (chain-api tx_ops.rs wallet_delegate_set): the wallet
// chosen; null, that wallet removed; both for none decoded yet.
const delegateWords = (t, did) => {
  const d = opOf(t).delegate;
  if (typeof d === "string" && d) return `${did ? "chose" : "choose"} wallet ${short(d)} to sign for {it}`;
  if (d === null) return `${did ? "removed the wallet that signed" : "remove the wallet that signs"} for {it}`;
  return `${did ? "chose or removed" : "choose or remove"} the wallet that signs for {it}`;
};
// That wallet giving it up, by its decoded wallet (chain-api tx_ops.rs
// wallet_delegate_renounce): the contract wallet it signed for, or "a
// wallet" for none decoded yet.
const renounceWords = (t, did) => {
  const w = opOf(t).wallet;
  return tr`${did ? "stopped" : "stop"} signing for ${typeof w === "string" && w ? `wallet ${short(w)}` : "a wallet"}`;
};
// A delayed payment's words, by its decoded action (chain-api tx_ops.rs
// payment_hold): delayed, for the wallet to send later itself, or
// cancelled, one or all of them (no hold_id); both for none, or for one
// this page doesn't know.
const HOLD_WORDS = {
  hold: ["delayed a payment", "delay a payment"],
  one: ["cancelled a delayed payment", "cancel a delayed payment"],
  all: ["cancelled all {its} delayed payments", "cancel all {its} delayed payments"],
  both: ["delayed a payment or cancelled a delayed one", "delay a payment or cancel a delayed one"],
};
const holdWords = (t, ask) => { const o = opOf(t); const k = o.action === "hold" ? "hold" : o.action !== "cancel" ? "both" : o.hold_id === null ? "all" : "one"; return HOLD_WORDS[k][ask]; };
// Each placeholder as the signer's words say it, as yours, and as a list
// of kinds of transaction says it (askWords).
const PRONOUN = { its: ["its", "your", "their"], it: ["it", "you", "them"], "it was": ["it was", "you were", "they were"], "it holds": ["it holds", "you hold", "they hold"], "it held": ["it held", "you held", "they held"] };
const pronouns = (text, form) => text.replace(/\{(its|it was|it holds|it held|it)\}/g, (_, k) => PRONOUN[k][form]);
const say = (text, you) => pronouns(text, you ? 1 : 0);
// A text in each of those three forms.
export const pronounForms = (text) => [0, 1, 2].map((form) => pronouns(text, form));
// An ask's words without what its signer holds, for a record not done.
const unheld = (text) => text.replace(/ \{it holds\}/g, "");

const TYPES = {
  // identities (P40 6, CHAIN-SPEC 1.6-1.14)
  "0x0101": valued("New identity", "identity_create", createWords, "created an identity", "create an identity"),
  "0x0102": valued("Identity", "profile_replace", profileWords, "edited {its} identity", "edit {its} identity"),
  "0x0103": valued("Handle", "handle_claim", claimWords, "claimed a handle", "claim a handle"),
  "0x0104": plain("Control", "changed {its} main wallet or which wallets can spend", "change {its} main wallet or which wallets can spend"),
  "0x0105": valued("Signing rules", "policy_set", rulesSetWords, "set new signing rules; a looser rule waits before it applies", "set new signing rules"),
  "0x0106": valued("Recovery", "recovery_start", recoveryWords, "started a recovery, which waits before it applies", "start a recovery"),
  "0x0108": plain("Proposal", "proposed a payment from a shared wallet", "propose a payment from a shared wallet"),
  "0x0109": plain("Approval", "approved a proposed payment", "approve a proposed payment"),
  "0x010a": valued("Shared wallet", "shared_create", sharedWords, "created a shared wallet", "create a shared wallet"),
  "0x010b": valued("Cancelled change", "policy_cancel", cancelWords, "cancelled a waiting change or proposal", "cancel a waiting change or proposal"),
  "0x010c": plain("Proposal carried out", "carried out a proposed payment", "carry out a proposed payment"),
  "0x010d": { label: "Kept together", subject: walletFirst("identity_keep", (t) => ["a wallet of ", IDENTITY(t)]), did: (t) => keepWords(t, "voted"), ask: (t) => keepWords(t, "vote") },
  "0x010e": { label: "Wallet left", subject: walletFirst("identity_leave", A_WALLET), did: (t) => ["left ", IDENTITY(t)], ask: (t) => ["leave ", IDENTITY(t)] },
  "0x010f": { label: "Wallet added", subject: walletFirst("identity_join", A_WALLET), did: (t) => ["joined ", IDENTITY(t)], ask: (t) => ["join ", IDENTITY(t)] },
  "0x0110": valued("Wallet removed", "identity_remove", removeWords, "removed a wallet", "remove a wallet"),
  // the identity extras: a wallet leaves as itself, and pays its own fee
  "0x0112": withOp("Wallet left", (t) => !!opOf(t).identity, (t, a) => [a ? "leave " : "left ", who(opOf(t).identity, null, "identity")], ["left {its} identity", "leave {its} identity"]),
  // identity merges (P61, rule version 10): signed by every wallet of both,
  // for the identity that stays; and more of one run, by any wallet
  "0x0113": { label: "Merge", did: (t) => mergeWords(t, "started merging "), ask: (t) => mergeWords(t, "start merging ") },
  "0x0114": { label: "Merge", did: (t) => stepWords(t, "helped finish "), ask: (t) => stepWords(t, "help finish ") },
  // details on an identity (its profile statements, D192, rule version 10)
  "0x0131": { label: "Detail", did: (t) => detailWords(t, true), ask: (t) => detailWords(t, false) },
  "0x0132": plain("Detail", "removed a detail from {its} identity", "remove a detail from {its} identity"),
  // a wallet's lock (rule version 9, chain-tx wallet_rules): on or off as
  // its decoded action says (lockWay)
  "0x0140": { label: "Wallet lock", did: (t) => [`turned {its} wallet's lock ${lockWay(t)}`], ask: (t) => [`turn {its} wallet's lock ${lockWay(t)}`] },
  // an identity's validator seat (rule version 12): chosen or cleared as
  // its decoded account says (seatWords)
  "0x0141": { label: "Validator seat", did: (t) => [seatWords(t, true)], ask: (t) => [seatWords(t, false)] },
  // a payment a wallet delays to send later itself, or a delay it cancels
  // (rule version 17, chain-api tx_ops.rs payment_hold), as its decoded
  // action says (holdWords)
  "0x0142": { label: "Delayed payment", did: (t) => [holdWords(t, 0)], ask: (t) => [holdWords(t, 1)] },
  // a delegation for use case 998 appoints a delegation manager (the identity extras)
  "0x0120": valued("Delegation", "delegation_set", (o, done) => delegationWords(o, done, true), "added a delegation", "add a delegation"),
  "0x0121": valued("Delegation", "delegation_revoke", (o, done) => delegationWords(o, done, false), "revoked a delegation", "revoke a delegation"),
  // the identity extras: delegation managers, refusing a delegation, releasing a handle
  "0x0122": withOp("Delegation", HOLDER, (t, a) => [a ? "set a delegation for " : "set a delegation for ", HOLDER(t), " as its delegation manager"], ["set a delegation as a delegation manager", "set a delegation as a delegation manager"]),
  "0x0123": withOp("Delegation", HOLDER, (t, a) => [a ? "remove a delegation of " : "removed a delegation of ", HOLDER(t), " as its delegation manager"], ["removed a delegation as a delegation manager", "remove a delegation as a delegation manager"]),
  "0x0124": withOp("Delegation", HOLDER, (t, a) => [a ? "refuse a delegation from " : "refused a delegation from ", HOLDER(t), " that named {it}"], ["refused a delegation that named {it}", "refuse a delegation that named {it}"]),
  // a contract wallet's delegate (rule version 19): the contract wallet
  // chooses or removes the wallet that signs for it, or that wallet stops
  // signing for it
  "0x0126": { label: "Signing wallet", did: (t) => [delegateWords(t, true)], ask: (t) => [delegateWords(t, false)] },
  "0x0127": { label: "Signing wallet", did: (t) => [renounceWords(t, true)], ask: (t) => [renounceWords(t, false)] },
  "0x0130": withOp("Handle", (t) => !!opOf(t).handle, (t, a) => [`${a ? "release" : "released"} {its} handle, ${displayHandle(opOf(t).handle)}`], ["released {its} handle", "release {its} handle"]),
  // its own transactions (P40 6.5)
  "0x0201": plain("Cancelled transactions", "cancelled transactions one of {its} keys had waiting", "cancel transactions one of {its} keys had waiting"),
  // permissions (P40 6.6-6.8)
  "0x0301": valued("Permission", "capability_grant", permitWords, "gave someone permission to act for {it}", "give someone permission to act for {it}"),
  "0x0302": valued("Permission", "capability_accept", acceptWords, "accepted or turned down a permission {it was} given", "accept or turn down a permission {it was} given"),
  "0x0303": plain("Permission", "took back a permission {it} gave", "take back a permission {it} gave"),
  // groups and waves (P61 1.15)
  "0x0401": valued("Group", "group_create", (o, done) => groupWords(o, done, true), "created a group", "create a group"),
  "0x0402": valued("Group", "group_replace", (o, done) => groupWords(o, done, false), "changed a group", "change a group"),
  "0x0403": valued("Role", "role_grant", roleGrantWords, "gave a role in a wave", "give a role in a wave"),
  "0x0404": valued("Role", "role_revoke", roleRevokeWords, "took back a role in a wave", "take back a role in a wave"),
  "0x0501": valued("Wave", "wave_create", waveWords, "created a wave", "create a wave"),
  "0x0502": valued("Wave", "wave_policy_replace", wavePolicyWords, "changed a wave's rules", "change a wave's rules"),
  "0x0503": valued("Wave", "wave_close", closeWords, "closed a wave", "close a wave"),
  "0x0504": valued("Moderation", "moderation_decide", moderateWords, "made a moderation decision in a wave", "make a moderation decision in a wave"),
  "0x05f0": plain("Discussion", "took part in a discussion", "take part in a discussion"),
  // decisions, entries, votes and polls (P61 1.16): the waves and
  // decisions family's records (settle.js txRecords)
  // rule version 17: an entry's author replaces its content within 15 minutes
  "0x060c": plain("Submission", "edited a submission", "edit a submission"),
  // the decision export (rule version 18, P61 1.28): the wave's controller
  // chooses where a decision's results go on Ethereum, or stops them
  "0x060b": valued("Decision", "decision_export_set", exportSetWords, "chose where a decision's results go on Ethereum", "choose where a decision's results go on Ethereum"),
  // ratings (P40 9.1) and proxy TDH (P65; its fields' words below)
  "0x0701": valued("Rating", "rating_set", ratingWords, "gave a rating", "give a rating"),
  "0x0801": lent("Proxy TDH", "ptdh_grant", lendWords, "granted proxy TDH for others to rate and vote with", "grant proxy TDH for others to rate and vote with"),
  "0x0802": lent("Proxy TDH", "ptdh_revoke", endedWords, "ended proxy TDH", "end proxy TDH"),
  "0x0803": lent("Proxy TDH", "ptdh_end_set", endDayWords, "changed when proxy TDH ends", "change when proxy TDH ends"),
  "0x0804": lent("Rating", "ptdh_rate", lentRatingWords, "gave a rating with proxy TDH {it held}", "give a rating with proxy TDH {it holds}"),
  // money and awards (P40 10, CHAIN-SPEC 1.10-1.13)
  "0x0901": plain("Transfer", "made a transfer", "make a transfer"),
  "0x0902": plain("Awards", "changed where {its} awards are paid", "change where {its} awards are paid"),
  "0x0903": plain("Payments", "claimed payments waiting for {it}", "claim payments waiting for {it}"),
  "0x0904": valued("Awards", "award_delivery_set", deliveryWords, "chose how {its} awards are paid", "choose how {its} awards are paid"),
  "0x0905": valued("Awards", "award_claim", awardClaimWords, "claimed {its} awards", "claim {its} awards"),
  // paying several people at once (rule version 18, P61 "Batch payments"):
  // how many and the total where the node's `op` gives them (batchType)
  "0x0909": plain("Batch payment", "paid several people at once", "pay several people at once"),
  "0x0a01": plain("Fees", "set which fees to pay for others", "set which fees to pay for others"),
  // reading Ethereum by proof (P61, rule version 13)
  "0x0d01": plain("Ethereum block", "recorded an Ethereum block by proof", "record an Ethereum block by proof"),
  "0x0d02": plain("Ethereum proof", "proved a piece of Ethereum data", "prove a piece of Ethereum data"),
  // the decision export and the delivery jobs (rule version 18, P61 1.31):
  // a decision's result queued for Ethereum, and a reward for carrying an
  // item there, offered, claimed, or returned with an expired item
  "0x0d09": plain("Decision result", "queued a decision's result for delivery to Ethereum", "queue a decision's result for delivery to Ethereum"),
  "0x0d0a": plain("Ethereum delivery", "offered a reward for a delivery to Ethereum", "offer a reward for a delivery to Ethereum"),
  "0x0d0b": plain("Ethereum delivery", "claimed a reward for a delivery to Ethereum", "claim a reward for a delivery to Ethereum"),
  "0x0d0c": plain("Ethereum delivery", "closed an expired delivery and returned its rewards to whoever offered them", "close an expired delivery and return its rewards to whoever offered them"),
  // the bridge, from rule version 18: a wallet sends the currency to
  // Ethereum, or withdraws an asset to Ethereum. A transfer nobody carried
  // out there in time goes back to its sender. The words are the ones the
  // wallet shows, in the chain spec: Send, Withdraw, Return the unfinished
  // transfer. See lockWords, burnWords and refundWords.
  "0x1301": valued("Sent to Ethereum", "bridge_lock", lockWords, "sent some of the currency to Ethereum", "send some of the currency to Ethereum"),
  "0x1302": valued("Withdrawn to Ethereum", "bridge_burn", burnWords, "withdrew some of an asset to Ethereum", "withdraw some of an asset to Ethereum"),
  "0x1304": valued("Transfer returned", "bridge_refund", refundWords, "returned an unfinished Ethereum transfer to its sender", "return an unfinished Ethereum transfer to its sender"),
  // pools (rule version 19): each signed by the wallet whose balance moves;
  // a swap is settled at its block's one price, or comes back whole
  "0x1501": plain("New pool", "opened a pool", "open a pool"),
  "0x1502": plain("Pool", "added to a pool", "add to a pool"),
  "0x1503": plain("Pool", "withdrew from a pool", "withdraw from a pool"),
  "0x1504": plain("Swap", "placed a swap in a pool", "place a swap in a pool"),
  // a contract wallet's approval, proven from Ethereum (rule version 18)
  "0x0128": plain("Contract wallet approval", "proved a contract wallet's approval from Ethereum", "prove a contract wallet's approval from Ethereum"),
  // 6529 AI's providers (P61 1.17): the sentence says what kind of change it
  // was from the node's `op`, its fields (chain-api tx_ops); what it set is
  // the record's own section (providers.js providerRecord)
  "0x1004": plain("AI provider", "became a 6529 AI provider", "become a 6529 AI provider"),
  "0x1005": { label: "AI provider", did: (t) => [LISTING[pauseOf(t)][0]], ask: (t) => [LISTING[pauseOf(t)][1]] },
  "0x1009": { label: "Serving keys", did: (t) => keysWords(t, "posted", "set"), ask: (t) => keysWords(t, "post", "set") },
  // 6529 AI's model list (its part A): what it listed or withdrew is the
  // record's own section (models.js modelRecord)
  "0x1001": plain("AI models", "listed a model", "list a model"),
  "0x1002": plain("AI models", "withdrew a model listing", "withdraw a model listing"),
  // 6529 AI's paid channels (rule version 15): a buyer opens one, its
  // provider claims from it, either side closes it
  "0x1010": plain("AI payments", "opened a paid channel", "open a paid channel"),
  "0x1012": plain("AI payments", "claimed a payment from a paid channel", "claim a payment from a paid channel"),
  "0x1013": plain("AI payments", "closed a paid channel", "close a paid channel"),
  // founder-run champions (rule version 17): a founder marks an identity
  // it runs as a champion and changes it; the champion sets its stores
  "0x1101": plain("Champions", "made an identity a champion", "make an identity a champion"),
  "0x1134": plain("Champions", "set a knowledge store's root", "set a knowledge store's root"),
  "0x1135": plain("Champions", "changed a champion", "change a champion"),
  // champion key creation (rule version 18): a roster member's node records
  // each list of a champion's key creation; a founder releases its champion,
  // and the champion's first draw, its key and its terms count from that
  "0x1464": plain("Attestors", "created a group of attestors", "create a group of attestors"),
  "0x1465": plain("Custody report", "recorded a custody report", "record a custody report"),
  "0x1466": plain("Seal", "opened a seal", "open a seal"),
  "0x1136": plain("Champions", "recorded a step in making a champion's key", "record a step in making a champion's key"),
  "0x1137": plain("Champions", "released a champion", "release a champion"),
  "0x0a02": plain("Fees", "stopped paying fees for others", "stop paying fees for others"),
  // escrow (P61 "Escrow: rule version 11")
  "0x0b01": plain("Escrow", "set up an escrow", "set up an escrow"),
  "0x0b02": plain("Escrow", "added to an escrow", "add to an escrow"),
  "0x0b03": plain("Escrow", "paid out an escrow", "pay out an escrow"),
  "0x0b04": plain("Escrow", "sent an escrow's money back", "send an escrow's money back"),
  "0x0b05": plain("Escrow", "cancelled an escrow", "cancel an escrow"),
  // Messaging devices and private groups (rule version 18): a label and a
  // plain sentence each, which say no value of the change. A person sets a
  // device and runs a group on 6529.io's screens, which say each field;
  // this page shows no details of the change for them (txdetails.js
  // ON_6529IO). A key change and a proposal name the group, not a person:
  // the chain holds no member list.
  "0x0210": plain("Messaging device", "added or updated a messaging device", "add or update a messaging device"),
  "0x0211": plain("Messaging device", "removed a messaging device", "remove a messaging device"),
  "0x0510": plain("Private group", "created a private group", "create a private group"),
  "0x0511": { label: "Private group", subject: () => ["a private group"], did: () => ["moved to new keys"], ask: () => ["move to new keys"] },
  "0x0512": { label: "Private group", subject: () => ["a private group's key change"], did: () => ["was proposed"], ask: () => ["be proposed"] },
  "0x0513": plain("Private group", "repaired a private group's keys", "repair a private group's keys"),
  "0x0514": plain("Private group", "restarted a private group", "restart a private group"),
  "0x0515": plain("Private group", "changed who pays for a private group's key changes", "change who pays for a private group's key changes"),
};

// Signed by a private group's own key (key type 4): a proposal always, and a
// key change when the node says so, by its decoded form "epoch_key" or its
// signer's key type 4. An undecoded key change (a block's or a list's row)
// may be a joining wallet's, so it reads as its account's. The group's key
// is the group, not a person.
function groupKey(t, kind) {
  if (kind === "0x0512") return true;
  if (kind !== "0x0511") return false;
  const signer = (Array.isArray(t.signers) ? t.signers : []).find((s) => s && s.role === "signer");
  return (opNamed(t, "key_epoch_commit") || {}).form === "epoch_key" || (!!signer && Number(signer.key_type) === 4);
}

// A bid's fill, where the page read it: `t.fill` is the node's fills read
// (GET /v1/fills/{txId}), its `outcome` null outside the blocks the node
// ran since it last started. A held bid's code is 0 whether it bought or
// not, so without an outcome the words don't say.
const fillOf = (t) => (t && t.fill && typeof t.fill === "object" ? t.fill : null);
const priced = (u, ctx) => `${exact(String(u))}${ctx && ctx.unit ? ` ${ctx.unit}` : ""}`;
// A bid's outcome in words, for its page (the explorer's Outcome row): what
// it bought and what came back, or that this validator doesn't keep it.
// Null for anything else, or before the page has read the node's answer.
export function fillOutcomeWords(t, ctx = {}) {
  if (lc(t && t.kind) !== "0x140e" || !t.block || !t.result || t.result.ok !== true) return null;
  const f = fillOf(t);
  if (!f) return null;
  const o = f.outcome;
  if (o && o.bought) {
    const back = /^\d+$/.test(String(o.back)) && BigInt(String(o.back)) > 0n ? ` The other ${priced(o.back, ctx)} of its most came back.` : "";
    return tr`Bought ${o.units} at ${priced(o.price, ctx)} each.${back}`;
  }
  if (o) return tr("Bought nothing. All of it came back.");
  return tr`Decided in block ${Number(t.block.height).toLocaleString("en-US")}. This validator keeps bid results only for blocks it ran since it last started.`;
}

// The operation's own fields, when the node read them from the block (a
// transaction's page: GET tx's `op`) and they are this type's; else null,
// and the sentence says only what kind of change it was.
const opNamed = (t, name) => (t && t.op && typeof t.op === "object" && t.op.type === name ? t.op : null);
// The accounts a record names from its operation's fields, beside its
// signer and recipient, so a page reads their handles too: a merge's
// identities.
export function namedIn(t) {
  const o = opNamed(t, "identity_merge") || opNamed(t, "identity_merge_step");
  return o ? [o.from, o.into].filter(isIdentity) : [];
}
// A merge's start: which identity it takes in, when the node says.
function mergeWords(t, verb) {
  const o = opNamed(t, "identity_merge");
  return o && isIdentity(o.from) ? [verb, who(o.from, null, "identity"), " into {its} own"] : [verb, "another identity into {its} own"];
}
// More of a merge run: the identity it goes into, when the node says.
function stepWords(t, verb) {
  const o = opNamed(t, "identity_merge_step");
  return o && isIdentity(o.into) ? [verb, "the merge into ", who(o.into, null, "identity")] : [verb, "a merge"];
}
// A detail added or changed: which kind (statements.js's table) and, when
// a session key signed it, that a signed-in device set it, when the node
// says; else that a detail was set.
function detailWords(t, done) {
  const o = opNamed(t, "profile_statement_set");
  if (!o) return ["set a detail on {its} identity"];
  const k = typeOf(o.statement_type);
  const what = k ? `{its} ${k.noun}` : tr`a detail of type ${Number(o.statement_type)}`;
  const verb = Number(o.version) === 0 ? (done ? "added " : "add ") : done ? "changed " : "change ";
  return [verb, what, o.set_by === "device" ? ", set by a signed-in device" : ""];
}

// PROVIDER_UPDATE by its `pause`: keep, pause, resume.
const LISTING = [
  ["changed {its} AI provider listing", "change {its} AI provider listing"],
  ["paused as an AI provider", "pause as an AI provider"],
  ["resumed as an AI provider", "resume as an AI provider"],
];
const pauseOf = (t) => { const p = t.op && t.op.type === "provider_update" ? t.op.pause : null; return p === "pause" ? 1 : p === "resume" ? 2 : 0; };
// SERVING_GRANT: a provider's own list, or one another account posted for it.
function keysWords(t, post, set) {
  const op = t.op && t.op.type === "serving_grant" ? t.op : null, account = op && typeof op.provider === "string" ? lc(op.provider) : null;
  if (account && account !== lc(t.from)) return [tr`${post} serving keys for `, who(account, null)];
  return [`${set} {its} serving keys`];
}

// ---------------------------------------------------------------- the base's and the waves' values
// The records of the types the chain ran up to rule version 9 and of the
// waves' twenty (rule version 7) say what the node read of the
// transaction (GET /chain/tx/{id}'s `op`, chain-api tx_ops.rs): the
// handle, the wallet, the member, the amount, the date. Without those
// fields (a block's rows, an account's list, an older node) each keeps its
// plain sentence. A wave, a decision, a group or a submission is named by
// what it is, never by its ID; the details list (txdetails.js) shows each
// ID. Dates are UTC days, as the chain counts them.
//
// A type whose words come from its fields: `type` the op's name as the
// node gives it; `words(o, done, t, ctx)` gives the parts after the
// subject, done ("claimed …") or as asked ("claim …"), or null where the
// fields don't say; then the plain words `did` and `ask` stand. A function
// declaration, as TYPES above calls it while the module loads.
function valued(label, type, words, did, ask, more = {}) {
  const of = (t, done, ctx = {}) => { const o = opNamed(t, type); return (o && words(o, done, t, ctx)) || [done ? did : ask]; };
  return { label, did: (t, ctx) => of(t, true, ctx), ask: (t, ctx) => of(t, false, ctx), ...more };
}
// The bridge's words, from the fields chain-api's tx_ops.rs writes. A
// transfer's recipient is an Ethereum address, or else its whole 32-byte
// word, which isn't said. A lock's amount is in the currency. A returned
// transfer has its number. A burn's asset is its line's, which the record
// doesn't read, so its amount isn't said.
const ethAt = (o) => (/^0x[0-9a-f]{40}$/.test(lc(o.recipient)) ? short(lc(o.recipient)) : null);
function lockWords(o, done, t, ctx) {
  if (!/^\d+$/.test(String(o.amount))) return null;
  return [`${vb(done, "sent", "send")} ${exact(o.amount)}${ctx.unit ? ` ${ctx.unit}` : ""} to ${ethAt(o) ? `${ethAt(o)} on Ethereum` : "Ethereum"}`];
}
function burnWords(o, done) {
  return ethAt(o) ? [tr`${vb(done, "withdrew", "withdraw")} some of an asset to ${ethAt(o)} on Ethereum`] : null;
}
function refundWords(o, done) {
  if (!/^\d+$/.test(String(o.transfer))) return null;
  return [tr`${vb(done, "returned", "return")} unfinished Ethereum transfer ${tdhText(String(o.transfer))} to its sender`];
}
// A type a wallet starts its sentence with, where the node names it
// (`wallet`): the joining, leaving or keeping wallet; else `bare`'s words.
function walletFirst(type, bare) { return (t) => { const o = opNamed(t, type); return o && typeof o.wallet === "string" ? [who(o.wallet, null)] : bare(t); }; }
// IDENTITY_KEEP: a named wallet votes to keep its identity together.
function keepWords(t, verb) {
  const o = opNamed(t, "identity_keep");
  return o && typeof o.wallet === "string" ? [tr`${verb} to keep `, IDENTITY(t), " together"] : [tr`${verb} to keep it together`];
}
const vb = (done, past, now) => (done ? past : now);
const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const handleWords = (x) => (typeof x === "string" && x ? `@${displayHandle(x)}` : null);
const NUMBER = /^-?\d+$/;
// A time in Unix ms as its UTC day, with the year; a positive time only.
const isTime = (ms) => Number.isSafeInteger(Number(ms)) && Number(ms) > 0;
const dayOfMs = (ms) => dayText(Math.floor(Number(ms) / 86_400_000));
const untilWords = (ms) => (isTime(ms) ? `, until ${dayOfMs(ms)}` : "");
// The chain's currency after an amount, as the page names it (ctx.unit).
const unitWords = (ctx) => (ctx && ctx.unit ? ` ${ctx.unit}` : "");

// IDENTITY_CREATE with a handle (before rule version 8; after it, a
// handle is claimed apart).
function createWords(o, done) { return handleWords(o.handle) ? [tr`${vb(done, "created", "create")} an identity with the handle ${handleWords(o.handle)}`] : null; }
// PROFILE_REPLACE with no document clears what the identity shows.
function profileWords(o, done) { return o.doc_cid === null ? [`${vb(done, "cleared", "clear")} what {its} identity shows`] : null; }
// HANDLE_CLAIM: a first handle, or a change from the one before.
function claimWords(o, done) {
  const now = handleWords(o.handle), was = handleWords(o.previous);
  if (!now) return null;
  return was ? [`${vb(done, "changed", "change")} {its} handle from ${was} to ${now}`] : [tr`${vb(done, "claimed", "claim")} the handle ${now}`];
}
// A policy's members, counted: an identity's or a shared wallet's
// (version 1) by its wallets; a wallet's own rules (version 2, rule
// version 9) by its signers and recovery helpers. Null without them.
function membersWords(o, wallets = "wallet") {
  if (!Array.isArray(o.members)) return null;
  if (Number(o.version) !== 2) return count(o.members.length, wallets, `${wallets}s`);
  const helpers = o.members.filter((m) => m && m.kind_name === "helper").length;
  const signers = count(o.members.length - helpers, "signer", "signers");
  return helpers ? tr`${signers} and ${count(helpers, "recovery helper", "recovery helpers")}` : signers;
}
// A wallet's everyday payments a day, where its rules have the class.
function dailyWords(o, ctx) {
  const everyday = Number(o.version) === 2 && Array.isArray(o.classes) && o.classes.includes("everyday");
  return everyday && /^\d+$/.test(String(o.daily_limit)) ? `, and everyday payments up to ${exact(o.daily_limit)}${unitWords(ctx)} a day` : "";
}
// POLICY_SET: the new rules' members; a looser rule waits, said once done.
function rulesSetWords(o, done, t, ctx) {
  const m = membersWords(o);
  if (!m) return null;
  return [tr`set new signing rules with ${m}${dailyWords(o, ctx)}${done ? "; a looser rule waits before it applies" : ""}`];
}
// RECOVERY_START: the rules it recovers to.
function recoveryWords(o, done) {
  const m = membersWords(o);
  if (!m) return null;
  return [done ? tr`started a recovery to new signing rules with ${m}, which waits before it applies` : tr`start a recovery to new signing rules with ${m}`];
}
// SHARED_CREATE: how many members it starts with.
function sharedWords(o, done) { const m = membersWords(o, "member"); return m ? [tr`${vb(done, "created", "create")} a shared wallet with ${m}`] : null; }
// POLICY_CANCEL by its kind: a waiting change to the rules, a recovery, a
// proposed payment. Kind 4 (the control rule, rule version 11) is F5's.
const CANCELS = {
  weakening: ["stopped a waiting change to {its} signing rules", "stop a waiting change to {its} signing rules"],
  recovery: ["stopped a recovery", "stop a recovery"],
  proposal: ["cancelled a proposed payment", "cancel a proposed payment"],
};
function cancelWords(o, done) { return CANCELS[o.kind] ? [CANCELS[o.kind][done ? 0 : 1]] : null; }
// IDENTITY_REMOVE: the wallet the identity removes.
function removeWords(o, done) { return typeof o.wallet === "string" ? [vb(done, "removed ", "remove "), "the wallet ", who(o.wallet, null)] : null; }
// NFT delegations (DELEGATION_SET and DELEGATION_REVOKE): the delegate,
// and until when; a delegation manager by its use case, 998. Which
// collection and which use are in the details list.
// NFTDelegation's "never", 1 Jan 4000 in Unix seconds (identity.js NEVER):
// a record at or past it, or with none (0, null), has no end.
export const NEVER_S = 64060588800;
const expiryWords = (s) => (Number.isSafeInteger(Number(s)) && Number(s) > 0 && Number(s) < NEVER_S ? `, until ${dayText(Math.floor(Number(s) / 86_400))}` : ", with no end date");
function delegationWords(o, done, set) {
  if (typeof o.delegate !== "string") return null;
  const to = who(o.delegate, null);
  if (Number(o.use_case) === 998) return set ? [vb(done, "appointed ", "appoint "), to, " as a delegation manager", expiryWords(o.expiry_s)] : [vb(done, "cancelled ", "cancel "), to, " as a delegation manager"];
  return set ? [vb(done, "gave ", "give "), to, " a delegation", expiryWords(o.expiry_s)] : [vb(done, "revoked ", "revoke "), "the delegation to ", to];
}
// The operations by the names the node gives them (tx_ops.rs ENTRIES'
// `name`), to their codes: a permission names its kinds of transaction
// by name. The page test holds this to tx_ops.rs, row for row.
export const OP_CODE = {
  identity_create: "0x0101", profile_replace: "0x0102", handle_claim: "0x0103", account_control_change: "0x0104", policy_set: "0x0105",
  recovery_start: "0x0106", proposal_create: "0x0108", proposal_approve: "0x0109", shared_create: "0x010a", policy_cancel: "0x010b",
  proposal_execute: "0x010c", identity_keep: "0x010d", identity_leave: "0x010e", identity_join: "0x010f", identity_remove: "0x0110",
  identity_exit: "0x0112", identity_merge: "0x0113", identity_merge_step: "0x0114", delegation_set: "0x0120", delegation_revoke: "0x0121",
  delegation_manager_set: "0x0122", delegation_manager_revoke: "0x0123", delegation_renounce: "0x0124", approval_prove: "0x0128", handle_release: "0x0130",
  wallet_delegate_set: "0x0126", wallet_delegate_renounce: "0x0127",
  profile_statement_set: "0x0131", profile_statement_remove: "0x0132", wallet_lock: "0x0140", validator_seat_set: "0x0141", payment_hold: "0x0142", nonce_skip: "0x0201",
  capability_grant: "0x0301", capability_accept: "0x0302", capability_revoke: "0x0303",
  group_create: "0x0401", group_replace: "0x0402", role_grant: "0x0403", role_revoke: "0x0404",
  wave_create: "0x0501", wave_policy_replace: "0x0502", wave_close: "0x0503", moderation_decide: "0x0504",
  curation_create: "0x0505", curation_replace: "0x0506", curation_close: "0x0507", curation_entry_set: "0x0508", curation_post_set: "0x0509",
  wave_pause_set: "0x0601", wave_pause_remove: "0x0602", decision_open: "0x0603", submission_create: "0x0604", submission_withdraw: "0x0605",
  vote_set: "0x0606", poll_create: "0x0607", poll_ballot_set: "0x0608", settlement_request: "0x0609", vote_release: "0x060a",
  decision_export_set: "0x060b", submission_edit: "0x060c",
  decision_create: "0x0610", decision_archive: "0x0611", rating_set: "0x0701",
  ptdh_grant: "0x0801", ptdh_revoke: "0x0802", ptdh_end_set: "0x0803", ptdh_rate: "0x0804",
  balance_transfer: "0x0901", payout_set: "0x0902", pending_claim: "0x0903", award_delivery_set: "0x0904", award_claim: "0x0905", batch_transfer: "0x0909",
  fee_sponsor_set: "0x0a01", fee_sponsor_revoke: "0x0a02",
  escrow_create: "0x0b01", escrow_fund: "0x0b02", escrow_release: "0x0b03", escrow_refund: "0x0b04", escrow_cancel: "0x0b05",
  external_checkpoint_submit: "0x0d01", external_input_submit: "0x0d02",
  decision_export: "0x0d09", delivery_job_fund: "0x0d0a", delivery_fee_claim: "0x0d0b", delivery_job_settle: "0x0d0c",
  provider_register: "0x1004", provider_update: "0x1005", serving_grant: "0x1009",
  model_register: "0x1001", model_withdraw: "0x1002",
  channel_open: "0x1010", channel_claim: "0x1012", channel_close_coop: "0x1013",
  champion_create: "0x1101", store_root_set: "0x1134", champion_update: "0x1135",
  champion_list: "0x1136", champion_release: "0x1137",
  bridge_lock: "0x1301", bridge_burn: "0x1302", bridge_refund: "0x1304",
  pool_create: "0x1501", pool_add_liquidity: "0x1502", pool_remove_liquidity: "0x1503", pool_swap: "0x1504",
  asset_create: "0x1401", asset_mint: "0x1402", asset_burn: "0x1403",
  collection_create: "0x1405", work_create: "0x1407", nft_mint: "0x1408", nft_transfer: "0x1409", nft_burn: "0x140a",
  creator_accept: "0x1410", class_add: "0x1411", receipt_accept: "0x1413",
  power_renounce: "0x1406", content_set: "0x140b", power_cancel: "0x1415", content_accept: "0x1430",
  order_create: "0x140c", order_cancel: "0x140d", order_fill: "0x140e",
  mls_device_set: "0x0210", mls_device_remove: "0x0211",
  private_group_create: "0x0510", key_epoch_commit: "0x0511", key_epoch_proposal: "0x0512", key_epoch_repair: "0x0513",
  private_group_restart: "0x0514", private_group_payer_set: "0x0515",
};
// What an operation lets its signer do, as asked ("vote on a submission"),
// by its name, for the signer of `t` ({its}: its or your): a permission's
// kinds of transaction. With `them`, for those an allowance pays for
// ({its}: their, {it holds}: they hold), whoever set it up: askWords'
// form, though askWords gives none for an ask of more than one part and
// this joins the parts. Null for a name with no record here or in a
// family's (the decisions' are the waves family's), and for a type whose
// sentence starts with another wallet (a join, a leave).
export function opAsk(name, t = {}, ctx = {}, them = false) {
  const code = Object.prototype.hasOwnProperty.call(OP_CODE, String(name)) ? OP_CODE[name] : null;
  const T = code ? typeFor(code) : null;
  if (!T || T.subject) return null;
  const form = them ? 2 : ctx.mine && ctx.mine(lc(t.from), ownOut(t)) ? 1 : 0;
  return T.ask({ from: t.from, own: t.own }, ctx).map((x) => (typeof x === "string" ? pronouns(x, form) : accountWords(x, ctx).text)).join("");
}
// CAPABILITY_GRANT: to another identity, or to a key (an app or a
// device), what it may sign (up to three kinds by name, more counted), and
// until when.
function permitWords(o, done, t, ctx) {
  const to = o.grantee_kind === "identity" && isIdentity(o.grantee) ? who(o.grantee, null) : o.grantee_kind === "key" ? "an app or device" : null;
  if (!to) return null;
  const ops = Array.isArray(o.ops) ? o.ops : [];
  const asks = ops.map((n) => opAsk(n, t, ctx));
  const what = !ops.length ? "act" : ops.length <= 3 && asks.every(Boolean) ? listWords(asks) : `sign ${count(ops.length, "kind of transaction", "kinds of transaction")}`;
  return [vb(done, "gave ", "give "), to, ` permission to ${what} on {its} behalf`, untilWords(o.expires_at)];
}
// CAPABILITY_ACCEPT: accepted, or turned down.
function acceptWords(o, done) { return typeof o.accept === "boolean" ? [`${o.accept ? vb(done, "accepted", "accept") : vb(done, "turned down", "turn down")} a permission {it was} given`] : null; }
// RATING_SET, and proxy TDH's rating (`lentRatingWords`): the rating it sets,
// replacing any before, of an identity or a wave; 0 takes it back.
function ratingWords(o, done) {
  const v = String(o.value);
  const m = o.matter === "rep" ? "REP" : o.matter === "nic" ? "NIC" : null;
  const to = o.target_kind === "identity" && typeof o.target === "string" ? who(o.target, null) : o.target_kind === "wave" ? "a wave" : null;
  if (!NUMBER.test(v) || !m || !to) return null;
  const what = `${m}${m === "REP" && typeof o.category_name === "string" && o.category_name ? ` for ${o.category_name}` : ""}`;
  if (v === "0") return [vb(done, "took back the ", "take back the "), tr`${what} given to `, to];
  return [vb(done, "rated ", "rate "), to, ` ${tdhText(v)} ${what}`];
}
// AWARD_DELIVERY_SET: paid automatically, or held to claim.
const DELIVERY = { auto: "paid automatically", claim: "held until claimed" };
function deliveryWords(o, done) { return DELIVERY[o.mode] ? [`${vb(done, "chose", "choose")} to have {its} awards ${DELIVERY[o.mode]}`] : null; }
// AWARD_CLAIM: how much, or all that was claimable (amount 0).
function awardClaimWords(o, done, t, ctx) {
  if (o.all === true) return [`${vb(done, "claimed", "claim")} all {its} awards`];
  return /^\d+$/.test(String(o.amount)) ? [`${vb(done, "claimed", "claim")} ${exact(o.amount)}${unitWords(ctx)} of {its} awards`] : null;
}

// The waves' types (rule version 7). Groups by their members or by what
// sets them.
const METRIC_WORDS = { tdh: "TDH", rep: "REP", nic: "NIC", level: "level" };
function groupWords(o, done, made) {
  const verb = made ? vb(done, "created", "create") : vb(done, "changed", "change");
  if (o.predicate_mode === "list_only" && Array.isArray(o.includes)) return [tr`${verb} a group ${made ? "of" : "to"} ${count(o.includes.length, "member", "members")}`];
  const ms = o.predicate_mode === "all_clauses" && Array.isArray(o.clauses) ? [...new Set(o.clauses.map((c) => c && METRIC_WORDS[c.metric]).filter(Boolean))] : [];
  return ms.length ? [tr`${verb} a group ${made ? "" : "to one "}set by ${listWords(ms)}`] : null;
}
// A role in a wave, given and taken back.
const ROLE_NAMES = { admin: "admin", moderator: "moderator", curator: "curator" };
function roleGrantWords(o, done) {
  if (typeof o.member !== "string") return null;
  const r = ROLE_NAMES[o.role];
  const as = r ? ` ${r === "admin" ? "an" : "a"} ${r} of a wave` : " a role in a wave";
  return [vb(done, r ? "made " : "gave ", r ? "make " : "give "), who(o.member, null), as, untilWords(o.expires_at)];
}
function roleRevokeWords(o, done) {
  if (typeof o.member !== "string") return null;
  const r = ROLE_NAMES[o.role];
  return [vb(done, "took back ", "take back "), r ? tr`the ${r} role in a wave from ` : "a role in a wave from ", who(o.member, null)];
}
function waveWords(o, done) { return o.wave_type === "chat" ? [tr`${vb(done, "created", "create")} a chat wave`] : null; }
function wavePolicyWords(o, done) { return typeof o.decision === "string" ? [tr`${vb(done, "changed", "change")} a decision's rules`] : null; }
function closeWords(o, done) { return o.disposition === "archive" ? [tr`${vb(done, "closed and archived", "close and archive")} a wave`] : null; }
// A decision export with no contract (chain-api writes export_line null)
// stops its results going to Ethereum. A row that leaves the field out
// keeps the general sentence.
function exportSetWords(o, done) {
  return o.export_line === null ? [tr`${vb(done, "stopped sending", "stop sending")} a decision's results to Ethereum`] : null;
}
function moderateWords(o, done) {
  if (o.action !== "disqualify" || !Array.isArray(o.subjects) || !o.subjects.length) return null;
  const n = o.subjects.length;
  return [tr`${vb(done, "disqualified", "disqualify")} ${n === 1 ? "a submission" : `${n} submissions`} in a wave`];
}

// ---------------------------------------------------------------- proxy TDH (P65)
// The pTDH row's records say what the node read of the transaction (GET
// /chain/tx/{id}'s `op`, chain-api tx_ops.rs): who gave to whom, how much,
// for what and until when; how many proxies ended; the new end date; the
// rating given. Without those fields (an account's list, an older node)
// each keeps its one plain sentence. Either side of a proxy can end it or
// bring its end nearer (P65 10, PTDH_REVOKE and PTDH_END_SET), and the
// fields don't say which side signed, so those sentences fit both. Waves,
// decisions and categories are counted, never shown by ID.
//
// A type whose words come from its fields: `type` the op's, as the node
// names it; `words(op, done)` gives the parts after the subject, done
// ("gave …") or as asked ("give …"), or null when the node gave no such
// fields; then the plain words stand.
function lent(label, type, words, did, ask) {
  return valued(label, type, words, did, ask, { refused: ptdhRefused });
}
const DIGITS = /^\d+$/;
// "a, b and c" of parts, each an account or words.
function joinParts(items) {
  return items.flatMap((x, i) => [i === 0 ? "" : i === items.length - 1 ? " and " : ", ", ...[].concat(x)]).filter((x) => x !== "");
}
// Many names: the first two and how many others.
const fewNames = (xs) => (xs.length > 3 ? [xs[0], ", ", xs[1], ` and ${xs.length - 2} others`] : joinParts(xs));
// What a proxy covers (the op's `scope`), counted: "votes in one wave's
// decisions", "votes in the decisions of 2 waves", "REP in 2 categories",
// "NIC"; two or more join as scopeWords joins them. Null for no scope.
function lentFor(sc) {
  if (!sc || typeof sc !== "object") return null;
  const f = Number(sc.flags) || 0;
  const n = (k) => (Array.isArray(sc[k]) ? sc[k].length : 0);
  const one = (k, a, many) => (n(k) === 1 ? `one ${a}` : `${n(k)} ${many}`);
  if (f & FLAG.UNLIMITED) return EVERYTHING_WORDS;
  const out = [];
  if (f & FLAG.DECISIONS) out.push("votes in every wave decision");
  if (n("waves")) out.push(n("waves") === 1 ? "votes in one wave's decisions" : tr`votes in the decisions of ${n("waves")} waves`);
  if (n("decisions")) out.push(tr`votes in ${one("decisions", "decision", "decisions")}`);
  if (f & FLAG.REP) out.push(tr("REP in any category"));
  if (n("categories")) out.push(`REP in ${one("categories", "category", "categories")}`);
  if (f & FLAG.NIC) out.push("NIC");
  if (f & FLAG.WAVE_REP) out.push("wave REP in any wave");
  if (n("rep_waves")) out.push(tr`wave REP in ${one("rep_waves", "wave", "waves")}`);
  return out.length ? joinGroups(out) : null;
}
// PTDH_GRANT: "granted 5,000 proxy TDH to @a for NIC, until Wed 30 Dec 2026". One
// amount for all, or one each (P65 10).
function lendWords(op, done) {
  const gs = Array.isArray(op.grantees) ? op.grantees : [];
  const am = Array.isArray(op.amounts) ? op.amounts.map(String) : [];
  if (!gs.length || !gs.every((g) => g && typeof g.grantee === "string") || !(am.length === 1 || am.length === gs.length) || !am.every((a) => DIGITS.test(a))) return null;
  const to = gs.map((g) => who(g.grantee, null));
  const same = am.every((a) => a === am[0]);
  const how = same ? [tr`${tdhText(am[0])} proxy TDH${gs.length > 1 ? " each" : ""} to `, ...fewNames(to)]
    : gs.length > 3 ? [tr`${tdhText(am.reduce((s, a) => s + BigInt(a), 0n))} proxy TDH in all to `, ...fewNames(to)]
      : joinParts(to.map((w, i) => [`${tdhText(am[i])} proxy TDH to `, w]));
  const scope = lentFor(op.scope);
  const end = Number(op.end_day);
  const until = Number.isInteger(end) && end > 0 ? `, until ${dayText(end)}` : ", with no end date";
  return [done ? "granted " : "grant ", ...how, scope ? ` for ${scope}` : "", until];
}
// PTDH_REVOKE: how many proxies ended, by either side.
function endedWords(op, done) {
  const n = Array.isArray(op.grants) ? op.grants.length : 0;
  if (n < 2) return null;
  return [tr`${done ? "ended" : "end"} proxy TDH granted ${n} times`];
}
// PTDH_END_SET: the proxy's new end date, set by either side.
function endDayWords(op) {
  const end = Number(op.end_day);
  if (!Number.isInteger(end) || end <= 0) return null;
  return [tr`set proxy TDH to end on ${dayText(end)}`];
}
// PTDH_RATE: the rating given, in the giver's name, with proxy TDH the
// signer held, or as asked, holds: a record not done drops that (txRecord).
function lentRatingWords(op, done) {
  const w = ratingWords(op, done);
  return w ? [...w, done ? " with proxy TDH {it held}" : " with proxy TDH {it holds}"] : null;
}
// The accounts a record and its details list name besides its signer and
// recipient (a proxy's holders, a rating's identity, a role's member, a
// group's listed identities), for the page to read their handles: the
// 64-digit values of the fields that name an account, in the op and in
// its lists and parts. A rating's other side is an account only where
// its kind says identity, and a permission's grantee only where it isn't
// a key; else each is a wave's or a key's ID.
const ACCOUNT_FIELDS = new Set(["account", "identity", "holder", "member", "voter", "controller", "creditor", "rater", "recipient", "into", "from", "grantee"]);
export function recordAccounts(t) {
  const op = t && t.op && typeof t.op === "object" ? t.op : null;
  const out = [];
  const walk = (o, depth) => {
    if (depth > 4 || !o || typeof o !== "object") return;
    if (Array.isArray(o)) return o.forEach((x) => walk(x, depth + 1));
    for (const [k, v] of Object.entries(o)) {
      if (typeof v !== "string") walk(v, depth + 1);
      else if (isIdentity(v) && (k === "target" ? o.target_kind === "identity" : k === "grantee" ? o.grantee_kind !== "key" : ACCOUNT_FIELDS.has(k))) out.push(v);
    }
  };
  walk(op, 0);
  return out;
}

// A transfer: to an address, into an identity (its own balance, before rule
// version 7), or to another 64-digit account.
function moneyType(t, ctx) {
  const to = t.to ? who(t.to, ownIn(t), isIdentity(t.to) ? "identity" : "actor") : null;
  const what = t.amount != null ? amountWords(t, ctx.unit || "") : null;
  if (!what || !to) return TYPES["0x0901"];
  const n = isIdentity(t.to) && ctx.name ? ctx.name(lc(t.to)) : null;
  // one payment of a batch (a row's batch_of, 1 too): the batch's size
  // beside it, as the transaction's page names it a batch payment
  const of = t.batch_of == null ? null : t.batch_of > 1 ? ` (one of ${t.batch_of} payments in one transaction)` : " (one payment in one transaction)";
  if (of) return { label: tr("Batch payment"), did: () => ["paid ", to, " ", what, of], ask: () => ["pay ", to, " ", what, of] };
  if (n && n.kind === "identity") return { label: tr("Transfer"), did: () => ["added ", what, " to ", to], ask: () => ["add ", what, " to ", to] };
  return { label: tr("Transfer"), did: () => ["sent ", what, " to ", to], ask: () => ["send ", what, " to ", to] };
}
// A batch (BATCH_TRANSFER, rule version 18), from the node's `op`: how
// many people it paid and the total. A block's row, which has no `op`,
// says only that it paid several people.
function batchType(t, ctx) {
  const o = t.op && Array.isArray(t.op.outputs) && t.op.total != null ? t.op : null;
  if (!o) return TYPES["0x0909"];
  const n = o.outputs.length, ppl = n === 1 ? "1 person" : `${n} people`;
  const what = `${exact(o.total)}${ctx.unit ? ` ${ctx.unit}` : ""}`;
  return { label: tr("Batch payment"), did: () => [`paid ${ppl} ${what} in total`], ask: () => [`pay ${ppl} ${what} in total`] };
}
// A batch's payments for its record: each recipient, its amount and,
// where the node gives it (TxView `held_outputs`), whether it waits for
// its claim; in the body's order.
export function batchPayments(t, ctx = {}) {
  const o = t && t.op && Array.isArray(t.op.outputs) ? t.op.outputs : [];
  const held = Array.isArray(t && t.held_outputs) ? t.held_outputs : [];
  return o.map((x, i) => ({ who: who(x.recipient, null), amount: `${exact(String(x.amount))}${ctx.unit ? ` ${ctx.unit}` : ""}`, held: heldWords(held[i]) }));
}
const ownOut = (t) => (t.own === "out" ? true : null);
const ownIn = (t) => (t.own === "in" ? true : null);

// The neutral sentence for a type this release doesn't know.
export const UNKNOWN = "A transaction of a type this page doesn't describe yet.";
// Whether a type's code (chain-tx ops.rs `code`, `0x` and 4 hex) has its
// own record here, not the neutral sentence: in TYPES or a family's
// txRecords. The page test that reads chain-api's tx_ops.rs fails on any
// code a block can hold without one.
export const hasRecord = (code) => !!typeFor(lc(code));
// A type's name as its record shows it ("Transfer", "Escrow"), from TYPES
// or a family's records: a delayed payment's details name the transaction
// it delays by it. Null for a type this page doesn't describe.
export function labelOf(code) {
  const T = typeFor(lc(code));
  return T && typeof T.label === "string" ? tr(T.label) : null;
}

// What a type does, as asked of someone else ("make a transfer", "edit
// their identity"), for a list of kinds of transaction (sponsor.js's
// choice of what an allowance pays for), from TYPES or a family's records
// (a vote's are the waves and decisions family's). Null for a type whose
// words need the transaction itself, or one this page doesn't describe.
export function askWords(code) {
  const T = typeFor(String(code || "").toLowerCase());
  if (!T || T.subject) return null;
  const w = T.ask({});
  return w.length === 1 && typeof w[0] === "string" ? pronouns(w[0], 2) : null;
}

// ---------------------------------------------------------------- where it is
// A state's words, as the explorer's tags say them. One in a block whose
// result went through says Done (txstate.js), final or not; these are the
// rest.
const STATE = {
  waiting_for_block: "Waiting for a block", in_block: "In a block", final: "Final", failed: "Failed",
  refused: "Not sent", expired: "Expired, not sent", replaced: "Replaced, not sent",
};
const NEVER = new Set(["refused", "expired", "replaced"]);
// Why one that never reached a block didn't, where the node gave no words.
const NEVER_WORDS = { refused: "This validator refused it.", expired: "No block took it before it expired.", replaced: "Another transaction from the same sender took its place." };

// Done: in a block with a result that went through. Tried: in a block, and
// the chain refused it there. Asked: anything else (waiting, never sent,
// or a result this node didn't record), which says only what was signed.
function outcomeOf(t) {
  const lost = !!t.block && t.state === "waiting_for_block";
  if (lost) return "asked";
  if (t.state === "failed" || (t.result && t.result.ok === false)) return "tried";
  if ((t.state === "final" || t.state === "in_block") && t.result && t.result.ok === true) return "done";
  return "asked";
}

// ---------------------------------------------------------------- the families' types
// The types each family module adds (its `txRecords`, txfamilies.js), after
// TYPES. txfamilies.js hands its list over as it loads, so this file imports
// no family list. A code is defined once: a second definition, in TYPES or
// by an earlier family, never replaces the first. It is kept out and
// listed in recordClashes(), which a page test holds empty.
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
let FAMILY_TYPES = {};
let CLASHES = [];
export function mergeRecords(families, base = TYPES) {
  const types = {}, clashes = [];
  for (const f of families) {
    for (const [code, T] of Object.entries((f && f.txRecords) || {})) {
      const k = lc(code);
      if (own(base, k) || own(types, k)) clashes.push(k);
      else types[k] = T;
    }
  }
  return { types, clashes };
}
export function useFamilyRecords(families) {
  const m = mergeRecords(families);
  FAMILY_TYPES = m.types;
  CLASHES = m.clashes;
}
export const recordClashes = () => CLASHES.slice();
// A type's record words: the base's, else a family's, else none.
const typeFor = (kind) => (own(TYPES, kind) ? TYPES[kind] : own(FAMILY_TYPES, kind) ? FAMILY_TYPES[kind] : null);
// A page of this app a record opens (a type's `link(t, ctx)`: "Open this
// escrow"): { label, href, words } with href a path here, never another
// site's address; null for anything else.
// A path of this app: "/" and plain path characters, never another site
// ("//…", "/\…"), a scheme or a query.
export const isPagePath = (href) => typeof href === "string" && /^\/(?![\/\\])[A-Za-z0-9._~\-\/]*$/.test(href);
export function pageLink(l) {
  if (!l || typeof l !== "object") return null;
  const ok = (x) => typeof x === "string" && x.trim() !== "";
  if (!ok(l.label) || !ok(l.words) || !isPagePath(l.href)) return null;
  return { label: l.label, href: l.href, words: l.words };
}

// ---------------------------------------------------------------- a record
// A transaction (TxView or a block's row) as a record. ctx: { unit (the
// chain's currency), mine(acct, own) (this computer's account), name(acct)
// ({ handle, kind } as the node's identity route gives a 64-digit account,
// or null) }.
// The escrow an ESCROW_CREATE set up, or the sponsorship a FEE_SPONSOR_SET
// did: { label, href, words, id }; null for anything else.
function madeBy(kind, txId) {
  const id = kind === "0x0b01" ? escrowIdOf(txId) : kind === "0x0a01" ? allowanceIdOf(txId) : null;
  if (!id) return null;
  return kind === "0x0b01" ? { label: tr("Escrow"), href: `/escrow/${id}`, words: tr("Open this escrow"), id }
    : { label: tr("Sponsorship"), href: `/sponsor/${id}`, words: tr("Open this sponsorship"), id };
}
// Only the block reader supplies these bodies. The request says what was
// signed. It cannot tell us how much is left or which wallet can claim now.
const requestNames = {
  founder_resign: ["0x1108", "Founder resignation", "resigned as a founder", "resign as a founder"],
  runner_opt_in: ["0x110a", "Runner preference", "changed a runner preference", "change a runner preference"],
  watcher_register: ["0x110b", "Watcher registration", "changed a watcher registration", "change a watcher registration"],
  executor_register: ["0x110c", "Executor registration", "changed an executor registration", "change an executor registration"],
  resale_lower: ["0x1427", "Resale terms", "requested lower resale charges", "request lower resale charges"],
  state_fire: ["0x1431", "Work change", "triggered a change to a work", "trigger a change to a work"],
  machine_set: ["0x1432", "Work states", "set the states of a work", "set the states of a work"],
  script_set: ["0x1433", "Work script", "registered a script", "register a script"],
  conserve: ["0x1437", "Conservation record", "recorded conservation work", "record conservation work"],
  endow_pay: ["0x1438", "Care contribution", "funded care for a work", "fund care for a work"],
  endow_draw: ["0x1439", "Care payment", "drew on a care fund", "draw on a care fund"],
  attest: ["0x143a", "Statement", "made a statement about a work", "make a statement about a work"],
  attest_revoke: ["0x143b", "Statement withdrawal", "withdrew a statement", "withdraw a statement"],
  attest_accept: ["0x143c", "Statement display", "changed how a statement appears", "change how a statement appears"],
  catalogue_set: ["0x143d", "Catalogue entry", "updated a catalogue entry", "update a catalogue entry"],
  individuate: ["0x143e", "Individual editions", "requested individual treatment for an edition", "request individual treatment for an edition"],
  recipe_run: ["0x144b", "Recipe", "ran a recipe", "run a recipe"],
  compose_declare: ["0x144c", "Composition", "declared a composition", "declare a composition"],
  recipe_declare: ["0x144d", "Recipe terms", "declared a recipe", "declare a recipe"],
  cite: ["0x144e", "References", "added references to a work", "add references to a work"],
  class_close: ["0x1412", "Closed edition", "closed an edition", "close an edition"],
  receipt_refuse: ["0x1414", "Declined items", "declined incoming items", "decline incoming items"],
  control_offer: ["0x1416", "Control offer", "offered control", "offer control"],
  control_accept: ["0x1417", "Change of control", "accepted control", "accept control"],
  blob_put: ["0x1434", "File upload", "submitted part of a file", "submit part of a file"],
  right_grant: ["0x1440", "Permission", "gave permission", "give permission"],
  right_end: ["0x1441", "End of permission", "ended a permission", "end a permission"],
  [LOCK_ACTION.on]: ["0x1442", "Restricted item", "restricted an item", "restrict an item"],
  [LOCK_ACTION.off]: ["0x1443", "Release of an item", "released an item", "release an item"],
  spend_allowance_set: ["0x0906", "Spending limit", "set a spending limit", "set a spending limit"],
  spend_allowance_revoke: ["0x0907", "Spending permission", "revoked a spending permission", "revoke a spending permission"],
  allowance_transfer: ["0x0908", "Allowance payment", "used a spending allowance", "use a spending allowance"],
  provider_bond_add: ["0x1006", "Provider bond", "added to a provider bond", "add to a provider bond"],
  provider_exit: ["0x1007", "Provider exit", "requested a provider exit", "request a provider exit"],
  provider_bond_withdraw: ["0x1008", "Bond withdrawal", "withdrew from a provider bond", "withdraw from a provider bond"],
  channel_topup: ["0x1011", "Payment channel", "updated a payment channel", "update a payment channel"],
  pay_keys_update: ["0x1016", "Payment keys", "changed payment keys", "change payment keys"],
  deposit_fund: ["0x1018", "Deposit funding", "funded a deposit", "fund a deposit"],
  deposit_unlock: ["0x1019", "Deposit release", "started a wait to withdraw a deposit", "start a wait to withdraw a deposit"],
  deposit_withdraw: ["0x101a", "Deposit withdrawal", "withdrew a deposit", "withdraw a deposit"],
  asset_configure: ["0x1404", "Asset settings", "changed asset settings", "change asset settings"],
  hashlock_create: ["0x0b06", "Locked payment", "locked a payment", "lock a payment"],
  hashlock_claim: ["0x0b07", "Payment claim", "claimed a locked payment", "claim a locked payment"],
  hashlock_refund: ["0x0b08", "Payment return", "requested a return", "request a return"],
  standing_open: ["0x0b10", "Standing payment", "opened a standing payment", "open a standing payment"],
  standing_topup: ["0x0b11", "Payment deposit", "added funds to a standing payment", "add funds to a standing payment"],
  standing_stop: ["0x0b12", "Payment stop", "set a stop date for a standing payment", "stop a standing payment"],
  standing_join: ["0x0b13", "Participation", "updated participation in a standing payment", "update participation in a standing payment"],
  store_prove: ["0x0b14", "Storage proof", "submitted a storage proof", "submit a storage proof"],
  standing_leave: ["0x0b16", "Leaving a payment", "left a standing payment", "leave a standing payment"],
  store_create: ["0x0b17", "Storage record", "created a storage record", "create a storage record"],
  store_move: ["0x0b18", "Storage update", "updated a storage record", "update a storage record"],
};

const paymentTypes = Object.fromEntries(Object.entries(requestNames).map(([name, [code, ...words]]) => [code, [name, ...words]]));
const emptyWord = "0x" + "00".repeat(32);
const nonempty = (v) => claimId(v) && v !== emptyWord;
const inRange = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
const bytesField = (v, max) => typeof v === "string" && v.length <= 2 + 2 * max && /^0x(?:[0-9a-f]{2})*$/i.test(v);
const positive = (v, max = 21n * 10n ** 27n) =>
  typeof v === "string" && /^[1-9]\d{0,28}$/.test(v) && BigInt(v) <= max;
const hasFields = (v, keys) => !!v && typeof v === "object" && !Array.isArray(v) &&
  Object.keys(v).length === keys.length && keys.every((k) => own(v, k));
const quantity = (n) => n === "0" || positive(n);
const validTime = (ms, sec) => (ms === "0" || positive(ms, 2n ** 64n - 1n)) && String(BigInt(ms) / 1000n) === sec;
const paymentKeys = (keys) => Array.isArray(keys) && keys.length <= 4 && keys.every((k) =>
  hasFields(k, ["keyType", "key", "expiresAt", "cap", "expiresAtSeconds"]) && inRange(k.keyType, 0, 255) &&
  nonempty(k.key) && validTime(k.expiresAt, k.expiresAtSeconds) && quantity(k.cap));
const stored = (v) => typeof v.cid === "string" && /^0x01(?:55|70)1220[0-9a-f]{64}$/i.test(v.cid) &&
  nonempty(v.storeRoot) && positive(v.storeBytes, 2n ** 41n) && BigInt(v.storeBytes) >= 2n ** 20n;

const workFields = {
  "0x1108": "champion version",
  "0x110a": "champion version enabled",
  "0x110b": "champion version enabled",
  "0x110c": "champion version enabled",
  "0x1427": "workId classIndex detailsOmitted",
  "0x1431": "workId classIndex serial transition resultTime",
  "0x1432": "workId scope detailsOmitted",
  "0x1433": "workId scriptGrade script runtime profileHash detailsOmitted",
  "0x1437": "workId kind item family renditionHash recordHash as funding fromMs toMs cost detailsOmitted",
  "0x1438": "workId amount",
  "0x1439": "workId as amount family funding operator receipt fromMs toMs cost",
  "0x143a": "subjectKind workId classIndex serial schema bind expiresMs revocable docHash ref slot expect detailsOmitted",
  "0x143b": "attId slot",
  "0x143c": "attId show slot replace",
  "0x143d": "workId status noteHash",
  "0x143e": "workId classIndex",
  "0x144b": "workId recipeIndex detailsOmitted",
  "0x144c": "workId deriveBps detailsOmitted",
  "0x144d": "workId startMs endMs maxRuns detailsOmitted",
  "0x144e": "workId detailsOmitted",
};
function workField(name, value) {
  switch (name) {
    case "detailsOmitted": return value === true;
    case "enabled": return typeof value === "boolean";
    case "version": return inRange(value, 0, 0xffffffff);
    case "deriveBps": return inRange(value, 0, 10000);
    case "schema": return inRange(value, 0, 65535);
    case "amount": return positive(value);
    case "cost": return quantity(value);
    case "champion": case "workId": case "attId": return nonempty(value);
    case "runtime": case "script": case "profileHash": case "renditionHash": case "recordHash": case "operator":
    case "receipt": case "bind": case "docHash": case "ref": case "expect": case "replace": case "noteHash":
      return claimId(value);
    case "startMs": case "endMs": case "fromMs": case "toMs": case "expiresMs": case "resultTime":
    case "serial": case "maxRuns": return value === "0" || positive(value, 2n ** 64n - 1n);
    default: return inRange(value, 0, 255);
  }
}

function paymentType(t, kind) {
  if (!own(paymentTypes, kind)) return null;
  const [name, label, did, ask] = paymentTypes[kind];
  const o = t.op;
  if (o?.type !== name || (t.op_version != null && t.op_version !== 1)) return null;
  const fields = (names) => hasFields(o, ["type", ...names.split(" ")]);
  if (own(workFields, kind)) {
    const keys = workFields[kind];
    return fields(keys) && keys.split(" ").every((k) => workField(k, o[k])) ? plain(label, did, ask) : null;
  }
  const id = nonempty(o.standingId);
  const omitted = o.detailsOmitted === true;
  const byte = (n) => inRange(n, 0, 255);
  const u64 = (n) => n === "0" || positive(n, 2n ** 64n - 1n);
  const edition = nonempty(o.workId) && byte(o.classIndex);
  const grant = (g) => [g.right, g.use, g.mode, g.mayEnd].every(byte) &&
    nonempty(g.grantee) && u64(g.endMs) && u64(g.quantity) && g.quantity !== "0";
  switch (kind) {
    case "0x1412":
      if (!fields("workId classIndex") || !edition) return null;
      break;
    case "0x1414":
      if (!fields("receiptIds") || !Array.isArray(o.receiptIds) || !inRange(o.receiptIds.length, 1, 16) ||
          !o.receiptIds.every((v, i, ids) => nonempty(v) && (!i || ids[i - 1] < v))) return null;
      break;
    case "0x1416":
    case "0x1417":
      if (!byte(o.objectKind) || !nonempty(o.objectId) || (kind === "0x1416" ?
          !fields("objectKind objectId newController") || !nonempty(o.newController) : !fields("objectKind objectId"))) return null;
      break;
    case "0x1434":
      if (!fields("kind size merkleRoot index detailsOmitted") || !omitted || !byte(o.kind) ||
          !inRange(o.size, 1, 2097152) || !inRange(o.index, 0, 65535) || !nonempty(o.merkleRoot)) return null;
      break;
    case "0x1440":
      if (!fields("workId classIndex serial quantity right use granteeKind grantee endMs mode mayEnd") ||
          !edition || !u64(o.serial) || !byte(o.granteeKind) || !grant(o)) return null;
      break;
    case "0x1441":
      if (!fields("workId classIndex serial holder entry") || !edition || !u64(o.serial) || !claimId(o.holder) ||
          !hasFields(o.entry, ["right", "use", "mode", "mayEnd", "grantee", "fromMs", "endMs", "epoch", "quantity"]) ||
          !grant(o.entry) || !u64(o.entry.fromMs) || !inRange(o.entry.epoch, 0, 4294967295)) return null;
      break;
    case "0x1442":
      if (!fields("workId classIndex serial quantity lockerKind locker untilMs votes ref") ||
          !edition || !u64(o.serial) || !u64(o.quantity) || o.quantity === "0" || !byte(o.lockerKind) ||
          !claimId(o.locker) || !u64(o.untilMs) || !byte(o.votes) || !claimId(o.ref)) return null;
      break;
    case "0x1443":
      if (!fields("holdId") || !nonempty(o.holdId)) return null;
      break;
    case "0x0906":
      if (!fields("assetId spender amount ops expiresAt") || !nonempty(o.assetId) || !nonempty(o.spender) ||
          !positive(o.amount) || !Array.isArray(o.ops) || o.ops.length !== 1 || o.ops[0] !== 0x0908 ||
          !positive(o.expiresAt, 8640000000000000n)) return null;
      break;
    case "0x0907":
      if (!fields("assetId spender") || !nonempty(o.assetId) || !nonempty(o.spender)) return null;
      break;
    case "0x0908":
      if (!fields("owner assetId amount") || !nonempty(o.assetId) || !nonempty(o.owner) || !positive(o.amount)) return null;
      break;
    case "0x1006":
    case "0x1008":
      if (!fields("amount") || !positive(o.amount)) return null;
      break;
    case "0x1007":
      if (!hasFields(o, ["type"])) return null;
      break;
    case "0x1011":
      if (!fields("channelId amount newExpiresAt newExpiresAtSeconds") || !nonempty(o.channelId) ||
          !quantity(o.amount) || !validTime(o.newExpiresAt, o.newExpiresAtSeconds)) return null;
      break;
    case "0x1016":
      if (!fields("objectKind objectId addKeys removeKeys") || !inRange(o.objectKind, 1, 2) || !nonempty(o.objectId) ||
          !paymentKeys(o.addKeys) || !Array.isArray(o.removeKeys) || o.removeKeys.length > 8 ||
          !(o.addKeys.length || o.removeKeys.length) || !o.removeKeys.every((v) => inRange(v, 0, 255))) return null;
      break;
    case "0x1018":
      if (!fields("depositId assetId funds reserve keys providerScope") || !claimId(o.depositId) ||
          !nonempty(o.assetId) || !quantity(o.funds) || !quantity(o.reserve) || !(BigInt(o.funds) + BigInt(o.reserve)) ||
          !paymentKeys(o.keys) || (o.depositId === emptyWord && !o.keys.length) || !Array.isArray(o.providerScope) ||
          o.providerScope.length > 8 || !o.providerScope.every(nonempty)) return null;
      break;
    case "0x1019":
    case "0x101a":
      if (!fields("depositId") || !nonempty(o.depositId)) return null;
      break;
    case "0x1404":
      if (!fields("assetId newController newCap") || !nonempty(o.assetId) || !claimId(o.newController) || !positive(o.newCap)) return null;
      break;
    case "0x0b06":
      if (!fields("assetId amount recipient hash timeoutMs") || !nonempty(o.assetId) || !positive(o.amount) ||
          !nonempty(o.recipient) || !o.recipient.startsWith("0x" + "00".repeat(12)) ||
          !claimId(o.hash) || !positive(o.timeoutMs, 8640000000000000n)) return null;
      break;
    case "0x0b07":
      if (!nonempty(o.lockId) || (omitted ? !fields("lockId detailsOmitted") : !fields("lockId preimage") || !claimId(o.preimage))) return null;
      break;
    case "0x0b08":
      // Delivery has a different body. Never describe it as a refund.
      if (!fields("lockId") || !nonempty(o.lockId)) return null;
      break;
    case "0x0b10":
      if (!fields("assetId rate seats mode deposit storeId newStore flags condition watchers note") ||
          !nonempty(o.assetId) || !positive(o.rate) || !positive(o.deposit) || !inRange(o.seats, 1, 64) ||
          BigInt(o.deposit) < 7n * BigInt(o.rate) * BigInt(o.seats) ||
          !inRange(o.mode, 1, 4) || !inRange(o.flags, 0, 3) || !claimId(o.storeId) ||
          !bytesField(o.newStore, 108) || !claimId(o.note) || !Array.isArray(o.condition) ||
          !inRange(o.condition.length, 1, 16) || !o.condition.every((v) => hasFields(v, ["op", "inputs", "arg"]) &&
            inRange(v.op, 0, 255) && Array.isArray(v.inputs) && v.inputs.length <= 16 &&
            v.inputs.every((n) => inRange(n, 0, 255)) && bytesField(v.arg, 74)) ||
          !Array.isArray(o.watchers) || o.watchers.length > 16 || !o.watchers.every(nonempty)) return null;
      break;
    case "0x0b11":
      if (!fields("standingId amount") || !id || !positive(o.amount)) return null;
      break;
    case "0x0b12":
      if (!fields("standingId") || !id) return null;
      break;
    case "0x0b13":
      if (!fields("standingId act seat subject serves serveDoc " + (omitted ? "detailsOmitted" : "proof evidence")) || !id || !inRange(o.act, 1, 5) ||
          !inRange(o.seat, 0, 65535) || !claimId(o.subject) || !inRange(o.serves, 0, 2) ||
          !claimId(o.serveDoc) || (!omitted && (!bytesField(o.proof, 2429) || !bytesField(o.evidence, 32868)))) return null;
      if (o.act === 4) return plain("Participation check", "checked payment eligibility", "check payment eligibility");
      break;
    case "0x0b14":
      if (omitted ? !fields("detailsOmitted") : !fields("items") || !bytesField(o.items, 14578) || o.items === "0x") return null;
      break;
    case "0x0b16":
      if (!fields("standingIds") || !Array.isArray(o.standingIds) || !inRange(o.standingIds.length, 1, 16) ||
          !o.standingIds.every((v, i, ids) => nonempty(v) && (!i || ids[i - 1] < v))) return null;
      if (o.standingIds.length > 1) return plain(label, "left at least one standing payment", "leave several standing payments");
      break;
    case "0x0b17":
      if (!fields("cid storeRoot storeBytes auditDays openToAll follows leafHash wakeSeq") ||
          !stored(o) || !inRange(o.auditDays, 1, 14) || !inRange(o.openToAll, 0, 1) ||
          o.follows !== emptyWord || o.leafHash !== emptyWord || o.wakeSeq !== "0") return null;
      break;
    case "0x0b18":
      if (!fields("storeId cid storeRoot storeBytes") || !nonempty(o.storeId)) return null;
      if (o.storeBytes === "0" && o.cid === "0x" && o.storeRoot === emptyWord)
        return plain("Storage removal", "requested removal of a storage record", "remove a storage record");
      if (!stored(o)) return null;
      break;
    default: return null;
  }
  return plain(label, did, ask);
}

// The block reader gives a standing claim's items and evidence, never the
// amount credited. A list can give only the code. Never infer a payment
// from a list, a future body or a missing result.
const claimId = (v) => typeof v === "string" && /^0x[\da-f]{64}$/i.test(v);
function standingClaim(t) {
  const op = t.op;
  if (op?.type !== "standing_claim" || Object.keys(op).some((k) => !["type", "items", op.detailsOmitted === true ? "detailsOmitted" : "evidence"].includes(k))) return false;
  if (!Array.isArray(op.items) || !op.items.length || op.items.length > 16) return false;
  if (op.detailsOmitted !== true && (typeof op.evidence !== "string" || op.evidence.length > 65738 || !/^0x(?:[\da-f]{2})*$/i.test(op.evidence))) return false;
  // Each pair appears once, in payment order and then numeric day order.
  return op.items.every((i, index, items) => {
    if (!i || Object.keys(i).length !== 2 || !claimId(i.standingId) || /^0x0+$/i.test(i.standingId) ||
        !["number", "string"].includes(typeof i.day) || !/^(0|[1-9]\d{0,9})$/.test(String(i.day)) || Number(i.day) > 0xffffffff) return false;
    if (!index) return true;
    const prev = items[index - 1].standingId.toLowerCase(), id = i.standingId.toLowerCase();
    return prev < id || (prev === id && Number(items[index - 1].day) < Number(i.day));
  });
}

function confirmedClaim(t) {
  return claimId(t.block?.root) && Number.isSafeInteger(t.block.height) && t.block.height >= 0 &&
    ((t.state === "in_block" && t.block.final === false) || (t.state === "final" && t.block.final === true)) &&
    t.result?.ok === true && t.result.code === "0x0000";
}

const claimRecord = plain("Standing claim", "claimed a standing payment", "claim a standing payment");
// Votes and requests to execute can refer to a network proposal by ID
// alone. A missing body does not identify a payment or its outcome.
const proposalTypes = { "0x0108": "proposal_create", "0x0109": "proposal_approve", "0x010c": "proposal_execute" };
const proposals = {
  "0x0108": plain("Proposal", "submitted a proposal", "submit a proposal"),
  "0x0109": plain("Approval", "submitted an approval", "submit an approval"),
  "0x010c": plain("Proposal", "requested execution of a proposal", "request execution of a proposal"),
};

// An approval can add zero votes. An execution can start a wait.
function networkProposalType(t, kind) {
  const action = t.op?.action?.type;
  if (t.op?.action?.opVersion != null && t.op.action.opVersion !== 1) return null;
  if (kind === "0x0108" && t.op?.type === "proposal_create" && action === "outboundAuthorize" && t.op.action.opVersion === 1) {
    return plain("Network proposal", "proposed an action on another chain", "propose an action on another chain");
  }
  if (kind === "0x0108" && t.op?.type === "proposal_create" &&
      ["ethCallApprove","ethLaneVoid","freezeApply", "freezeLift", "ethLimitLower", "ethRegisterEnd", "bridgeLineSet", "bridgeLineMove"].includes(action)) {
    return plain("Network proposal", "submitted a network proposal", "submit a network proposal");
  }
  if (action === "network_proposal") {
    if (kind === "0x0109" && t.op.type === "proposal_approve") {
      return plain("Network votes", "submitted votes for a network proposal", "submit votes for a network proposal");
    }
    if (kind === "0x010c" && t.op.type === "proposal_execute") {
      return plain("Network proposal", "asked to apply a network proposal", "ask to apply a network proposal");
    }
  }
  if (action !== "main_stage_set") return null;
  if (kind === "0x0108" && t.op.type === "proposal_create") {
    return plain("Main Stage proposal", "proposed a change to the Main Stage", "propose a change to the Main Stage");
  }
  if (kind === "0x0109" && t.op.type === "proposal_approve") {
    return plain("Main Stage votes", "submitted votes for a Main Stage proposal", "submit votes for a Main Stage proposal");
  }
  if (kind === "0x010c" && t.op.type === "proposal_execute") {
    return plain("Main Stage proposal", "asked the network to apply a Main Stage proposal", "ask the network to apply a Main Stage proposal");
  }
  return null;
}

export function txRecord(t, ctx = {}) {
  const kind = lc(t.kind);
  const transfer = kind === "transfer";
  const network = networkProposalType(t, kind);
  const special = own(paymentTypes, kind);
  const claim = kind === "0x0b15" && standingClaim(t);
  const action = t.op?.action;
  const carrier = own(proposals, kind);
  const decoded = carrier && t.op?.type === proposalTypes[kind] && (action?.opVersion == null || action.opVersion === 1);
  const payment = decoded && action?.type === "balance_transfer";
  const proposal = carrier && !payment ? proposals[kind] : null;
  const incomplete = carrier && !network && !payment &&
    !(decoded && ["policy_set", "policy_cancel", "recovery_start"].includes(action?.type));
  const T = transfer ? moneyType(t, ctx) : kind === "0x0909" ? batchType(t, ctx) : claim ? claimRecord : special ? paymentType(t, kind) : network || proposal || typeFor(kind);
  const current = outcomeOf(t);
  const outcome = (special || claim) && current === "done" && !confirmedClaim(t) ? "asked" : current;
  const lost = !!t.block && t.state === "waiting_for_block";
  const never = NEVER.has(t.state);
  let words;
  if (!T) words = [UNKNOWN];
  else {
    const subject = (T.subject || SIGNER)(t, ctx);
    // "you" where this computer's account signed and the sentence starts with it
    const you = !T.subject && !!(ctx.mine && ctx.mine(lc(t.from), ownOut(t)));
    // done: what it did; any other (tried, refused, waiting, expired,
    // replaced, or in a block with no result recorded here): what was
    // asked, never what its signer holds
    const rest = outcome === "done" ? T.did(t, ctx)
      : [outcome === "tried" ? "tried to " : "asked to ", ...T.ask(t, ctx).map((x) => (typeof x === "string" ? unheld(x) : x))];
    words = [...subject, " ", ...rest.map((x) => (typeof x === "string" ? say(x, you) : x)), "."];
  }
  // who signed: an address, for itself; for a 64-digit account, only that
  // it was signed for it (a wallet, a session key, a shared wallet's
  // members: the node doesn't say which), and a joining wallet beside it;
  // a private group's own key, as the group's and no person's
  const signer = !t.from ? ["not known"] : groupKey(t, kind) ? ["by the private group's own key"]
    : !isIdentity(t.from) ? ["by ", who(t.from, ownOut(t))]
    : kind === "0x010f" ? ["for ", who(t.from, ownOut(t), "identity"), ", and by the joining wallet"]
    : kind === "0x0113" ? ["for ", who(t.from, ownOut(t), "identity"), ", and by every wallet of both identities"]
    : ["for ", who(t.from, ownOut(t), "identity")];
  // the fee: what it paid, or why there is none yet
  // A later currency switch cannot rename a historical fee.
  const historical = special || ["0x0126", "0x0127", "0x0509", "0x0b15", "0x1136", "0x1137", "0x1420", "0x1421"].includes(kind) ||
    /^0x146[456]$/.test(kind);
  const unit = historical ? currencyOfId(t.fee_asset) : ctx.unit || "";
  const measured = typeof t.fee === "string" && /^(0|[1-9]\d{0,38})$/.test(t.fee) && BigInt(t.fee) < (1n << 128n);
  const tracked = historical || !!network;
  const paid = tracked ? measured && !lost && !!t.block && !!t.result && (!special || (outcome === "done" || (t.state === "failed" && t.result.ok === false))) : t.fee != null;
  const fee = paid ? { words: `${feeAmount(t.fee)}${unit ? ` ${unit}` : ""}`, paid: true }
    : { words: never ? tr("None") : lost && t.own !== "out" ? tr("None paid") : lost || !t.block ? tr("Not paid yet") : tr("Not recorded"), paid: false };
  if (fee.paid && (network || claim || historical)) fee.exact = exact(t.fee).replace(/,/g, "");
  if (t.max_fee != null) fee.most = `Signed for at most ${feeAmount(t.max_fee, true)}`;
  if (historical) {
    if (!unit && paid) fee.words = feeAmount(t.fee) + " (currency unknown)";
    if (typeof t.max_fee === "string" && /^(0|[1-9]\d{0,38})$/.test(t.max_fee) && BigInt(t.max_fee) < (1n << 128n))
      fee.most = "Signed for at most " + exact(t.max_fee) + (unit ? " " + unit : "");
    else delete fee.most;
  }
  // who paid it when a sponsor did (fee_paid_by); null or left out: the sender's side
  const by = tracked && !fee.paid ? null : paidBy(t.fee_paid_by);
  if (by) fee.by = by;
  // Done once in a block with a result that went through, with a note
  // until its block is final; a block that held it and wasn't kept, said
  // plainly (txstate.js). ctx.seen holds the blocks the page saw (its
  // memo), ctx.timeOf writes a time in the page's time, ctx.now is the
  // page's time, and ctx.redraw draws the page again once a check knows.
  const m = ctx.seen || memo(null);
  const after = afterWords(m, rowAfterBlock(m, t, { own: t.own === "out", redraw: ctx.redraw }), t.id, { now: ctx.now, at: ctx.timeOf });
  const done = outcome === "done" && (t.state === "final" || t.state === "in_block");
  // past its expiresAt and not yet certain: its own state's words, and the note
  const state = after ? { key: t.state === "waiting_for_block" ? "lost" : STATE[t.state] ? t.state : "unknown", words: after.label || STATE[t.state] || tr("Not known here"), note: after.note, done: false }
    // anyone else's that only a block off the chain holds: as before
    : lost ? { key: "lost", words: t.own === "out" ? tr("Waiting for a block") : tr("Not on the chain"), note: null, done: false }
    : done ? { key: t.state, words: DONE, note: t.state === "in_block" ? finalNote(t.final_eta != null && ctx.timeOf ? ctx.timeOf(t.final_eta) : null) : null, done: true }
    : { key: STATE[t.state] ? t.state : "unknown", words: STATE[t.state] || tr("Not known here"), note: null, done: false };
  // one the send book ended, seen in a block that wasn't kept: the note, not "never in a block"
  if ((special || kind === "0x0b15" || carrier) && !state.done && (lost || after)) {
    state.note = tr("The earlier result is unconfirmed. Check this transaction on the current chain.");
  }
  const ended = !!after && NEVER.has(t.state);
  return {
    type: transfer ? "transfer" : T ? kind : "unknown",
    label: T ? T.label : tr("Transaction"),
    words, signer, fee, state, outcome, network: !!network, incomplete,
    ...(special ? { payment: true } : {}),
    block: t.block ? { height: t.block.height, root: t.block.root, lost, position: t.block.position, of: t.block.of, time: t.block.time } : null,
    never,
    refusal: ended ? state.note : refusalOf(t, transfer, outcome, ctx, T),
    // the page it made, once it went through (a family type's `link`)
    link: outcome === "done" && T && typeof T.link === "function" ? pageLink(T.link(t, ctx)) : null,
    // in a block, its result not recorded here: never said done or failed
    note: t.block && !lost && !t.result && !never ? tr("This validator didn't record its result.") : null,
    // what it set up, worked out from its ID (ids.js): an escrow or a sponsorship, to open
    made: outcome === "done" ? madeBy(kind, t.id) : null,
    // a transfer held for its recipient's claim: where it is now; a batch's
    // payments each on its own line (batchPayments), and once here where
    // the node doesn't know
    held: transfer ? heldWords(t.held) || (t.held_unknown ? HELD_UNKNOWN : null) : kind === "0x0909" && t.held_unknown ? HELD_UNKNOWN_BATCH : null,
  };
}

// ---------------------------------------------------------------- held transfers and sponsors
// A held transfer's line (P61 "Held transfers from addresses", the node's
// `held`: { until, state, at }, Unix ms): waiting for its claim until a
// date, claimed, or back at its sender unclaimed. Null for one that
// landed at once, and where the node doesn't say.
const dateOf = (ms) => whenHere(Math.floor(Number(ms) / 1000));
// The node's `held_unknown`: the credit could have been held, and the node
// doesn't know whether it was.
export const HELD_UNKNOWN = "This validator doesn't know whether it waited for a claim.";
export const HELD_UNKNOWN_BATCH = "This validator doesn't know whether any of its payments waited for a claim.";
export function heldWords(held) {
  if (!held || typeof held !== "object" || !Number.isFinite(Number(held.until))) return null;
  if (held.state === "waiting") return tr`Waiting to be claimed until ${dateOf(held.until)}.`;
  if (held.state === "claimed") return held.at != null ? tr`Claimed on ${dateOf(held.at)}.` : tr("Claimed.");
  if (held.state === "returned") return held.at != null ? tr`Not claimed in time, so it came back to the sender on ${dateOf(held.at)}.` : tr("Not claimed in time, so it came back to the sender.");
  return null;
}
// Who paid a fee when a sponsor did (fee_paid_by: { mode, sponsor,
// allowance_id }): the sponsor, and how. Null when the sender's side paid
// (null), or where the node doesn't know (left out).
export function paidBy(f) {
  if (!f || typeof f !== "object" || typeof f.sponsor !== "string") return null;
  return { who: [who(f.sponsor, null)], words: f.mode === 2 ? tr("It signed for this transaction's fee.") : tr("From a sponsorship it set up."), allowance: typeof f.allowance_id === "string" ? lc(f.allowance_id) : null };
}
// A held transfer that came back unclaimed (an account list's `returns`
// row: { kind "held_return", tx_id, amount, recipient, at, height }): no
// transaction returns it, so it is a record of its own.
export function returnRecord(r, ctx = {}) {
  const unit = ctx.unit ? ` ${ctx.unit}` : "";
  return {
    type: "held_return", label: tr("Came back"),
    words: [`${exact(r.amount)}${unit} came back: `, who(r.recipient, null), " didn't claim it in time."],
    at: Number(r.at), height: Number(r.height), tx: lc(r.tx_id),
  };
}

// From rule version 7 the chain takes money only into wallets: a transfer
// to any 64-digit account (an identity, a shared wallet) is refused before
// any block (its recipient kind, body field 3, BAD_ENUM).
// A transfer into an identity from before stays as it was.
export const INTO_IDENTITY = { code: "0x010a", field: 3 };
// One string wherever money would go into an identity
// (29 Nov): records, and identity.js's Fund from rule version 7.
export const INTO_IDENTITY_WORDS = "Identities don't hold money; send to one of its wallets.";
// The same refusal for a 64-digit account the node names as a shared
// wallet, and for one it doesn't name, which may be either (30
// Nov): neither has wallets to send to.
export const INTO_SHARED_WORDS = "A shared wallet can't take money now. Send to a person's wallet.";
export const INTO_ACCOUNT_WORDS = "This ID can't take money now. Send to a wallet address instead.";
// The refusal's words for a transfer to `to`, by what the node's identity
// route says it is (ctx.name, as accountWords reads it).
export function intoWords(to, ctx = {}) {
  const n = isIdentity(to) && ctx.name ? ctx.name(lc(to)) : null;
  return n && n.kind === "identity" ? INTO_IDENTITY_WORDS : n && n.kind === "shared" ? INTO_SHARED_WORDS : INTO_ACCOUNT_WORDS;
}
// Whether a refusal ({ code, detail }, as the node gives a transfer's
// `error` or a draft's refusal) is that one, for a transfer to `to`.
export function refusedIntoIdentity(e, to) {
  if (!e || !isIdentity(to) || lc(e.code) !== INTO_IDENTITY.code) return false;
  const d = Number(e.detail);
  return Number.isInteger(d) && d >>> 16 === INTO_IDENTITY.field;
}

// 0x2123 DELEGATION_TERM in words: no end, one already past, more than a
// year out, or a manager's past its own appointment.
export const TERM_REFUSED = "The end date must be after today and within a year. A manager's must also be no later than its own end.";
// Why the chain refused a change in its block, for the identity extras'
// codes (the node's words for a result are a transfer's).
const BLOCK_WHY = {
  "0x2122": "The wallet that signed wasn't their manager, or signing rules protect them, so a manager can't act for them.",
  "0x2123": TERM_REFUSED,
  "0x2124": "A primary address must be a wallet of the identity.",
  "0x2212": "The wallet is listed in the identity's signing rules, so it can leave only with the signers those rules ask for.",
};
// A refusal or a failure in plain words: the node's for a transfer (its
// words say "transfer"), the page's own for any other type, with why where
// the type's own words name its result's code (`T.refused(t)`, a type
// entry's hook; proxy TDH's are ptdh.js PTDH_REFUSED).
function refusalOf(t, transfer, outcome, ctx = {}, T = null) {
  if (transfer && (refusedIntoIdentity(t.error, t.to) || refusedIntoIdentity(t.result, t.to))) return intoWords(t.to, ctx);
  if (outcome === "tried") {
    if (transfer && t.result && t.result.words) return t.result.words;
    if (transfer && t.error && t.error.words) return t.error.words;
    const why = !transfer ? (T && T.refused ? T.refused(t) : null) || (t.result ? BLOCK_WHY[String(t.result.code || "").toLowerCase()] : null) : null;
    if (own(paymentTypes, lc(t.kind)) || lc(t.kind) === "0x0b15" || networkProposalType(t, lc(t.kind))) {
      return why ? "The chain refused it in its block. " + why : tr("The chain refused it in its block.");
    }
    return transfer ? tr("The chain refused it in its block. Its fee was charged and the amount didn't move.")
      : tr`The chain refused it in its block.${why ? ` ${why}` : ""} Its fee was charged and nothing changed.`;
  }
  if (t.error && t.error.words) return t.error.words;
  if (NEVER.has(t.state)) return NEVER_WORDS[t.state];
  return null;
}

// A row of GET /chain/account/{account}/transfers, for `account`, as a
// record: the same as its transaction's, from what the row holds.
export function transferRecord(r, account, ctx = {}) {
  const out = r.dir === "out";
  const recorded = r.result_recorded !== false;
  const t = {
    kind: "transfer",
    from: out ? account : r.counterparty,
    to: out ? r.counterparty : account,
    amount: r.amount,
    fee: r.fee,
    max_fee: out ? r.max_fee : null,
    state: r.state,
    // a row's result: went through where it is in a block and recorded
    result: r.state === "failed" ? { ok: false } : (r.state === "final" || r.state === "in_block") && recorded ? { ok: true } : null,
    error: r.error,
    block: r.height != null ? { height: r.height, time: r.time } : null,
    own: null,
    held: r.held,
    held_unknown: r.held_unknown,
    batch_of: r.batch_of,
    ...("fee_paid_by" in r ? { fee_paid_by: r.fee_paid_by } : {}),
  };
  const rec = txRecord(t, ctx);
  rec.id = r.id;
  return rec;
}

// ---------------------------------------------------------------- words out
// A record's sentence as text: for tests, labels and the page's title.
export function sentence(rec, ctx = {}) {
  return upFirst(rec.words.map((p) => (typeof p === "string" ? p : accountWords(p, ctx).text)).join(""));
}
export function signerText(rec, ctx = {}) {
  return upFirst(rec.signer.map((p) => (typeof p === "string" ? p : accountWords(p, ctx).text)).join(""));
}

// Parts as the page draws them: each account a link to its page (ctx.href),
// this computer's as "You" in its colour, an address in mono. With
// ctx.full, each account's whole address or ID too (a card of details);
// with ctx.lower, words that go on from a label ("Signed for …").
export function partsNodes(parts, ctx = {}) {
  const out = [];
  parts.forEach((p, i) => {
    const first = i === 0 && !ctx.lower;
    if (typeof p === "string") return out.push(first ? upFirst(p) : p);
    const w = accountWords(p, ctx);
    const text = first ? upFirst(w.text) : w.text;
    const href = ctx.href ? ctx.href(p.acct) : null;
    const attrs = { href, "data-nav": href ? "" : null, title: w.you ? null : p.acct };
    const whole = ctx.full ? [" ", h("span.mono.exdim", p.acct)] : [];
    if (w.you) return out.push(h("a.exyou", attrs, text), ...whole);
    if (w.handle) {
      const at = text.indexOf("@");
      return out.push(text.slice(0, at), h("a", attrs, text.slice(at)), ...whole);
    }
    if (isIdentity(p.acct)) {
      // "account 0xabcd…ef01": the word, then the ID in mono
      const id = short(p.acct);
      return out.push(text.slice(0, -id.length), h("a.mono", attrs, ctx.full ? p.acct : id));
    }
    out.push(h("a.mono", attrs, ctx.full ? p.acct : text));
  });
  // words next to each other as one run of text
  return out.reduce((acc, x) => {
    if (typeof x === "string" && typeof acc[acc.length - 1] === "string") acc[acc.length - 1] += x;
    else if (x !== "") acc.push(x);
    return acc;
  }, []);
}
