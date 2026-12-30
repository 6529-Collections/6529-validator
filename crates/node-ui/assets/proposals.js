import { tr } from "./language.js";
// Proposals (rule version 10): a shared wallet whose spending rule needs
// approvals over time, a waiting period or the approvers' TDH, pays by
// proposal. A member proposes a payment; the members, and where the rule
// counts TDH any identity holding it, approve it over days; once the rule
// is met anyone of them sends it. Each step is a transaction of the
// signer's own identity, signed by the connected wallet, which pays its
// fee.
//
// What the chain asks of each step, this page never works out again: the
// node reads the proposal (who approved, what each part of the rule has
// so far, whether a send would pay now, start the wait, or not yet), and
// its draft and description say the fee, who pays and why the chain would
// refuse. The page builds every draft from its own templates (cosign.js
// REQUEST_OPS) and the approval's typed data from its own template too,
// and checks the node's answers against them before any wallet sees them.
//
// An approval is a wallet's own Ethereum signature over the proposal's
// terms (P61 1.12), so for now a member approves with a wallet like
// MetaMask; a 6529 wallet with a passkey or a recovery code can't approve
// yet. From rule version 15 such a wallet, with no signing rules of its
// own, approves a stop, a recovery or a change to the shared wallet's
// rules the same way, by its signed approval of exactly the proposed
// action (plainApprove). Nothing here offers such a wallet a way to take
// its approval back until rule version 17 (withdraw, kept for then).
// Nothing is sent until the holder confirms and the wallet signs.
// Every check that could refuse an approval runs before the wallet signs
// it; once signed, it goes to this validator to build its transaction, and
// anyone holding it can record it until approvals close, which the
// confirm and every later stop say.

import { h, icon, btn, postJson, appTalks, whenHere } from "./lib.js";
import { sessionLink, discover } from "./grant.js";
import { isAddress, checksumOk, addressWord, amount, feeAmount, parseAmount, eip712Digest, TRANSFER_BODY, createVersion, ACT, BEARER, bearerTyped } from "./chain.js";
import { layout, nodeNow, FEE_NOT_SHOWN } from "./send.js";
import { ID_API, DESCRIBE, lc, same, short, normalizeSig, chooseWallet, connectWallet, listen, ruleWords, listWords, failWords, readError, newRules, signedPolicy, aloneWords } from "./cosign.js";
import { screen, flowOf, identityOfWallet, nameOf, signFirst, signsWithPasskey, draftReq, draftWords, checkRulesDraft, feesWentUp, waitText, changeWait, numberFor } from "./rules.js";
import { memberSection, takesMemberApprovals, keptMembers, kindOf, stopWaits, approveBody, readingStop } from "./memberapprove.js";
import { ruleChangesRun, newRulesSection, changeRow, changeLede, changeWhat, CHANGE_TITLE } from "./ruleproposal.js";
import { sendSection, closeSection, appSteps, doneWords, sendsRuleChanges } from "./proposalactions.js";

// ---------------------------------------------------------------- paths
export const PROPOSAL_RE = /^\/proposal\/(0x[0-9a-fA-F]{64})$/;
const LIST_RE = /^\/shared\/(0x[0-9a-fA-F]{64})\/proposals$/;
const HEAD = "?at=head";
const ZERO32 = "0x" + "0".repeat(64);
const DAY_MS = 86_400_000;
// BALANCE_TRANSFER, the one payment a proposal makes (rule version 10)
const TRANSFER_OP = 0x0901;
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const coins = (S, units) => `${amount(String(units), { dp: 18 }).replace(/\.?0+$/, "") || "0"} ${curOf(S)}`;
const mayChange = (S) => !(S.session && S.session.admin === false);
const sec = (ms) => Math.floor(Number(ms) / 1000);
const V = (S) => { const R = S.rv || (S.rv = { shared: {}, wallets: {} }); R.props = R.props || {}; R.plist = R.plist || {}; return R; };

// A proposal of rule version 15's form (schemaVersion 2): its action named
// by its pair (opType, opVersion), the node's `pair.kind` saying which.
export const isV2 = (p) => !!p && Number(p.schemaVersion) === 2;
// Whether a proposal is a payment from the shared wallet: v1's action is
// one (opType BALANCE_TRANSFER); a v2 one's pair is BALANCE_TRANSFER
// version 1.
export const isPayment = (p) => !!p && (isV2(p) ? !!p.pair && Number(p.pair.opType) === TRANSFER_OP && Number(p.pair.opVersion) === 1 : !!p.action && Number(p.action.opType) === TRANSFER_OP);
// A v2 proposal that isn't a payment, in words.
const KIND_WORDS = {
  changeRules: "A change to the shared wallet's signing rules",
  recovery: "A recovery of the shared wallet",
  stopChange: "A stop of a change to its rules or of a recovery",
};
export const kindWords = (p) => KIND_WORDS[p && p.pair && p.pair.kind] || tr("A proposal this app can't show yet");
// Whether a shared wallet pays by proposal: its spending rule has a time or
// weight part, which co-signing can't meet (the policy read's `direct`).
export function byProposal(policy) {
  const r = policy && (policy.rules || []).find((x) => x.class === "money");
  return !!r && r.direct === false;
}

// ---------------------------------------------------------------- reads
// A proposal's page reads the proposal, then its shared wallet; a shared
// wallet's list reads its proposals. `put` and `changed` are rules.js's.
export function proposalReads(S, get, put, changed) {
  const R = V(S);
  const pm = PROPOSAL_RE.exec(S.path);
  if (pm) {
    const id = lc(pm[1]);
    const set = (x) => { const was = JSON.stringify(R.props[id]); R.props[id] = x; if (JSON.stringify(x) !== was) changed(); };
    get(`prop:${id}`, `${ID_API}/proposal/${id}${HEAD}`, 10000, (v) => { put("propErr", null); set(v.data); }, (e) => { if (e && e.status === 404) set(null); else if (R.props[id] === undefined) put("propErr", id); });
    const acct = R.props[id] && lc(R.props[id].account);
    if (acct) {
      const setS = (x) => { const was = JSON.stringify(R.shared[acct]); R.shared[acct] = x; if (JSON.stringify(x) !== was) changed(); };
      get(`rules:shared:${acct}`, `${ID_API}/shared/${acct}${HEAD}`, 15000, (v) => setS(v.data), (e) => { if (e && e.status === 404) setS(null); });
    }
  }
  const lm = LIST_RE.exec(S.path);
  if (lm) {
    const id = lc(lm[1]);
    const set = (x) => { const was = JSON.stringify(R.plist[id]); R.plist[id] = x; if (JSON.stringify(x) !== was) changed(); };
    get(`plist:${id}`, `${ID_API}/shared/${id}/proposals${HEAD}`, 15000, (v) => { put("plistErr", null); set(v.data); }, (e) => { if (e && e.status === 404) set(null); else put("plistErr", id); });
  }
}

// ---------------------------------------------------------------- words
// The longest wait in a spending rule (its DELAY nodes' hours), 0 for none.
export function waitHoursOf(t) {
  if (!t) return 0;
  if (t.op === "delay") return Number(t.hours) || 0;
  return Math.max(0, ...(t.of || []).map(waitHoursOf));
}
const BOTH = "The approvals and the wait must both finish before the proposal closes.";
// A spending rule in words, its time and weight parts said plainly.
export function proposalRuleWords(t, members, names) {
  if (!t) return "no rule";
  const sub = (x) => proposalRuleWords(x, members, names);
  if (t.op === "delay") { const n = Number(t.hours); return n % 24 === 0 ? tr`a wait of ${n / 24} ${n === 24 ? "day" : "days"} after the approvals` : tr`a wait of ${n} ${n === 1 ? "hour" : "hours"} after the approvals`; }
  if (t.op === "after") return tr`the date ${whenHere(sec(t.ms))}`;
  if (t.op === "weight") return Number(t.code) >= 19 ? "approvers with enough reputation" : "approvers holding enough TDH";
  if ((t.op === "all" || t.op === "any") && (t.of || []).some((x) => ["delay", "after", "weight", "all", "any", "atLeast"].includes(x.op))) {
    const parts = (t.of || []).map(sub);
    return parts.length === 1 ? parts[0] : listWords(parts, t.op === "all" ? "and" : "or");
  }
  return ruleWords(t, members, names);
}
const STATUS = {
  open: "Waiting for approvals",
  carriedOut: "Paid",
  cancelled: "Cancelled",
  ended: "Ended: its time ran out",
};
// Why a proposal takes no approvals now, in words.
export function closedWords(p) {
  switch (p && p.closedWhy) {
    case null: case undefined: return null;
    case "carriedOut": return tr("It has been paid.");
    case "cancelled": return tr("It was cancelled.");
    case "ended": return tr("It ended before its rule was met.");
    case "expired": return tr("Its time for approvals is over.");
    case "rulesChanged": return tr("The shared wallet's signing rules changed since it was proposed, so it can't be approved or paid. Propose it again under the new rules.");
    case "actionNotRun": return tr("The chain's rules no longer take this payment as it stands (its amount or currency), so it can't be paid.");
    // rule version 15: a proposal of the older form takes no approval
    case "oldForm": return tr("It was proposed in the chain's older form, which its rules no longer take, so it can't be approved or paid. Propose it again.");
    default: return tr("It can't be approved or paid now.");
  }
}
// What a send would do now (the node's `execute`), in words.
export function nextWords(p, waitHours) {
  switch (p && p.execute) {
    case "carriesOut": return tr("Its rule is met. Sending it pays now.");
    case "startsWait": return tr`Its approvals are in. Sending it starts the wait${waitHours ? ` of ${waitHours % 24 === 0 ? `${waitHours / 24} days` : `${waitHours} hours`}` : ""}; send it again once the wait is over.`;
    case "notYet": return Number(p.queuedMs) > 0 ? tr`Its wait started ${whenHere(sec(p.queuedMs))}. It can be sent once the wait is over.` : tr("Its rule isn't met yet.");
    case "closed": return null;
    default: return tr("Its rule counts reputation, which the chain checks when it's sent. This app can't send those yet.");
  }
}
// Who the payment goes to, from the fields the approval signs
// (recipientKind, recipient), never from the node's own words: an address
// (kind 2: the word's low 20 bytes, its top 12 zero) or a shared wallet
// (kind 1: its ID). null for anything else, which the page neither
// approves nor sends.
export function payeeOf(a) {
  const k = Number(a && a.recipientKind);
  const r = lc((a && a.recipient) || "");
  if (!/^0x[0-9a-f]{64}$/.test(r) || r === ZERO32) return null;
  if (k === 2) return /^0x0{24}[0-9a-f]{40}$/.test(r) ? { kind: "address", address: "0x" + r.slice(26) } : null;
  if (k === 1) return { kind: "account", account: r };
  return null;
}
// The payee in words, from the signed fields.
export function toWords(a) {
  const t = payeeOf(a);
  if (!t) return "an account this app can't name";
  return t.kind === "address" ? t.address : tr`shared wallet ${short(t.account)}`;
}
// Whether the node's own words for the payee (`to`) say what the signed
// fields do; a read where they differ takes no approval or send here.
export function toMatches(a) {
  const t = payeeOf(a), w = (a && a.to) || {};
  if (!t) return false;
  return t.kind === "address" ? w.kind === "address" && same(w.address, t.address) : w.kind === "account" && same(w.account, t.account);
}
// The memo the payment carries, signed with it; null when zero.
export const memoOf = (a) => { const m = lc((a && a.memo) || ZERO32); return m === ZERO32 ? null : m; };
// Whether the page can stand behind the proposal's terms: a payment, to a
// payee it can name, whose words agree with the signed fields.
export const payable = (p) => !!(p && p.action && isPayment(p) && payeeOf(p.action) && toMatches(p.action));
// The terms the holder confirms, as one string: what a confirm freezes. A
// rule change's (a stop, a recovery, a change to the rules): its pair, its
// action as read and the actionHash the record holds, in place of a
// payment's fields.
export const termsOf = (p) => JSON.stringify(!p ? null : isV2(p) && !isPayment(p)
  ? [lc(p.account), p.pair && [Number(p.pair.opType), Number(p.pair.opVersion)], p.action || null, lc(p.actionHash || ""), String(p.expiresMs), p.approve && lc(p.approve.digest), p.execute]
  : [lc(p.account), p.action && [lc(p.action.assetId), String(p.action.amount), Number(p.action.recipientKind), lc(p.action.recipient), lc(p.action.memo || ZERO32)], String(p.expiresMs), p.approve && lc(p.approve.digest), p.execute]);
const delayOf = (policy) => {
  const r = policy && (policy.rules || []).find((x) => x.class === "money");
  const find = (t) => (!t ? null : t.op === "delay" ? Number(t.hours) : (t.of || []).map(find).find((x) => x != null) ?? null);
  return r ? find(r.tree) : null;
};

// ---------------------------------------------------------------- the approval
// The typed data an approval signs, from this page's own template: the
// proposal's id and its terms as the node read them, in the 6529 Network
// domain of this validator's network.
export const APPROVE_TYPES = {
  EIP712Domain: [["name", "string"], ["version", "string"], ["salt", "bytes32"]],
  ApproveProposal: [["proposalId", "bytes32"], ["account", "bytes32"], ["opType", "uint16"], ["action", "BalanceTransferBody"], ["expiresAt", "uint64"]],
  BalanceTransferBody: TRANSFER_BODY,
};
export function approveTyped(id, p, networkId) {
  const a = p.action || {};
  const types = Object.fromEntries(Object.entries(APPROVE_TYPES).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))]));
  return {
    domain: { name: "6529 Network", version: "1", salt: lc(networkId) },
    primaryType: "ApproveProposal",
    types,
    message: {
      proposalId: lc(id), account: lc(p.account), opType: TRANSFER_OP,
      action: { assetId: lc(a.assetId), amount: String(a.amount), recipientKind: Number(a.recipientKind), recipient: lc(a.recipient), memo: lc(a.memo || ZERO32) },
      expiresAt: String(p.expiresMs),
    },
  };
}
// The approval checked before the wallet sees it: this page's typed data
// has the digest the node gives for the proposal, on this network, and the
// terms are the proposal's. Returns the problems in words.
export function checkApprove(typed, id, p, networkId) {
  const out = [];
  const ap = (p && p.approve) || {};
  if (!networkId || !same(ap.networkId, networkId)) out.push("it is for another network");
  if (!same(ap.proposalId, id) || !same(ap.account, p.account)) out.push("it names another proposal");
  if (Number(ap.opType) !== TRANSFER_OP || !isPayment(p) || (isV2(p) && Number(ap.opVersion) !== 1)) out.push("it isn't a payment");
  if (String(ap.expiresAt) !== String(p.expiresMs)) out.push("its closing time isn't the proposal's");
  const a = (p && p.action) || {};
  if (!payeeOf(a)) out.push("it pays an account this app can't name");
  else if (!toMatches(a)) out.push("its words for who is paid aren't the recipient it signs");
  if (!out.length && !same(eip712Digest(typed), ap.digest)) out.push("its terms aren't the ones the chain holds");
  return out;
}

// ---------------------------------------------------------------- a rule change's approval
// What a wallet without signing rules of its own signs to approve a stop,
// a recovery or a change to the shared wallet's rules (rule version 15;
// P61 N3.9 as amended, "Bearer approvals of the three pairs"): chain.js's
// Approve<X> (BEARER, bearerTyped) over the proposal's ID, the shared
// wallet, the pair, the action in full and when approvals close.
// PROPOSAL_APPROVE at opVersion 1 carries it, as it carries a payment's
// ApproveProposal, and the node gives its digest (`approve.digest`).
// The proposal's kind among chain.js's BEARER, by its pair: null for a
// payment, or a pair not approved here.
const bearerKind = (p) => {
  const k = kindOf(p);
  return k ? Object.keys(BEARER).find((n) => BEARER[n].pair[0] === k.spec.pair[0] && BEARER[n].pair[1] === k.spec.pair[1]) || null : null;
};
// The typed data: the action as the member approval carries it
// (memberapprove.js approveBody, which holds it to the record's
// actionHash), in the 6529 Network domain of this validator's network.
// null for a pair it doesn't take, or a read that doesn't hold together.
export function bearerTypedOf(id, p, networkId) {
  const kind = bearerKind(p);
  const body = kind ? approveBody(id, p, ACT.APPROVE) : null;
  if (!body) return null;
  return bearerTyped(kind, { networkId, proposalId: body.proposalId, account: body.account, action: body.action, expiresAt: body.expiresAt });
}
// That approval checked before the wallet sees it: the node's terms are
// for this network and this proposal, the action is the one the record
// holds, and the page's typed data has the digest the node gives. Returns
// the problems in words.
export function checkBearer(typed, id, p, networkId) {
  const out = [];
  const ap = (p && p.approve) || {};
  if (!networkId || !same(ap.networkId, networkId)) out.push("it is for another network");
  if (!same(ap.proposalId, id) || !same(ap.account, p && p.account)) out.push("it names another proposal");
  if (!typed) out.push("its action isn't the one the proposal holds");
  if (!out.length && !same(eip712Digest(typed), ap.digest)) out.push("its terms aren't the ones the chain holds");
  return out;
}

// ---------------------------------------------------------------- propose
// Propose a payment from the shared wallet: to whom, how much, and how
// long approvals stay open. The connected wallet's identity proposes it
// and pays the fee.
export function proposeScreen(S, A, acct, back) {
  const id = lc(acct.account);
  const cur = curOf(S);
  const P = acct.policy;
  if (!byProposal(P)) return [h("h1.h1", tr("Propose a payment")), h("p.lede", tr("This shared wallet pays by co-signing, so it takes no proposals. Send from it instead.")), h("div.btns.mt24", btn(tr`Send ${cur}`, { href: `/shared/${id}/send` }), btn(tr("Back"), { href: back, cls: "btn-quiet" }))];
  const most = Number((S.idv && S.idv.ops && S.idv.ops.maxProposalMs) || 30 * DAY_MS);
  const money = (P.rules || []).find((r) => r.class === "money");
  // the approvals and the wait must both finish before the proposal
  // closes: a window longer than the wait and a day to approve
  const waitMs = waitHoursOf(money && money.tree) * 3_600_000;
  const choices = [1, 3, 7, 14, 30].filter((d) => d * DAY_MS <= most && d * DAY_MS > waitMs + DAY_MS);
  if (!choices.length) return [h("h1.h1", tr("Propose a payment")), h("p.lede", tr`This shared wallet's payments wait ${waitText(waitMs)}, so no proposal can stay open long enough for the approvals and the wait. Change its spending rule to pay from it.`), h("div.btns.mt24", btn(tr("Back"), { href: back, cls: "btn-ghost" }))];
  return screen(S, A, {
    title: tr("Propose a payment"),
    lede: tr("The members approve it over the coming days. It pays once its rule is met, and not before."),
    back,
    form: (C) => {
      const { f } = C;
      const to = lc(String(f.to || "").trim());
      const asset = S.idv && S.idv.ops && S.idv.ops.currencyAsset;
      const bal = acct.balance && digits(String(acct.balance.available)) ? BigInt(acct.balance.available) : 0n;
      const parsed = String(f.amt || "").trim() ? parseAmount(f.amt) : null;
      const units = parsed && !parsed.problem ? parsed.units : null;
      // the closing time, fixed once per form so the draft keeps its terms
      if (!f.t0) f.t0 = Math.floor(nodeNow(S) / 60000) * 60000;
      const days = choices.includes(Number(f.days)) ? Number(f.days) : choices.includes(7) ? 7 : choices[choices.length - 1] || 1;
      const exp = f.t0 + days * DAY_MS;
      let tn = null, kind = null;
      if (to) {
        if (isAddress(to)) { kind = 2; if (!checksumOk(String(f.to).trim())) tn = "One letter's case is wrong. Check the address where you copied it."; else if (/^0x0{40}$/.test(to)) tn = "That's the zero address."; }
        else if (/^0x[0-9a-f]{64}$/.test(to)) { kind = 1; if (same(to, id)) tn = "That's this shared wallet."; }
        else tn = "An address is 0x and 40 letters or digits; a shared wallet's ID 0x and 64.";
      }
      const an = parsed && parsed.problem ? parsed.problem : units != null && units > bal ? `The shared wallet holds ${coins(S, bal.toString())}. A proposal can be made for more, but it can't pay until the wallet holds enough.` : null;
      const fields = h("div.card.sendcard",
        h("label.fld", h("span.fl", h("span.flname", "To")), h("span", { class: `inp addr${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "0x…", value: f.to || "", disabled: C.busy, "aria-label": "To", oninput: (e) => { f.to = e.target.value.replace(/\s+/g, ""); C.A.rerender(); } })),
          tn ? h("div.fnote.bad", icon("alert", "g"), h("span", tn)) : kind === 1 ? h("div.fnote.dim", icon("info", "g"), h("span", tr("A shared wallet's ID: the chain checks it when the payment is made."))) : null),
        h("label.fld", h("span.fl", h("span.flname", tr("Amount")), h("span", tr`It holds ${amount(bal.toString())}`)),
          h("span", { class: `inp${C.busy ? " locked" : ""}` }, h("input.v.big", { type: "text", inputmode: "decimal", autocomplete: "off", placeholder: "0", value: f.amt || "", disabled: C.busy, "aria-label": tr("Amount"), oninput: (e) => { f.amt = e.target.value; C.A.rerender(); } }), h("span.unit", cur)),
          an ? h("div.fnote.warn", icon("alert", "g"), h("span", an)) : null),
        h("div.fld", h("span.fl", h("span.flname", tr("Approvals stay open for"))),
          h("div.idchips", choices.map((d) => h("button", { type: "button", class: `idchip${d === days ? " on" : ""}`, "aria-pressed": d === days ? "true" : "false", disabled: C.busy, onclick: () => { f.days = d; C.A.rerender(); } }, d === 1 ? tr("1 day") : tr`${d} days`))),
          h("p.cap.m0", tr`Until ${whenHere(sec(exp))}. If its rule isn't met by then, it ends and pays nothing.`)),
        h("p.cap.m0", tr("A payment can't be undone once it's made.")));
      const ident = identityOfWallet(S, A, C.acct);
      const member = (P.members || []).some((m) => same(m.address, C.acct));
      const who = ident === undefined ? { ok: false, words: tr("Checking which identity this wallet is in…") }
        : ident === false ? { ok: false, words: tr("This wallet isn't in an identity. A proposal is made by a wallet of an identity, which pays its fee.") }
          : ident === "?" ? { ok: false, words: tr("This validator didn't say which identity this wallet is in. It asks again in a moment.") }
            : { ok: true, words: member ? tr("A member of this shared wallet. Its identity pays the fee.") : tr("Not a member of this shared wallet: the chain checks that its identity holds what the rule counts. Its identity pays the fee.") };
      const action = { assetId: lc(asset), amount: units != null ? units.toString() : null, recipientKind: kind, recipient: kind === 2 ? addressWord(to) : to, memo: ZERO32 };
      // the form the chain runs (GET ops): from rule version 15, opVersion
      // 2 with the payment's pair and no creators; before it, opVersion 1
      const v = createVersion(S.idv && S.idv.ops);
      const body = units && kind && asset ? (v === 2 ? { account: id, expiresAt: String(exp), opType: TRANSFER_OP, opVersion: 1, action, creatorIndices: [] } : { account: id, expiresAt: String(exp), opType: TRANSFER_OP, action }) : null;
      return {
        fields, ready: !!(body && !tn && units > 0n), kindWords: "a proposed payment",
        notes: [money ? `Before it pays, its rule needs ${proposalRuleWords(money.tree, P.members, nameOf(S))}.` : null,
          waitMs ? `It pays only when someone sends it after the wait and before the proposal closes. ${BOTH}` : null],
        who,
        spec: () => ({ op: "PROPOSAL_CREATE", ...(v === 2 ? { opVersion: 2 } : {}), principal: lc(ident.principalId), signer: C.acct, body, then: `/shared/${id}/proposals` }),
      };
    },
  });
}

// ---------------------------------------------------------------- the list
// A list row's words: a payment's amount and payee, from its action; a v2
// row the node gives no action for, its kind.
// A stop's row names what it stops, from its action, which the row
// carries (POLICY_CANCEL's kinds 1 and 2, the ones a proposal takes).
const STOP_ROW = { 1: () => "A stop of a change to its rules", 2: () => "A stop of a recovery" };
const rowWords = (S, p) => {
  if (isPayment(p)) return p.action ? `${coins(S, p.action.amount)} to ${toWords(p.action)}` : tr("A payment");
  if (p && p.pair && p.pair.kind === "changeRules") return changeRow(p, kindWords(p), nameOf(S));
  const stop = p && p.pair && p.pair.kind === "stopChange" && p.action && STOP_ROW[Number(p.action.kind)];
  return stop ? stop(p.action) : kindWords(p);
};
export function proposalsList(S, A, acct, back) {
  const id = lc(acct.account);
  const R = V(S);
  const rows = R.plist[id];
  // new rules by proposal, for any shared wallet (rule version 15,
  // ruleproposal.js)
  const changes = ruleChangesRun(S.idv && S.idv.ops);
  // payments only, until a stop or a recovery is among them (rule version
  // 15), or the wallet pays by co-signing and takes only new rules
  const others = (Array.isArray(rows) && rows.some((p) => !isPayment(p))) || (changes && !byProposal(acct.policy));
  const head = [h("h1.h1", tr("Proposals")), h("p.lede", tr`${others ? tr("Proposals of") : tr("Payments proposed from")} shared wallet ${short(id)}, open ones first, as this validator reads them.`)];
  const can = mayChange(S) && byProposal(acct.policy);
  const actions = h("div.btns.mt20", can ? btn(tr("Propose a payment"), { href: `/shared/${id}/propose`, icon: "out" }) : null,
    mayChange(S) && changes ? btn(tr("Propose new rules"), { href: `/shared/${id}/propose-rules`, cls: can ? "btn-ghost" : null }) : null, btn(tr("Back"), { href: back, cls: "btn-quiet" }));
  if (!byProposal(acct.policy) && !changes) return [...head, h("p", tr("This shared wallet pays by co-signing, so it takes no proposals.")), actions];
  if (rows === undefined) return [...head, R.plistErr === id ? h("p", tr("This validator couldn't read the proposals. It asks again in a moment.")) : h("p.loading", tr("Reading the proposals…")), actions];
  if (!rows || !rows.length) return [...head, h("p", tr("None yet. A proposal stays here until a while after it ends.")), actions];
  return [...head,
    h("ul.idwlist.mt16", rows.map((p) => h("li.idwrow",
      h("a", { href: `/proposal/${lc(p.proposalId)}` }, rowWords(S, p)),
      h("span.small.dim", ` ${p.takesApprovals ? STATUS.open : STATUS[p.status] || closedWords(p) || ""}. ${Number(p.memberApprovals)} ${Number(p.memberApprovals) === 1 ? "member" : "members"} approved${isV2(p) && Number(p.memberApprovals) > 0 ? " (its page says whose approval still counts)" : ""}; open until ${whenHere(sec(p.expiresMs))}.`)))),
    actions];
}

// ---------------------------------------------------------------- one proposal
// A new path drops what the last screen left: its form, its confirm and its
// background draft (whose fee a later step would read as its own).
const flowFor = (S, id) => {
  const F = flowOf(S);
  if (F.path !== S.path) {
    if (F.preT) clearTimeout(F.preT);
    Object.assign(F, { path: S.path, form: {}, msg: null, phase: "idle", confirm: null, frozen: null, pre: null, preT: null, fee: null });
  }
  F.prop = id;
  return F;
};
const busy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);
// The terms rows a confirm shows, from the proposal it froze: a
// payment's from its signed fields; a rule change's the proposal in words
// (`what`) and, for a recovery or new rules, those rules from its signed
// action.
const termRows = (S, id, p, what) => {
  if (!isPayment(p)) return [h("dt", tr("Proposal")), h("dd.mono", id), h("dt", tr("Shared wallet")), h("dd.mono", lc(p.account)), h("dt", tr("Proposed")), h("dd", `${String(what).charAt(0).toUpperCase()}${String(what).slice(1)}.`), ...policyRows(p)];
  const memo = memoOf(p.action);
  return [h("dt", tr("Proposal")), h("dd.mono", id), h("dt", tr("Shared wallet")), h("dd.mono", lc(p.account)), h("dt", tr("Pays")), h("dd", coins(S, p.action.amount)), h("dt", "To"), h("dd.mono", toWords(p.action)),
    memo ? [h("dt", tr("Memo")), h("dd.mono", memo)] : null];
};
// A recovery's or a rule change's new rules as rows, from its signed
// action (cosign.js newRules, signedPolicy): each member written out
// whole, each rule in words, and its recovery rule or that it has none.
// None for a stop, whose action is its kind alone.
function policyRows(p) {
  const N = p.action && p.action.body ? newRules({ effect: { kind: "recovery_start" }, typedData: { message: { body: p.action.body } } }, "shared", () => null) : null;
  if (!N) return [];
  return [N.members.map((m) => [h("dt", tr`Member ${m.n}`), h("dd.mono", m.address)]), N.rules.map(([k, v]) => [h("dt", k), h("dd", `${v.charAt(0).toUpperCase()}${v.slice(1)}.`)]), N.recovery ? [h("dt", tr("Recovery")), h("dd", N.recovery)] : null];
}

export function proposalPage(S, A, id) {
  const R = V(S);
  const p = R.props[id];
  if (p === undefined) return [h("h1.h1", tr("Proposal")), R.propErr === id ? h("p", tr("This validator couldn't read the proposal. It asks again in a moment.")) : h("p.loading", tr("Reading the proposal…"))];
  if (p === null) return [h("h1.h1", tr("No such proposal here.")), h("p.lede", tr("This validator has no proposal with that ID. One that ended is cleared a while after.")), h("div.btns.mt24", btn(tr("Shared wallets"), { href: "/shared", cls: "btn-ghost" }))];
  // a stop or a recovery of the shared wallet: read, and approved by this
  // computer's member wallets with their own keys
  if (!isPayment(p) && ruleChangeShown(p)) return ruleChangePage(S, A, id, p);
  // rule version 15's other proposals: named, read on, not approved here yet
  if (!isPayment(p) || !p.action) {
    return [h("h1.h1", tr("Proposal")), h("p.lede", `${isPayment(p) ? tr("A payment") : kindWords(p)}, proposed for shared wallet ${short(p.account)}.`),
      h("div.card.idcard.mt16", h("dl.shfacts",
        h("div", h("dt", tr("Status")), h("dd", p.takesApprovals ? STATUS.open : STATUS[p.status] || closedWords(p) || tr("Closed"))),
        h("div", h("dt", p.takesApprovals ? tr("Approvals close") : tr("Approvals closed")), h("dd", whenHere(sec(p.expiresMs)))))),
      h("p.small.dim.mt16", isPayment(p) ? tr("This validator didn't say what it pays, so this page can't approve or send it.") : tr("This app can't show, approve or send this kind of proposal yet.")),
      h("div.btns.mt16", btn(tr("Back"), { href: `/shared/${lc(p.account)}/proposals`, cls: "btn-quiet" }))];
  }
  const acct = R.shared[lc(p.account)];
  const P = acct && acct.policy;
  const names = nameOf(S);
  const F = flowFor(S, id);
  // rule version 15: a member approves by its own signature, under its own
  // wallet's rules (memberapprove.js)
  const v3 = takesMemberApprovals(p);
  const kept = new Set(v3 ? keptMembers(S, p).map((x) => lc(x.m.address)) : []);
  const money = P && (P.rules || []).find((r) => r.class === "money");
  const closed = closedWords(p);
  const memo = memoOf(p.action);
  const facts = h("div.card.idcard.mt16", h("dl.shfacts",
    h("div", h("dt", tr("Pays")), h("dd", coins(S, p.action.amount))),
    h("div", h("dt", "To"), h("dd.mono", toWords(p.action))),
    memo ? h("div", h("dt", tr("Memo")), h("dd.mono", memo)) : null,
    h("div", h("dt", tr("From")), h("dd", h("a", { href: `/shared/${lc(p.account)}` }, tr`shared wallet ${short(p.account)}`))),
    h("div", h("dt", tr("Status")), h("dd", p.takesApprovals ? STATUS.open : STATUS[p.status] || tr("Closed"))),
    h("div", h("dt", p.takesApprovals ? tr("Approvals close") : tr("Approvals closed")), h("dd", whenHere(sec(p.expiresMs)))),
    h("div", h("dt", tr("Proposed")), h("dd", `${whenHere(sec(p.createdMs))}${p.creator && p.creator.member === false ? `, by identity ${short(p.creator.identity)}, not a member` : ""}`))));
  const members = memberRows(S, A, p, names, kept, v3);
  const weights = (p.weights || []).filter((w) => w.op && w.op.startsWith("tdh")).map((w) => {
    const n = w.needs || {};
    const need = n.min ? `${amount(String(w.sum), { dp: 0 })} of ${amount(String(n.min), { dp: 0 })} TDH` : n.bps != null ? `${w.count} approvers so far, ${Number(n.bps) / 100}% of all TDH needed` : n.k != null ? `${w.count} of ${n.k} approvers holding enough TDH` : `${w.count} approvers`;
    return h("p.small.m0", `${w.holds ? "Met" : tr("Not yet")}: ${need}.`);
  });
  const others = Number(p.approvals) - (p.members || []).filter((m) => m.approved).length;
  const approvals = h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Approvals"))),
    h("div.card.idcard",
      h("p.small.dim", tr("As this validator reads the chain. The chain counts each approval itself.")),
      money ? h("p.small", tr`Its rule needs ${proposalRuleWords(money.tree, P.members, names)}.`) : null,
      h("ul.idwlist", members),
      others > 0 ? h("p.small.dim.m0", tr`${others} other ${others === 1 ? "identity" : "identities"} approved too.`) : null,
      weights));
  const next = p.takesApprovals ? nextWords(p, delayOf(P)) : null;
  const head = [h("h1.h1", tr("Proposed payment")), h("p.lede", tr`${coins(S, p.action.amount)} from shared wallet ${short(p.account)} to ${toWords(p.action)}.`)];
  const kids = [...head, facts, closed ? h("div.card.mt16", h("p.statehead", icon("info", "g"), h("span", closed))) : null, approvals, next ? h("p.mt16", next) : null];
  if (!p.takesApprovals) return kids;
  if (!payable(p)) return [...kids, h("div.fnote.bad.mt16", icon("alert", "g"), h("span", payeeOf(p.action) ? tr("This validator's words for who is paid don't match the recipient the proposal signs, so it can't be approved or sent from here. Read it on another validator.") : tr("It pays an account this app can't name, so it can't be approved or sent from here.")))];
  if (!mayChange(S)) return [...kids, h("p.cap", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to approve or send."))];
  if (appTalks(S)) {
    const url = sessionLink(S, A, S.path);
    return [...kids, h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer" }, icon("globe", ""), h("span", tr("Approve in your browser")))), h("p.cap.mt12", tr("This opens the proposal in your default browser, signed in. Your wallet signs there."))];
  }
  // this computer's 6529 wallets that are members, each approving with its
  // own keys
  const own = v3 ? memberSection(S, A, id, p, `paying ${coins(S, p.action.amount)} to ${toWords(p.action)} from shared wallet ${short(p.account)}`, names) : null;
  discover(() => A.rerender());
  if (!F.wallet) return [...kids, own, h("section.section.idsec", h("h2.sechead", own ? tr("Approve or send with another wallet") : tr("Approve or send")), h("p.small", v3 ? tr("Connect the wallet you approve or send with, from a wallet app in your browser. A wallet with signing rules of its own approves with its own keys, on the computer that keeps them.") : tr("Connect the wallet you approve with, from a wallet app in your browser. A 6529 wallet with a passkey or a recovery code, or any wallet with signing rules of its own, can't approve proposals yet.")), chooseWallet(S, A, F, `/proposal/${id}`))];
  listen(S, A, F);
  return [...kids, own, actions(S, A, F, id, p, acct, v3 && kept.has(lc(F.account)))];
}
// A member whose wallet has signing rules of its own, and which this
// computer doesn't keep (rule version 15).
export const RULES_ELSEWHERE = "Its wallet has signing rules of its own: it approves with its own keys, on the computer that keeps them.";

// The members' rows: whose, whether each approved and whether that still
// counts, and how one with signing rules of its own approves.
function memberRows(S, A, p, names, kept, v3) {
  return (p.members || []).map((m) => {
    const tag = names(m.address) || (kept.has(lc(m.address)) ? tr`${short(m.address)} (on this computer)` : null);
    let note = null;
    if (!m.approved && p.takesApprovals && signsWithPasskey(S, A, m.address) === true) note = v3 ? (kept.has(lc(m.address)) ? null : RULES_ELSEWHERE) : tr("Its wallet has signing rules of its own, which can't approve proposals yet. For now members approve with a wallet app in their browser.");
    return h("li.idwrow", h("span.idwaddr", h("span.mono.full", m.address), h("span.mono.part", short(m.address))), tag ? h("span.tag.you", tag) : null,
      h("span", { class: `tag${m.approved && m.counts !== false ? " ok" : ""}` }, m.approved ? (m.counts === false ? tr("Approved, but it no longer counts") : tr("Approved")) : tr("Not yet")), note ? h("p.small.dim.m0", note) : null);
  });
}

// ---------------------------------------------------------------- a stop or a recovery
// A stop, a recovery or new rules of a shared wallet, proposed (rule
// version 15): what it does, from its signed action; who approved, and
// whether each approval still counts; this computer's member wallets
// approve it with their own keys (memberapprove.js), a stop's and a
// recovery's each a safety approval, and a member wallet without signing
// rules of its own from a wallet app in the browser (plainApprove); once
// its rule is met they send it, and the one that proposed it closes it
// while no other member has approved (proposalactions.js). A wallet from a
// wallet app sends and closes them the same way (proposalactions.js
// appSteps), in the same section as its approval.
// The stops it names: POLICY_CANCEL's kinds 1 and 2, the ones a proposal
// takes (P61 N3.9; chain-tx proposal_actions.rs Action::check). `waits`
// (memberapprove.js stopWaits): whether the change it stops waits now.
const STOP_WORDS = {
  1: { what: (p, waits) => `stopping ${waits ? "the waiting" : "a"} change to the signing rules of shared wallet ${short(p.account)}`, none: "No change to its signing rules is waiting now" },
  2: { what: (p, waits) => `stopping ${waits ? "the waiting" : "a"} recovery of shared wallet ${short(p.account)}`, none: "No recovery of it is waiting now" },
};
// Whether the page shows `p` as a stop, a recovery or new rules: a pair
// approved here other than a payment, its action read.
const ruleChangeShown = (p) => {
  const k = isV2(p) && kindOf(p);
  if (!k || isPayment(p) || !p.action) return false;
  return p.pair.kind === "stopChange" ? !!STOP_WORDS[Number(p.action.kind)] && lc(p.action.proposalId) === ZERO32 : !!signedPolicy(p.action.body);
};
// A recovery's new rules as its signed body sets them (cosign.js newRules,
// signedPolicy), never the node's reading of them: each member written out
// whole, each rule in words, and its recovery rule or that it has none.
// `label(address)`: a member's tag, or null.
function recoveryRules(p, label) {
  const N = newRules({ effect: { kind: "recovery_start" }, typedData: { message: { body: p.action.body } } }, "shared", label);
  if (!N) return null;
  const alone = aloneWords(N.policy, "shared");
  return h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("The new rules"))),
    h("div.card.idcard",
      alone ? h("div.fnote.warn", icon("alert", "g"), h("span", alone)) : null,
      h("ul.cosmembers", N.members.map((m) => h("li", h("span.cap", tr`Member ${m.n}`), h("span.mono.cosaddr", m.address), m.tags.length ? h("span.costags", m.tags.map((t) => h("span.tag", t))) : null))),
      h("dl.kv.words.rulekv", N.rules.map(([k, v]) => [h("dt", k), h("dd", `${v.charAt(0).toUpperCase()}${v.slice(1)}.`)]), N.recovery ? [h("dt", tr("Recovery")), h("dd", N.recovery)] : null)));
}
const NO_RULES = "This validator's reading of the proposal doesn't hold together, so its new rules aren't shown.";
function ruleChangePage(S, A, id, p) {
  const R = V(S);
  const acct = R.shared[lc(p.account)];
  const P = acct && acct.policy;
  const names = nameOf(S);
  const kept = new Set(keptMembers(S, p).map((x) => lc(x.m.address)));
  const stop = p.pair.kind === "stopChange";
  // new rules (ruleproposal.js): read and approved as a recovery's are,
  // by the shared wallet's rule for changing its rules
  const change = p.pair.kind === "changeRules";
  const kind = stop ? Number(p.action.kind) : 0;
  // a stop with nothing of its kind waiting would do nothing if sent: said
  // so, and never called a stop of a waiting change
  const waits = stop ? stopWaits(S, p) : undefined;
  const what = stop ? STOP_WORDS[kind].what(p, waits === true) : change ? changeWhat(p) : tr`the recovery of shared wallet ${short(p.account)}, which gives it the new rules above`;
  const head = [h("h1.h1", stop ? tr("Proposed stop") : change ? CHANGE_TITLE : tr("Proposed recovery")),
    h("p.lede", stop ? `${what[0].toUpperCase()}${what.slice(1)}.${waits === false ? ` ${STOP_WORDS[kind].none}, so sending this stop would do nothing.` : ""}` : change ? changeLede(p) : tr`A recovery of shared wallet ${short(p.account)}: once it is approved and sent, the recovery starts, and after its wait the shared wallet's signing rules are the new ones below.`)];
  // a sent one, in its own words: never "Paid"
  const closed = p.closedWhy === "carriedOut" ? doneWords(p) : closedWords(p);
  const facts = h("div.card.idcard.mt16", h("dl.shfacts",
    h("div", h("dt", "Of"), h("dd", h("a", { href: `/shared/${lc(p.account)}` }, tr`shared wallet ${short(p.account)}`))),
    h("div", h("dt", tr("Status")), h("dd", p.takesApprovals ? STATUS.open : p.status === "carriedOut" ? tr("Sent") : STATUS[p.status] || tr("Closed"))),
    h("div", h("dt", p.takesApprovals ? tr("Approvals close") : tr("Approvals closed")), h("dd", whenHere(sec(p.expiresMs)))),
    h("div", h("dt", tr("Proposed")), h("dd", `${whenHere(sec(p.createdMs))}${p.creator && p.creator.address ? `, by ${names(p.creator.address) || short(p.creator.address)}` : ""}`))));
  const label = (a) => (kept.has(lc(a)) ? "On this computer" : null);
  // new rules or a recovery whose read doesn't hold together (memberapprove.js
  // approveBody: its body isn't the record's actionHash, or the node's
  // approval terms name other ones) shows none of the rules it reads
  const holds = stop || approveBody(id, p, ACT.APPROVE);
  const rules = stop ? null : !holds ? h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("The new rules"))), h("div.card.idcard", h("div.fnote.warn", icon("alert", "g"), h("span", NO_RULES)))) : change ? newRulesSection(p, P, label) : recoveryRules(p, label);
  // the shared wallet's own rule that counts these approvals: its rule for
  // changing its rules for a stop or new rules, for recovering it for a
  // recovery
  const rule = P && (P.rules || []).find((r) => r.class === (stop || change ? "policy" : "recovery"));
  const approvals = h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Approvals"))),
    h("div.card.idcard",
      h("p.small.dim", tr("As this validator reads the chain. The chain counts each approval itself.")),
      rule ? h("p.small", tr`Its rule needs ${proposalRuleWords(rule.tree, P.members, names)}.`) : null,
      h("ul.idwlist", memberRows(S, A, p, names, kept, true))));
  const next = !p.takesApprovals ? null : p.execute === "carriesOut" ? "Its rule is met: it takes effect once someone sends it." : "Its rule isn't met yet.";
  const back = h("div.btns.mt16", btn(tr("Back"), { href: `/shared/${lc(p.account)}/proposals`, cls: "btn-quiet" }));
  const kids = [...head, facts, closed ? h("div.card.mt16", h("p.statehead", icon("info", "g"), h("span", closed))) : null, rules, approvals, next ? h("p.mt16", next) : null];
  if (!p.takesApprovals) return [...kids, back];
  if (!mayChange(S)) return [...kids, h("p.cap", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to approve.")), back];
  if (appTalks(S)) {
    const url = sessionLink(S, A, S.path);
    return [...kids, h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer" }, icon("globe", ""), h("span", tr("Approve in your browser")))), h("p.cap.mt12", tr("This opens the proposal in your default browser, signed in. Your wallet's keys approve there."))];
  }
  // once its rule is met, this computer's wallets send it, or one from a
  // wallet app in the browser; the wallet that proposed it closes it while
  // no other member has approved. A wallet app's wallet has one section:
  // plainApprove connects it and shows it, and its send and close follow
  // there; where plainApprove draws nothing (no approval terms from the
  // node), the send and close connect the wallet themselves.
  const plain = plainApprove(S, A, id, p, what);
  return [...kids, sendSection(S, A, id, p), memberSection(S, A, id, p, what, names), closeSection(S, A, id, p), plain, appSteps(S, A, id, p, { connect: !plain }), back];
}

// A rule change's section for a wallet from a wallet app in the browser (a
// stop, a recovery or a change to the shared wallet's rules, rule version
// 15): a member wallet without signing rules of its own approves it by its
// signed approval of exactly the proposed action, carried by
// PROPOSAL_APPROVE at opVersion 1 (approve), its identity paying the fee.
// `what`: the proposal in words, from its signed action ("stopping the
// waiting recovery of shared wallet 0x5e5e…5e5e"). null where the page
// only shows: a proposal that takes no approvals, a page opened without
// the validator's one-time link, or one in the app, which opens it in the
// browser; the page says why. It is the page's one section for a wallet
// app: it connects the wallet and shows it, and the page's send and close
// for that wallet (proposalactions.js appSteps, `connect: false`) follow
// in it, so its heading and its connect words name all three.
export const PLAIN_CONNECT = "Connect the member wallet you approve with, from a wallet app in your browser. A wallet with signing rules of its own approves with its own keys, on the computer that keeps them.";
const PLAIN_HEAD = "With a wallet app in your browser";
// The connected wallet's other steps here: the send, while the chain takes
// PROPOSAL_EXECUTE at opVersion 3, and the close.
const plainAlso = (S) => (sendsRuleChanges(S)
  ? "Once its rule is met, any wallet can send it here. The wallet that proposed it can close it while no other member has approved it."
  : "The wallet that proposed it can close it here while no other member has approved it.");
export function plainApprove(S, A, id, p, what) {
  if (!p || isPayment(p) || !takesMemberApprovals(p) || !kindOf(p) || !p.takesApprovals || !mayChange(S) || appTalks(S)) return null;
  const F = flowFor(S, id);
  const kept = new Set(keptMembers(S, p).map((x) => lc(x.m.address)));
  const head = h("div.idsechead", h("h2.sechead", PLAIN_HEAD));
  discover(() => A.rerender());
  if (!F.wallet) return h("section.section.idsec", head, h("p.small", `${PLAIN_CONNECT} ${plainAlso(S)}`), chooseWallet(S, A, F, `/proposal/${id}`));
  listen(S, A, F);
  return actions(S, A, F, id, p, null, kept.has(lc(F.account)), what, head);
}

// A confirm: the terms frozen when Approve or Send is pressed, so the
// page's own refresh can't change what the holder reads.
const freeze = (F, A, kind, id, p) => { F.confirm = kind; F.msg = null; F.fee = null; F.frozen = { kind, id, terms: termsOf(p), p: JSON.parse(JSON.stringify(p)) }; A.rerender(); };
const unfreeze = (F, A) => { F.confirm = null; F.msg = null; F.frozen = null; A.rerender(); };
const CHANGED = "The proposal changed while you were confirming, so nothing was signed. Check it again, then confirm.";
// The confirm's fee limit: a draft of the step itself (Approve's with the
// stand-in approval, which is the same size), checked whole against the
// page's template, its maxFee the limit the signature holds. Drafted once
// per confirm; nothing is signed or kept by the node.
// The step, its terms, the wallet and the identity that pays: another of
// any of them is another draft.
const feeKey = (F, id, principal) => `${F.confirm}:${id}:${F.frozen && F.frozen.terms}:${lc(F.account)}:${principal}`;
// The fee limit this confirm shows, or null while it shows none.
const shownFee = (F, id, principal) => (F.fee && F.fee.key === feeKey(F, id, principal) && F.fee.state === "ok" ? F.fee.maxFee : null);
// A draft's fee limit, when it is the one its signature would hold.
const draftFee = (d) => (d && d.fee && digits(String(d.fee.maxFee)) ? String(d.fee.maxFee) : null);
function feeLine(S, A, F, id, principal) {
  const key = feeKey(F, id, principal);
  if (!F.fee || F.fee.key !== key) {
    F.fee = { key, state: "wait" };
    const body = F.confirm === "approve" ? { proposalId: lc(id), approvals: [STAND_IN] } : { proposalId: lc(id), repReads: [] };
    // a withdrawal's draft is its own, from the terms the confirm froze
    // (held until rule version 17: no confirm is a withdrawal yet)
    const spec = F.confirm === "withdraw" ? withdrawSpec(F.frozen.p, id, principal, F.account) : { op: F.confirm === "approve" ? "PROPOSAL_APPROVE" : "PROPOSAL_EXECUTE", principal, signer: lc(F.account), body };
    const set = (fee) => { if (F.fee && F.fee.key === key) { F.fee = fee; A.rerender(); } };
    if (!spec) F.fee = { key, state: "fail" };
    else postJson(`${ID_API}/draft`, draftReq(spec)).then((r) => {
      const d = r && r.data;
      const fee = draftFee(d);
      const bad = fee === null || checkRulesDraft(d, spec, { networkId: S.chain && S.chain.network_id, mainnet: !!(S.session && S.session.network === "mainnet"), now: nodeNow(S), maxFee: fee }).length;
      set(bad ? { key, state: "fail" } : { key, state: "ok", maxFee: fee });
    }).catch(() => set({ key, state: "fail" }));
  }
  if (F.fee.state === "ok") return tr`up to ${feeAmount(F.fee.maxFee, true)} ${curOf(S)}, from your identity`;
  // nothing is signed before its fee shows: approve() and signFirst stop,
  // and the confirm asks again
  if (F.fee.state === "fail") return tr`this validator couldn't work it out yet; it asks again when you ${F.confirm === "approve" ? "approve" : "send"}`;
  return "working it out…";
}

// What the connected wallet may do with the proposal, and the confirm step
// that says exactly what it approves or sends. A rule change's (`what`, its
// words; `head`, its section's heading) is approved by members only, and
// not sent here.
function actions(S, A, F, id, p, acct, keptHere = false, what = null, head = null) {
  const name = (F.wallet && F.wallet.info.name) || "your wallet";
  const me = lc(F.account);
  const mine = (p.members || []).find((m) => same(m.address, me));
  const ident = identityOfWallet(S, A, me);
  const pay = isPayment(p);
  const canSend = pay && (p.execute === "carriesOut" || p.execute === "startsWait");
  const say = (t) => h("p.small.m0", t);
  let state;
  if (ident === undefined) state = say(tr("Checking which identity this wallet is in…"));
  // a payment is approved and sent here by a wallet of an identity; for a
  // rule change that holds for approving only: a wallet in no identity can
  // send it and close it below (appSteps), paying from its own balance
  else if (ident === false) state = say(pay ? tr`${short(me)} isn't in an identity. Approving and sending are done by a wallet of an identity, which pays the fee. Switch in ${name} to one that is.` : tr`${short(me)} isn't in an identity. Approving is done by a wallet of an identity, which pays the fee.${mine ? ` To approve, switch in ${name} to one that is.` : ""}`);
  else if (ident === "?") state = say(tr("This validator didn't say which identity this wallet is in. It asks again in a moment."));
  const wallet = h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", name.slice(0, 1)), name), h("div.waddr", short(me)),
    !mine ? h("div.wline", icon("info", "g"), h("span", pay ? tr("Not a member of this shared wallet. Its approval counts only for what the rule counts of its identity.") : tr("Not a member of this shared wallet, so it can't approve this."))) : mine.approved ? h("div.wline", icon("checkc", "g"), h("span", mine.counts === false ? tr("This validator reads this wallet as having approved it, but that approval no longer counts.") : tr("This validator reads this wallet as having approved it."))) : h("div.wline", icon("checkc", "g"), h("span", tr("A member that hasn't approved yet."))),
    h("div.btns.mt12", btn(tr("Connect another"), { cls: "btn-sm btn-quiet", on: () => connectWallet(S, A, F, F.wallet) })));
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg))) : null;
  // a rule change's send and close for this wallet follow this section
  // (appSteps); where it can take neither, this section says why
  const neither = !pay && p.creator && !same(p.creator.address, me) && !(p.execute === "carriesOut" && sendsRuleChanges(S))
    ? h("p.small.mt12", tr`This wallet didn't propose this, so it can't close it.${sendsRuleChanges(S) ? tr(" Once its rule is met, any wallet can send it.") : ""}`) : null;
  if (busy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("section.section.idsec", head, wallet, h("div.card.tight.row.waitcard.mt16", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words),
      h("p.small.dim.m0", tr("Check what your wallet shows before you sign.")),
      F.phase === "signing" && F.number != null ? h("p.small.m0", tr`Its transaction should take number ${F.number}.`) : null)));
  }
  if (state) return h("section.section.idsec", head, wallet, h("div.mt12", state), msg, neither);
  const principal = lc(ident.principalId);
  const fz = F.frozen && F.frozen.id === id ? F.frozen : null;
  if (F.confirm && fz && fz.kind === F.confirm) {
    const q = fz.p;
    const changed = termsOf(p) !== fz.terms;
    const cancel = btn(tr("Cancel"), { cls: "btn-quiet", on: () => unfreeze(F, A) });
    const words = F.confirm === "approve"
      ? tr`${name} asks twice: first to sign your approval of these terms, then the transaction that records it, whose fee your identity pays. Your approval goes to this validator to build that transaction: once you sign it, anyone holding it can record it until approvals close, so sign it only if you mean to approve.`
      : q.execute === "startsWait"
        ? tr("This validator reads the proposal's rule as met but for its wait: sending it starts the wait, and once the wait is over, send it again to pay. You sign only the proposal's ID, and your identity pays this transaction's fee.")
        : tr`This validator reads the proposal as paying ${coins(S, q.action.amount)} from shared wallet ${short(q.account)} to ${toWords(q.action)}. You sign only the proposal's ID: the chain pays exactly the terms its members approved, whatever this page shows, and it can't be undone. Your identity pays this transaction's fee; the payment comes from the shared wallet.`;
    const go = F.confirm === "approve" ? () => approve(S, A, F, id, principal) : () => send(S, A, F, id, principal);
    return h("section.section.idsec", head, wallet,
      h("div.card.you.mt16", h("h3", F.confirm === "approve" ? tr("You approve") : q.execute === "startsWait" ? tr("You start the wait") : tr("You send the payment")),
        h("dl.rec", termRows(S, id, q, what), F.confirm === "approve" ? [h("dt", tr("Approvals close")), h("dd", whenHere(sec(q.expiresMs)))] : null,
          h("dt", tr("Fee")), h("dd", feeLine(S, A, F, id, principal))),
        h("p.small", words)),
      changed ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", CHANGED))) : msg,
      h("div.signrow", h("div.btns", changed ? null : btn(F.confirm === "approve" ? tr`Approve with ${name}` : tr`Sign with ${name}`, { on: go }), cancel)));
  }
  // Approve only once the chain says this wallet has no signing rules of
  // its own (signsWithPasskey: false); a pending or failed read keeps it off
  const pk = signsWithPasskey(S, A, me);
  const approved = !!(mine && mine.approved);
  // a rule change counts its members' approvals only
  const canApprove = !approved && pk === false && (pay || !!mine);
  // its approval isn't taken back here until rule version 17
  const pkNote = approved ? null
    : pk === true ? (takesMemberApprovals(p) ? `This wallet has signing rules of its own, so it approves with its own keys, ${keptHere ? "above" : "on the computer that keeps them"}.` : `${OWN_RULES} Members and other holders approve the same way.`)
      : pk === undefined ? "Checking whether this wallet has signing rules of its own…"
        : pk === "?" ? "This validator didn't say whether this wallet has signing rules of its own, so Approve stays off. It asks again in a moment." : null;
  return h("section.section.idsec", head, wallet, msg,
    pkNote ? h(pk === true ? "div.fnote.warn.mt12" : "div.fnote.dim.mt12", icon(pk === true ? "alert" : "info", "g"), h("span", pkNote)) : null,
    h("div.btns.mt16",
      canApprove ? btn(tr("Approve"), { on: () => freeze(F, A, "approve", id, p) }) : null,
      canSend ? btn(p.execute === "startsWait" ? tr("Start the wait") : tr("Send the payment"), { cls: canApprove ? "btn-ghost" : "", on: () => freeze(F, A, "send", id, p) }) : null),
    neither);
}

// What stands once the approval is signed and a later step stops: it went
// to this validator, and it is a bearer authorization until approvals close.
export const AFTER_APPROVAL = "The transaction wasn't sent, but your signed approval went to this validator to build it: anyone holding it can still record it until approvals close.";
// The same, after the chain refused the transaction that carried it.
export const AFTER_REFUSAL = "The chain didn't take the transaction, but your signed approval went to this validator to build it: anyone holding it can still record it until approvals close.";
// A stand-in approval for the checks before the real one is signed: 65
// zero bytes, which recover no wallet.
const STAND_IN = "0x" + "00".repeat(65);
// Every check that could refuse the approval, run before the wallet signs
// it: a draft of PROPOSAL_APPROVE with the stand-in, checked whole against
// the page's template, and the node's reading of it: the proposal open and
// no refusal but the stand-in's own. Returns the problem in words, or null,
// the draft's fee limit, which the real one's is (the same size), and its
// header, the namespace and number the real one would take.
export async function preApprove(S, F, id, principal) {
  const spec = { op: "PROPOSAL_APPROVE", principal, signer: lc(F.account), body: { proposalId: lc(id), approvals: [STAND_IN] } };
  const no = (stop) => ({ stop, maxFee: null, header: null });
  let d;
  try { d = (await postJson(`${ID_API}/draft`, draftReq(spec))).data; } catch (e) { return no(draftWords(e)); }
  const maxFee = draftFee(d);
  const problems = checkRulesDraft(d, spec, { networkId: S.chain && S.chain.network_id, mainnet: !!(S.session && S.session.network === "mainnet"), now: nodeNow(S), maxFee });
  if (problems.length) return no(tr`This validator prepared a different change from the one you asked for: ${problems[0]}.`);
  if (maxFee === null) return no(tr("This validator's draft gave no fee limit."));
  let desc;
  try { desc = (await postJson(DESCRIBE, { unsigned: d.unsigned, signatures: [] })).data; } catch (e) { return no(readError(e)); }
  const e = desc && desc.effect;
  if (!e || e.kind !== "proposal_approve") return no(tr("This validator couldn't read the approval's transaction."));
  if (e.closedWhy) return no(closedWords({ closedWhy: e.closedWhy }) || tr("It takes no approvals now."));
  const first = (e.approvers || [])[0] || {};
  const standIn = e.fails && e.fails.name === "PROPOSAL_APPROVAL_INVALID" && first.address == null;
  if (e.fails && !standIn) return no(failWords(e.fails, e.kind));
  if (desc.admission) return no(tr("The chain's rules would refuse this transaction as it stands."));
  return { stop: null, maxFee, header: d.typedData.message.header };
}

// Approve: every refusing check first (the terms unchanged since the
// confirm, the node's cap, the chain's word that the wallet has no rules
// of its own, the page's typed data against the node's digest, and the
// stand-in draft, whose fee limit is at most the one the confirm shows,
// so the confirm must show one first);
// then the wallet signs the page's own typed data, and PROPOSAL_APPROVE
// carrying it is drafted, checked and signed through rules.js's
// signFirst, whose words after a stop say the approval went out.
async function approve(S, A, F, id, principal) {
  const name = (F.wallet && F.wallet.info.name) || "your wallet";
  const req = ++F.req;
  const net = S.chain && S.chain.network_id;
  const p = V(S).props[id];
  const stop = (words) => { Object.assign(F, { phase: "idle", msg: words, number: null }); A.rerender(); };
  if (!F.frozen || F.frozen.id !== id || termsOf(p) !== F.frozen.terms) return stop(CHANGED);
  // one change at a time in the approver identity's namespace (pending.js),
  // before the approval itself is signed
  const wait = changeWait(S, { principal, signer: F.account }, false, () => A.rerender());
  if (wait) return stop(wait);
  const pay = isPayment(p);
  if (pay && !payable(p)) return stop(tr("It pays an account this app can't name, so nothing was approved."));
  // a rule change: only a member's approval counts
  if (!pay && !(p.members || []).some((m) => same(m.address, F.account))) return stop(NOT_MEMBER);
  if (approvalsCap(S) < 1) return stop(tr("This validator didn't say how many approvals a transaction takes, so nothing was approved. Try again once this validator is updated."));
  const pk = signsWithPasskey(S, A, F.account);
  if (pk === true) return stop(OWN_RULES);
  if (pk !== false) return stop(tr("This validator didn't say whether this wallet has signing rules of its own, so nothing was approved. Try again in a moment."));
  const typed = pay ? approveTyped(id, p, net) : bearerTypedOf(id, p, net);
  const problems = pay ? checkApprove(typed, id, p, net) : checkBearer(typed, id, p, net);
  if (problems.length) return stop(tr`This validator's reading of the proposal isn't what ${name} would approve, so it never reached ${name}: ${problems[0]}. Nothing was approved.`);
  Object.assign(F, { phase: "drafting", msg: null });
  A.rerender();
  const seen = shownFee(F, id, principal);
  const pre = await preApprove(S, F, id, principal);
  if (F.req !== req) return;
  if (pre.stop) return stop(tr`${pre.stop} So ${name} wasn't asked to sign anything, and nothing was approved.`);
  if (termsOf(V(S).props[id]) !== F.frozen.terms) return stop(CHANGED);
  // the confirm shows the fee first: nothing is signed before it does. A
  // fee limit above the one it shows stops here too, before the wallet
  // signs anything; the confirm then drafts its figure again
  if (seen === null) { F.fee = null; return stop(tr`${FEE_NOT_SHOWN} Nothing was approved.`); }
  if (BigInt(pre.maxFee) > BigInt(seen)) { F.fee = null; return stop(tr`${feesWentUp(pre.maxFee, curOf(S))} Nothing was approved.`); }
  // whether the transaction could take a number now, from the stand-in
  // draft's header: a request this browser keeps, or a change on its way,
  // that holds it stops here, before the wallet signs the approval. The
  // number is only shown: signFirst drafts the transaction and takes its
  // number, and its own hold, as for any change.
  // one change at a time again: one sent while the stand-in was checked
  const sentMeanwhile = changeWait(S, { principal, signer: F.account }, false, () => A.rerender());
  if (sentMeanwhile) return stop(sentMeanwhile);
  const at = await numberFor(S, { op: "PROPOSAL_APPROVE", principal, signer: lc(F.account) }, pre.header, 1, () => A.rerender());
  if (F.req !== req) return;
  if (!at || !at.nonces) return stop(tr`${(at && at.words) || "This validator couldn't say which number the approval's transaction takes."} Nothing was approved.`);
  Object.assign(F, { phase: "signing", msg: null, number: at.nonces[0] });
  A.rerender();
  let sig;
  try { sig = normalizeSig(await F.wallet.provider.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(typed)] })); } catch (e) {
    if (F.req !== req) return;
    return stop(e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was approved or sent.` : tr`${name} didn't sign. Nothing was approved or sent.`);
  }
  if (F.req !== req) return;
  if (!sig) return stop(tr`${name} gave a signature the chain can't use. Nothing was approved or sent.`);
  // asked again once it is signed, before the approval leaves this page: a
  // change sent here, or a number another flow took, while the wallet was
  // open keeps it here
  const sent = changeWait(S, { principal, signer: F.account }, false, () => A.rerender());
  if (sent) return stop(tr`${sent} Your signed approval was never sent, so nothing was approved.`);
  const still = await numberFor(S, { op: "PROPOSAL_APPROVE", principal, signer: lc(F.account) }, pre.header, 1, () => A.rerender());
  if (F.req !== req) return;
  if (!still || !still.nonces) return stop(tr`${(still && still.words) || "This validator couldn't say which number the approval's transaction takes."} Your signed approval was never sent, so nothing was approved.`);
  Object.assign(F, { phase: "idle", number: null });
  await signFirst(S, A, F, { op: "PROPOSAL_APPROVE", principal, signer: lc(F.account), body: { proposalId: lc(id), approvals: [sig] }, then: `/proposal/${lc(id)}`, check: pay ? approvalCounts : memberCounts, nothing: AFTER_APPROVAL, refused: AFTER_REFUSAL, shown: seen });
  // after a stop the confirm drafts its fee figure again
  if (F.msg) F.fee = null;
  else { F.confirm = null; F.frozen = null; }
}
// The node's reading of PROPOSAL_APPROVE before the transaction is signed:
// the approval recovers to the connected wallet, and that wallet has no
// signing rules of its own. Anything else stops it there.
export function approvalCounts(desc, account) {
  const e = desc && desc.effect;
  if (!e || e.kind !== "proposal_approve") return tr("This validator couldn't read the approval.");
  const a = (e.approvers || [])[0] || {};
  if (!a.address) return tr("The chain can't read that approval.");
  if (!same(a.address, account)) return tr`The approval was signed by ${short(a.address)}, not by the connected wallet.`;
  // one approval from a wallet with rules of its own fails the whole batch
  // (0x220C), so it is left out before anyone pays for it
  if (a.ownRules !== false) return OWN_RULES;
  return null;
}
export const OWN_RULES = "This wallet has signing rules of its own, so it can't approve proposals yet. Connect a wallet without rules of its own, such as one a wallet app in your browser holds alone.";
// A rule change's: as approvalCounts, and the wallet is a member of the
// shared wallet's rules, whose approvals alone it counts.
export const NOT_MEMBER = "This wallet isn't a member of the shared wallet, so its approval wouldn't count. Nothing was approved.";
export function memberCounts(desc, account) {
  const no = approvalCounts(desc, account);
  if (no) return no;
  return ((desc.effect.approvers || [])[0] || {}).member === true ? null : tr("This wallet isn't a member of the shared wallet, so its approval wouldn't count.");
}
// The most approvals one transaction carries, the chain's own figure
// (ops' maxApprovalsPerTx: 43 under the wallet rules, 44 without); 0 when
// this validator doesn't say. The page sends one approval a transaction;
// a batch never passes this.
export function approvalsCap(S) {
  const n = Number(S && S.idv && S.idv.ops && S.idv.ops.maxApprovalsPerTx);
  return Number.isInteger(n) && n > 0 ? n : 0;
}
// Send: PROPOSAL_EXECUTE, once the terms are those confirmed, drafted,
// checked and signed through signFirst.
async function send(S, A, F, id, principal) {
  // an approval's number, left by a press that was overtaken, isn't this one's
  F.number = null;
  if (!F.frozen || F.frozen.id !== id || termsOf(V(S).props[id]) !== F.frozen.terms) { Object.assign(F, { phase: "idle", msg: CHANGED }); return A.rerender(); }
  // one change at a time in the sender identity's namespace (pending.js)
  const wait = changeWait(S, { principal, signer: F.account }, false, () => A.rerender());
  if (wait) { Object.assign(F, { phase: "idle", msg: wait }); return A.rerender(); }
  await signFirst(S, A, F, { op: "PROPOSAL_EXECUTE", principal, signer: lc(F.account), body: { proposalId: lc(id), repReads: [] }, then: `/proposal/${lc(id)}`, shown: shownFee(F, id, principal) });
  // after a stop the confirm drafts its fee figure again
  if (F.msg) F.fee = null;
  else { F.confirm = null; F.frozen = null; }
}

// ---------------------------------------------------------------- withdraw
// Held until rule version 17: nothing on these pages offers a wallet with
// no signing rules of its own a withdrawal, so none of this is reached; it
// is kept for then, when the confirm that says what it does comes too.
// A member wallet's withdrawal of its approval:
// PROPOSAL_APPROVE at opVersion 3, act WITHDRAW, the proposal's terms and
// its action as an approval carries them (memberapprove.js approveBody,
// held to the record's actionHash), signed by the wallet's own Ethereum
// key as entry 0 for its identity, which pays the fee, on line 0. null
// when the read doesn't hold together.
function withdrawSpec(p, id, principal, account) {
  const body = approveBody(id, p, ACT.WITHDRAW);
  return body ? { op: "PROPOSAL_APPROVE", opVersion: 3, principal, signer: lc(account), body } : null;
}
// The node's reading of the withdrawal before the wallet signs it
// (memberapprove.js readingStop: the proposal closed, terms the record
// doesn't hold, no approval of this wallet to withdraw), without its own
// "so nothing was signed", which signFirst says for itself.
const withdrawStop = (desc) => { const no = readingStop(desc && desc.effect, ACT.WITHDRAW); return no ? no.replace(/, so nothing was signed\.$/, ".") : null; };
// Withdraw: once the terms are those confirmed and the chain says the
// wallet has no signing rules of its own, drafted, checked whole, read by
// the node and signed through signFirst, held to the fee the confirm
// showed.
async function withdraw(S, A, F, id, principal) {
  F.number = null;
  const p = V(S).props[id];
  const stop = (words) => { Object.assign(F, { phase: "idle", msg: words }); A.rerender(); };
  if (!F.frozen || F.frozen.id !== id || termsOf(p) !== F.frozen.terms) return stop(CHANGED);
  // one change at a time in the identity's namespace (pending.js)
  const wait = changeWait(S, { principal, signer: F.account }, false, () => A.rerender());
  if (wait) return stop(wait);
  const pk = signsWithPasskey(S, A, F.account);
  if (pk === true) return stop(tr("This wallet has signing rules of its own, so it withdraws its approval with its own keys, on the computer that keeps them. Nothing was signed."));
  if (pk !== false) return stop(tr("This validator didn't say whether this wallet has signing rules of its own, so nothing was signed. Try again in a moment."));
  const spec = withdrawSpec(p, id, principal, F.account);
  if (!spec) return stop(tr("This validator's reading of the proposal doesn't hold together, so nothing was signed."));
  await signFirst(S, A, F, { ...spec, then: `/proposal/${lc(id)}`, check: withdrawStop, shown: shownFee(F, id, principal) });
  // after a stop the confirm drafts its fee figure again
  if (F.msg) F.fee = null;
  else { F.confirm = null; F.frozen = null; }
}

// ---------------------------------------------------------------- records
// A proposal step's record lines (Transactions, the explorer and a signing
// request), from the node's decode of the operation (`proposal`,
// `account`, `action.amount`) or a draft's typed body (`proposalId`).
export function proposalRecordLines(kind, t, ctx = {}) {
  const b = (t && t.body) || {};
  const cur = ctx.cur || "$fake6529";
  const coin = (u) => `${amount(String(u), { dp: 18 }).replace(/\.?0+$/, "") || "0"} ${cur}`;
  const pid = b.proposal || b.proposalId;
  const k = lc(kind);
  // the payee from the signed body: a draft's (recipientKind, recipient), or
  // the node's decode of it (recipient_kind, recipient as account text)
  const payee = (a) => {
    if (!a) return null;
    if (a.recipientKind != null) return payeeOf(a) ? toWords(a) : null;
    const r = typeof a.recipient === "string" ? lc(a.recipient) : "";
    return /^0x[0-9a-f]{40}$/.test(r) ? r : /^0x[0-9a-f]{64}$/.test(r) ? `shared wallet ${short(r)}` : null;
  };
  if (k === "0x0108" && b.action && digits(String(b.action.amount))) {
    const to = payee(b.action);
    return [`Pays ${coin(b.action.amount)} from shared wallet ${short(String(b.account))}${to ? ` to ${to}` : ""} once it's approved.`, ...(pid ? [`Proposal ${short(pid)}.`] : [])];
  }
  if (k === "0x0109" && pid) return [`Approves proposal ${short(pid)}.`];
  if (k === "0x010c" && pid) return [`Sends proposal ${short(pid)}, once its rule is met.`];
  return [];
}
