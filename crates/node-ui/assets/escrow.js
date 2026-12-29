import { tr } from "./language.js";
// Escrow (rule version 11): money a wallet holds for set payees until a
// controller pays it out, a decision's result pays it, or it comes back.
// Each of its five transactions gets its own screen here, as identity.js's
// changes do: the node drafts it (POST /api/v1/chain/id/draft), this page
// checks the draft field by field against what the holder asked for
// (checkEscrowDraft) before any wallet sees it, shows the fee and what
// will happen, and only then lets the wallet sign. The page reads an
// escrow from the node (GET /api/v1/chain/id/escrows/{id}) and nothing
// from anywhere else.
//
// Money in escrow is paid out at once and is final: a payee that never
// signed anything gets it all the same, and it is never held for a claim.
// So every address field warns where the node says the address has never
// signed on the chain.

import { h, icon, btn, postJson, appTalks, lostAnswer, whenHere, short, nothingToDo } from "./lib.js";
import { discover, foundWallets, sessionLink, deviceLinks } from "./grant.js";
import { amount, feeAmount, parseAmount, isAddress, checksumOk, eip712Digest, addressWord, units, TX_HEADER, TX_TYPES, DOMAIN_TYPE, txTypeOf, MAINNET_NETWORK_ID, MAX_WINDOW_MS } from "./chain.js";
import { ID_API, normalizeSig, refusalWords } from "./identity.js";
import { layout, nodeNow } from "./send.js";
import { coverFor, coverFields, coverFee, coverRefused, coverLine, coverCheckLines, coverPayerProblem, coverSetAside, OTHER_PAYER } from "./sponsorfee.js";
import { escrowIdOf } from "./ids.js";
import { DONE, FINAL_SOON, rowAfterBlock, afterWords, memo } from "./txstate.js";

// ---------------------------------------------------------------- the routes
export const ESCROW_PATH = "/escrow";
export const NEW_PATH = "/escrow/new";
export const PRIZE_PATH = "/escrow/prize";
// Made when asked, not at load: identity.js, send.js and held.js import
// one another in a cycle, so their bindings may not be set while it loads.
const draftUrl = () => `${ID_API}/draft`;
const submitUrl = () => `${ID_API}/submit`;
const HEAD = "?at=head";
// An escrow's own page, and each action on it: /escrow/0x… and /escrow/0x…/fund.
const ACTION = /^\/escrow\/(0x[0-9a-fA-F]{64})(?:\/(fund|release|refund|cancel))?$/;
export const ACTIONS = ["fund", "release", "refund", "cancel"];
export function escrowRoute(p) {
  if (p === ESCROW_PATH || p === NEW_PATH || p === PRIZE_PATH) return { page: p };
  const m = ACTION.exec(String(p || ""));
  return m ? { id: m[1].toLowerCase(), action: m[2] || null } : null;
}
export const isEscrowPath = (p) => !!escrowRoute(p);
// The Transactions page's entries, each opening its screen.
export const hasEscrowScreen = (p) => p === ESCROW_PATH || p === NEW_PATH || p === PRIZE_PATH;

// ---------------------------------------------------------------- what the chain says
const ZERO32 = "0x" + "0".repeat(64);
const ZERO20 = "0x" + "0".repeat(40);
const DAY_MS = 86_400_000;
const lc = (a) => String(a == null ? "" : a).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const isId = (x) => /^0x[0-9a-f]{64}$/.test(lc(x));
const mono = (a) => h("span.mono", short(a));
export const MAX_PAYOUTS = 16;
// The entry's values (escrow::ENTRY): the longest an escrow may run, and
// the least a prize's deadline lies after its result time.
export const MAX_ESCROW_MS = 350 * DAY_MS;
export const SETTLE_MARGIN_MS = 7 * DAY_MS;
export const END_RETRIES = 7;
// Why a prize's fee is higher than a held payment's (P61 "Escrow": its
// create pays its ESCROW_END's runs up front, about 0.045 $fake6529 at its
// least maxWork and rule version 5's floor, against about 0.0037).
export const prizeFeeWords = (cur) => `A prize's fee is higher than a held payment's: it pays now for the chain's later work to pay the prize out. At today's lowest fees, it can be up to 0.045 ${cur}.`;

export const KIND = { HELD: 1, PRIZE: 2 };
export const CONTROLLER = { NONE: 0, IDENTITY: 1, ADDRESS: 2 };
// The words of a status, as the escrow read gives it.
export const STATUS_WORDS = { funding: "Being funded", active: "Funded", released: "Paid out", refunded: "Returned", cancelled: "Cancelled" };
const ENDED = new Set(["released", "refunded", "cancelled"]);

// The escrow operations (P61 "Escrow: rule version 11"): their EIP-712
// types are chain.js's TX_TYPES entries, the one table read against
// chain-tx's schema.rs.
export const OPS = Object.fromEntries(["ESCROW_CREATE", "ESCROW_FUND", "ESCROW_RELEASE", "ESCROW_REFUND", "ESCROW_CANCEL"].map((k) => [k, TX_TYPES[k]]));
// The draft check's words for each field (checkEscrowDraft `say`): "its
// <words> isn't the one you chose", never a field's name.
export const ESCROW_SAY = { template: "the kind of escrow", assetId: "the money it holds", target: "the total", initialAmount: "what goes in now",
  controllerKind: "who releases it", controller: "the controller", decisionId: "the decision", resultTime: "the result time", deadline: "the deadline",
  refundTo: "where it comes back to", payouts: "the payouts", escrowId: "the escrow", amount: "the amount" };
// The types of an operation, by the name a draft request gives it or by
// its code, at opVersion (1 when not given): chain.js's txTypeOf, or null
// for one the table doesn't hold.
export function typeOfOp(op, opVersion) {
  const code = typeof op === "number" ? op : typeof op === "string" && Object.prototype.hasOwnProperty.call(TX_TYPES, op) ? TX_TYPES[op].op : NaN;
  return txTypeOf(code, opVersion == null ? 1 : opVersion);
}
// What a sign screen says of an operation, or a version of it, the table
// doesn't hold: never drafted, so never signed.
export const NO_TYPE = "This page doesn't sign that kind of change.";
const OP_OF = { fund: "ESCROW_FUND", release: "ESCROW_RELEASE", refund: "ESCROW_REFUND", cancel: "ESCROW_CANCEL" };
export const VALID_MS = 3_600_000;

// ---------------------------------------------------------------- the bodies
// A held payment's or a prize's ESCROW_CREATE body, as the draft request
// sends it: 64-bit and larger numbers as decimal strings, a zero refund
// address for "back to the funder". Payees ascend (the chain refuses them
// out of order), places ascend.
export function createBody(o) {
  const prize = o.kind === KIND.PRIZE;
  const rows = (o.payouts || []).map((p) => ({ rank: prize ? Number(p.rank) : 0, payee: prize ? ZERO20 : lc(p.payee), amount: String(p.amount) }));
  rows.sort((a, b) => (prize ? a.rank - b.rank : a.payee < b.payee ? -1 : a.payee > b.payee ? 1 : 0));
  const target = rows.reduce((s, p) => s + BigInt(p.amount), 0n);
  return {
    template: prize ? KIND.PRIZE : KIND.HELD,
    assetId: lc(o.assetId),
    target: target.toString(),
    initialAmount: String(o.initial == null ? target : o.initial),
    controllerKind: prize ? CONTROLLER.NONE : o.controllerKind,
    controller: prize ? ZERO32 : o.controllerKind === CONTROLLER.ADDRESS ? addressWord(lc(o.controller)) : lc(o.controller),
    decisionId: prize ? lc(o.decisionId) : ZERO32,
    resultTime: prize ? String(o.resultTime) : "0",
    deadline: String(o.deadline),
    refundTo: o.refundTo ? lc(o.refundTo) : ZERO20,
    payouts: rows,
  };
}
export const idBody = (escrowId) => ({ escrowId: lc(escrowId) });
export const fundBody = (escrowId, amountUnits) => ({ escrowId: lc(escrowId), amount: String(amountUnits) });

// ---------------------------------------------------------------- the input, checked
// A held payment's form, checked field by field before any draft: the
// payees (1 to 16, each once, each amount above 0), what goes in now (at
// most the total), the controller (a wallet or an identity), the deadline
// in days (1 to 350) and the refund address (empty for the funder, never
// the funder itself). Returns { ok, problems: { field: words }, body }.
export function checkHeld(f, o) {
  const p = {};
  // each row by its place in the form, so its problem shows under it; empty rows skipped
  const rows = (f.payees || []).map((r, i) => [r, i]).filter(([r]) => String(r.payee || "").trim() || String(r.amount || "").trim());
  const payouts = [];
  if (!rows.length) p.payees = "Add at least one payee.";
  if (rows.length > MAX_PAYOUTS) p.payees = `At most ${MAX_PAYOUTS} payees.`;
  const seen = new Set();
  rows.forEach(([r, i]) => {
    const a = String(r.payee || "").trim();
    const why = addressWords(a);
    const amt = parseAmount(r.amount);
    if (why) p[`payee${i}`] = why;
    else if (seen.has(lc(a))) p[`payee${i}`] = "Each payee once.";
    if (amt.problem) p[`amount${i}`] = amt.problem;
    if (!why) seen.add(lc(a));
    if (!why && !amt.problem) payouts.push({ payee: lc(a), amount: amt.units });
  });
  const total = payouts.reduce((s, x) => s + x.amount, 0n);
  let initial = total;
  if (String(f.initial || "").trim()) {
    const v = parseAmount(f.initial);
    if (v.problem) p.initial = v.problem;
    else if (v.units > total) p.initial = "You can't put in more than the total.";
    else initial = v.units;
  }
  let controllerKind = CONTROLLER.ADDRESS, controller = lc(o.funder);
  if (f.controller === "other") {
    const c = String(f.controllerAddress || "").trim();
    if (isId(c)) { controllerKind = CONTROLLER.IDENTITY; controller = lc(c); } else {
      const why = addressWords(c);
      if (why) p.controller = isAddress(c) ? why : "Enter a wallet address, or an identity's 64-digit ID.";
      else controller = lc(c);
    }
  }
  const days = Number(String(f.days == null ? "" : f.days).trim());
  if (!Number.isInteger(days) || days < 1 || days * DAY_MS > MAX_ESCROW_MS) p.days = "Between 1 and 350 days.";
  const refund = String(f.refundTo || "").trim();
  if (refund) {
    const why = addressWords(refund);
    if (why) p.refundTo = why;
    else if (same(refund, o.funder)) p.refundTo = "The money already comes back to you. Leave this empty, or name another address.";
  }
  const ok = !Object.keys(p).length && payouts.length > 0;
  // from the form's anchor (timeAnchor), else now; kept inside the chain's
  // 350 days from a draft's start, which can be a few minutes before now
  const at = o.at != null ? o.at : o.now;
  const deadline = ok ? Math.min(at + days * DAY_MS, at + MAX_ESCROW_MS - 600_000) : null;
  return {
    ok, problems: p, total, initial, controllerKind, controller, deadline, payouts,
    body: ok ? createBody({ kind: KIND.HELD, assetId: o.assetId, payouts, initial, controllerKind, controller, deadline, refundTo: refund || null }) : null,
  };
}

// The result times of a decision, from its config (P61 1.16's series: the
// first, then each gap in turn, rolling or not, up to its end), from
// `from` on, at most `n`. Empty for a decision with no result times.
export function resultTimes(cfg, from, n = 8) {
  const first = Number(cfg && cfg.firstResult);
  if (!cfg || !Number.isFinite(first) || first <= 0) return [];
  const gaps = (cfg.gaps || []).map(Number).filter((g) => Number.isFinite(g) && g > 0);
  const end = Number(cfg.scheduleEnd) || 0;
  const out = [];
  let t = first;
  for (let j = 0; out.length < n && j < 100_000; j++) {
    if (end && t > end) break;
    if (t >= from) out.push(t);
    if (!gaps.length || (!cfg.rolling && j >= gaps.length)) break;
    t += gaps[j % gaps.length];
  }
  return out;
}

// What a decision says of a prize at time `d`: why it can't pay (null when
// it can), whether `d` is one of its result times, and whether the result
// before `d` still waits for its count.
export function prizeCheck(dec, d, now) {
  if (!dec) return { why: tr("That decision isn't on the chain.") };
  const cfg = dec.config || {};
  if (lc(dec.kind) === "approve" || Number(cfg.kind) === 2) return { why: tr("An approval vote has no result times, so a prize on it can never pay.") };
  const times = resultTimes(cfg, 0, 10_000);
  if (!times.length) return { why: tr("This decision has no result times, so a prize on it can never pay.") };
  if (!["published", "draft"].includes(lc(dec.status))) return { why: tr("This decision is closed, so no result of it is still to come.") };
  const scheduled = times.includes(Number(d));
  const next = Number(dec.nextResultTime) || 0;
  const behind = scheduled && next > 0 && next < Number(d) && next <= now;
  return { why: null, scheduled, behind };
}

// A prize's form: the decision and its result time, the places (1st to
// 16th, each once, each amount above 0), extra days past the least
// deadline, and the refund address.
export function checkPrize(f, o) {
  const p = {};
  const dec = String(f.decision || "").trim();
  if (!isId(dec)) p.decision = "Enter the decision's 64-digit ID.";
  const d = Number(f.resultTime);
  if (!p.decision && !(Number.isFinite(d) && d > o.now)) p.resultTime = "Choose a result time still to come.";
  const rows = (f.places || []).map((r, i) => [r, i]).filter(([r]) => String(r.amount || "").trim());
  const payouts = [];
  if (!rows.length) p.places = "Add at least one place.";
  const seen = new Set();
  rows.forEach(([r, i]) => {
    const rank = Number(r.rank);
    const amt = parseAmount(r.amount);
    if (!Number.isInteger(rank) || rank < 1 || rank > MAX_PAYOUTS) p[`rank${i}`] = "A place from 1st to 16th.";
    else if (seen.has(rank)) p[`rank${i}`] = "Each place once.";
    if (amt.problem) p[`amount${i}`] = amt.problem;
    seen.add(rank);
    if (!p[`rank${i}`] && !amt.problem) payouts.push({ rank, amount: amt.units });
  });
  const extra = Number(String(f.extraDays == null || f.extraDays === "" ? "0" : f.extraDays).trim());
  if (!Number.isInteger(extra) || extra < 0) p.extraDays = "Whole days, 0 or more.";
  const refund = String(f.refundTo || "").trim();
  if (refund) {
    const why = addressWords(refund);
    if (why) p.refundTo = why;
    else if (same(refund, o.funder)) p.refundTo = "The money already comes back to you. Leave this empty, or name another address.";
  }
  const deadline = Number.isFinite(d) && Number.isInteger(extra) ? d + SETTLE_MARGIN_MS + extra * DAY_MS : null;
  if (!p.extraDays && !p.resultTime && deadline !== null && deadline - o.now > MAX_ESCROW_MS - 600_000) p.extraDays = "The deadline can be at most 350 days from now.";
  const ok = !Object.keys(p).length && payouts.length > 0;
  const total = payouts.reduce((s, x) => s + x.amount, 0n);
  return {
    ok, problems: p, total, payouts, deadline,
    body: ok ? createBody({ kind: KIND.PRIZE, assetId: o.assetId, payouts, decisionId: dec, resultTime: d, deadline, refundTo: refund || null }) : null,
  };
}

// A form's own "now" for an end counted in days: the node's time when the
// days were set, to the minute below. The body, and the fee asked for it,
// then stay the same from one render to the next; a clock read on every
// render changed both, and the fee was never settled. Set again when the
// days change, and once it is half an hour old while the form is idle.
// At Sign it is checked again (anchorStale).
export const ANCHOR_MAX_AGE_MS = 1_800_000;
export function timeAnchor(f, key, now, idle = true) {
  const typed = String(f[key] == null ? "" : f[key]);
  const at = Number(f[`${key}At`]);
  if (!Number.isFinite(at) || f[`${key}For`] !== typed || (idle && now - at > ANCHOR_MAX_AGE_MS)) {
    f[`${key}At`] = Math.floor(now / 60_000) * 60_000;
    f[`${key}For`] = typed;
  }
  return f[`${key}At`];
}
// Whether a form's anchor (its { f, key }) is too old to sign on now.
export const anchorStale = (a, now) => !!a && now - Number(a.f[`${a.key}At`]) > ANCHOR_MAX_AGE_MS;

// An address in a field: none, or the words for its problem.
export function addressWords(a) {
  if (!a) return tr("Enter an address.");
  if (!isAddress(a)) return tr("An address is 0x and 40 letters or digits.");
  if (!checksumOk(a)) return tr("One letter's case is wrong. Check the address where you copied it.");
  if (/^0x0{40}$/.test(a)) return tr("That's the zero address. Nothing sent there can be spent.");
  return null;
}

// ---------------------------------------------------------------- who may do what
// The actions open on escrow `e` (as the escrow read gives it) for wallet
// `acct`, whose identity is `mine` (its ID or null), at the node's time
// `now`: { fund, release, refund, cancel }, each { ok, principal (sign as
// this identity, or null), why (when not ok) }.
export function actionsFor(e, acct, mine, now) {
  const no = (why) => ({ ok: false, principal: null, why });
  const yes = (principal = null) => ({ ok: true, principal, why: null });
  if (!e) return { fund: no(tr("This escrow isn't on the chain.")), release: no(""), refund: no(""), cancel: no("") };
  const ended = ENDED.has(e.status);
  const past = now >= Number(e.deadline);
  const funder = same(acct, e.funder);
  const ctl = e.controller || null;
  const asController = ctl && ctl.kind === "address" ? (same(acct, ctl.account) ? yes() : null)
    : ctl && ctl.kind === "identity" && mine && same(mine, ctl.account) ? yes(lc(mine)) : null;
  const prize = e.template === "prize";
  const state = e.result ? e.result.state : null;
  const endWords = `This escrow is ${lc(STATUS_WORDS[e.status] || e.status)}. Nothing more can happen to it.`;
  const fund = ended ? no(endWords) : !funder ? no(tr`Only ${short(e.funder)}, the wallet that set it up, can add to it.`)
    : past ? no(tr("The deadline has passed, so nothing more can go in.")) : e.status !== "funding" ? no(tr("It's fully funded.")) : yes();
  let release;
  if (ended) release = no(endWords);
  else if (e.status !== "active") release = no(tr`It isn't fully funded yet: ${amount(e.funded)} of ${amount(e.target)} is in.`);
  else if (prize) release = state === "decided" ? yes() : no(state === "not_decided" ? tr("Its result was skipped, so the prize goes back instead.") : tr("Its result isn't counted yet."));
  else if (!asController) release = no(ctl && ctl.kind === "identity" ? tr("Only a wallet of the identity that controls it can pay it out.") : tr`Only ${short(ctl ? ctl.account : "")} can pay it out.`);
  else if (past) release = no(tr("The deadline has passed. The money goes back instead."));
  else release = asController;
  let refund;
  if (ended) refund = no(endWords);
  else if (prize && (state === "not_decided" || state === "never")) refund = yes();
  else if (prize && e.status === "active") refund = no(state === "decided" ? tr("Its result is counted, so it pays the winners instead.") : tr("Its result can still pay, so it waits for the count."));
  else refund = past ? yes() : no(tr`It can't be sent back before ${whenHere(Math.floor(Number(e.deadline) / 1000))}.`);
  let cancel;
  if (ended) cancel = no(endWords);
  else if (past) cancel = no(tr("The deadline has passed. Send it back instead; anyone can."));
  else if (e.status === "funding") cancel = funder ? yes() : no(tr`While it's being funded, only ${short(e.funder)} can cancel.`);
  else if (prize) cancel = no(tr("Nobody can cancel a funded prize."));
  else cancel = asController || no(tr("Once a held payment is funded, only its controller can cancel it."));
  return { fund, release, refund, cancel };
}

// ---------------------------------------------------------------- refusals in words
// The chain's refusals of an escrow transaction, in the words the page
// shows (the escrow copy sheet); anything else, identity.js's words.
const WORDS = {
  ESCROW_TERMINAL: "This escrow has already ended. Nothing more can happen to it.",
  OVERBOOKED: "That's more than it still needs. A funded escrow takes no more.",
  ESCROW_NOT_FUNDED: "It isn't fully funded yet.",
  ESCROW_NOT_DUE: "It can't be sent back yet.",
  ESCROW_CONDITION_UNMET: "Its result isn't counted yet, or it was skipped. If it was skipped, send it back instead.",
  ESCROW_PAST_DEADLINE: "The deadline has passed. Send it back instead; anyone can.",
  ESCROW_ASSET_RETIRED: "This escrow holds money in a currency the chain no longer uses, so it can't be changed.",
  NOT_AUTHORIZED_FOR_OBJECT: "This wallet can't do that to this escrow.",
  EXPIRED_AT_EXECUTION: "The deadline passed before a block took it. Pick a later deadline.",
  TARGET_INACTIVE: "That identity isn't active, so it can't be the controller.",
  NOT_FOUND: "That isn't on the chain.",
  INSUFFICIENT_BALANCE: "This wallet doesn't hold that much after the fee.",
};
export function escrowRefusal(e) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(err ? String(err.message || "") : "");
  if (m && WORDS[m[1]]) return tr`${WORDS[m[1]]} Nothing was changed.`;
  return refusalWords(e);
}

// ---------------------------------------------------------------- the draft, checked
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => list[i] && list[i].name === n && list[i].type === t);
const strayFields = (obj, want) => !!obj && typeof obj === "object" && Object.keys(obj).some((k) => !want.some(([n]) => n === k));
function canon(type, v) {
  if (v === null || v === undefined) return null;
  if (/^u?int\d+$/.test(type)) {
    const t = typeof v === "number" && Number.isSafeInteger(v) ? String(v) : typeof v === "string" ? v : null;
    if (t === null || !/^\d+$/.test(t)) return null;
    return BigInt(t).toString();
  }
  return lc(v);
}
// The draft the node sent, checked against the body the holder asked for,
// before any wallet sees it, as identity.js's checkIdentityDraft does,
// with every list compared item by item (ESCROW_CREATE's payouts, a
// claim's transfers, a sponsor's beneficiaries). `o`: { op (its name or
// code), opVersion (1 when not given), body, principal, signer, networkId,
// txId, maxFee (the draft's own, required), now, validMs, mainnet }, and as
// signScreen gives them, each checked when given and refused when given as
// null: mostFee (the figure the screen showed), maxWork (the work its fee
// was asked for), ruleVersion (/chain's); and `say`, a field's words, for
// an operation of another module (held.js, sponsor.js). The operation's
// types are chain.js's one table's (typeOfOp: its primary type, body
// fields and `structs`, the structs its lists hold, field by field).
// Returns the problems; empty means it is exactly that.
export function checkEscrowDraft(typed, o) {
  const spec = typeOfOp(o.op, o.opVersion);
  if (!spec) return ["this page doesn't sign that kind of change"];
  const say = o.say || (Object.values(OPS).includes(spec) ? ESCROW_SAY : null);
  if (!typed || typeof typed !== "object") return ["it isn't EIP-712 typed data"];
  const p = [];
  const d = typed.domain || {};
  if (Object.keys(d).sort().join(",") !== "name,salt,version") p.push("its domain isn't name, version and salt");
  if (d.name !== "6529 Network" || d.version !== "1") p.push("its domain isn't the 6529 Network's");
  if (!o.networkId || !same(d.salt, o.networkId)) p.push("its domain is for another network");
  if (o.mainnet && !same(o.networkId, MAINNET_NETWORK_ID)) p.push("this validator names another network than the main one");
  if (typed.primaryType !== spec.primary) p.push(tr`it is a ${JSON.stringify(typed.primaryType)}, not a ${spec.primary}`);
  const t = typed.types || {};
  const bodyName = `${spec.primary}Body`;
  const structs = spec.structs || {};
  const listed = ["EIP712Domain", spec.primary, "TxHeader", bodyName, ...Object.keys(structs)];
  if (!sameFields(t.EIP712Domain, DOMAIN_TYPE)) p.push("its EIP712Domain type isn't the chain's");
  if (!sameFields(t[spec.primary], [["header", "TxHeader"], ["body", bodyName]])) p.push(tr`its ${spec.primary} type isn't the chain's`);
  if (!sameFields(t.TxHeader, TX_HEADER)) p.push("its TxHeader type isn't the chain's");
  if (!sameFields(t[bodyName], spec.body)) p.push(tr`its ${bodyName} type isn't the chain's`);
  for (const [sn, sf] of Object.entries(structs)) if (!sameFields(t[sn], sf)) p.push(tr`its ${sn} type isn't the chain's`);
  const extra = Object.keys(t).filter((k) => !listed.includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {}, hd = m.header || {}, b = m.body || {};
  if (strayFields(m, [["header"], ["body"]]) || strayFields(hd, TX_HEADER) || strayFields(b, spec.body)) p.push("it carries fields its types don't name");
  const want = o.body || {};
  for (const [n, ty] of spec.body) {
    const words = (say && Object.prototype.hasOwnProperty.call(say, n) && say[n]) || null;
    if (ty.endsWith("[]")) {
      // a list, item by item in order: a struct's fields each, or the value
      const base = ty.slice(0, -2), sf = structs[base];
      const got = Array.isArray(b[n]) ? b[n] : null, asked = Array.isArray(want[n]) ? want[n] : [];
      const same1 = (x, a) => (sf
        ? !!x && typeof x === "object" && !!a && !strayFields(x, sf) && sf.every(([k, kt]) => { const g = canon(kt, x[k]); return g !== null && g === canon(kt, a[k]); })
        : (() => { const g = canon(base, x); return g !== null && g === canon(base, a); })());
      const okList = !!got && got.length === asked.length && got.every((x, i) => same1(x, asked[i]));
      if (!okList) { p.push(words ? tr`${words} aren't the ones you chose` : tr`its ${n} aren't the ones you chose`); break; }
      continue;
    }
    const got = canon(ty, b[n]), asked = canon(ty, want[n]);
    if (got === null || got !== asked) { p.push(words ? tr`${words} isn't the one you chose` : tr`its ${n} isn't the one you chose`); break; }
  }
  if (!same(hd.principal, o.principal || ZERO32)) p.push(o.principal ? "it is for another identity" : "it is for an identity, not this wallet");
  if (Number(hd.keyType) !== 1 || !isAddress(o.signer) || !same(hd.keyId, addressWord(o.signer))) p.push("its signer isn't the connected wallet");
  if (!same(hd.authRef, ZERO32)) p.push("it names a grant");
  // the fee as the screen shows it: the signer's (mode 3), or the sponsorship's (o.fee, mode 1)
  const fee = o.fee || { mode: 3, ref: ZERO32 };
  if (Number(hd.feeMode) !== fee.mode || !same(hd.sponsorRef, fee.ref)) p.push(o.fee && o.fee.mode === 1 ? "its fee isn't paid by the sponsorship shown" : "its fee is paid by someone else");
  if (big(hd.ethRefNumber) !== 0n || !same(hd.ethRefHash, ZERO32)) p.push("it reads Ethereum");
  if (big(hd.tipPerRU) !== 0n) p.push("it adds a tip");
  // the fee limit: the draft's own answer, required, and never above the
  // figure the screen showed (mostFee, where the screen gives it)
  if (o.maxFee == null || big(String(o.maxFee)) === null || big(hd.maxFee) === null || big(hd.maxFee) !== big(String(o.maxFee))) p.push("its fee limit isn't the one shown");
  else if ("mostFee" in o && (o.mostFee == null || big(String(o.mostFee)) === null || big(hd.maxFee) > big(String(o.mostFee)))) p.push("its fee limit is higher than the page shows");
  // the work it may claim: no more than the fee shown was asked for (maxWork, where the screen gives it)
  if ("maxWork" in o && (o.maxWork == null || big(String(o.maxWork)) === null || big(hd.maxWork) === null || big(hd.maxWork) > big(String(o.maxWork)))) p.push(WORK_GREW);
  // the wallet's own sequence of changes, and the rules the chain runs now
  if (Number(hd.nonceLane) !== 0) p.push("it isn't numbered in this wallet's usual order");
  if ("ruleVersion" in o && (o.ruleVersion == null || Number(hd.ruleVersion) !== Number(o.ruleVersion))) p.push("it is for other rules than the chain's");
  if (big(hd.nonce) === null) p.push("its number isn't a whole number");
  const nb = big(hd.notBefore), ex = big(hd.expiresAt), now = BigInt(Math.floor(o.now));
  const asked = BigInt(o.validMs || VALID_MS);
  if (nb === null || ex === null || ex <= nb || ex > now + asked + 120_000n) p.push("it stays valid longer than asked");
  else if (ex < now + asked - 600_000n) p.push("it was made more than ten minutes ago");
  else if (nb > now + 60_000n) p.push("its start time isn't now");
  else if (ex - nb > MAX_WINDOW_MS) p.push("its window is longer than the chain allows");
  if ("txId" in o && !p.length) {
    const dg = eip712Digest(typed);
    if (!dg || typeof o.txId !== "string" || !same(dg, o.txId)) p.push("its ID isn't the digest your wallet signs");
  }
  return p;
}

const WORK_GREW = "it allows more work than the change needs";

// ---------------------------------------------------------------- the page's state
const flow = (S) => S.esc || (S.esc = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null });
export function resetEscrowFlow(S) { const F = S.esc; if (F) Object.assign(F, { phase: "idle", msg: null, form: {}, pre: null }); }
const isBusy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const mayChange = (S) => !(S.session && S.session.admin === false);

// Reads a form needs, asked once and kept a while.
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
// The answer's data, null for 404, "?" for anything else.
const dataOf = (r) => (r.status === 404 ? null : r.status === 200 && r.body ? r.body.data : "?");
const opsOf = (S, A) => asked(S, A, "ops", () => read(`${ID_API}/ops`).then(dataOf), 60000);
const escrowOf = (S, A, id) => asked(S, A, `e:${id}`, () => read(`${ID_API}/escrows/${id}${HEAD}`).then(dataOf), 10000);
const decisionOf = (S, A, id) => asked(S, A, `d:${id}`, () => read(`${ID_API}/decisions/${id}${HEAD}`).then(dataOf), 30000);
const identityIdOf = (S, A, a) => asked(S, A, `i:${lc(a)}`, () => read(`${ID_API}/identities/by-wallet/${lc(a)}${HEAD}`).then((r) => { const d = dataOf(r); return d && typeof d === "object" ? lc(d.principalId) : d; }), 60000);
const balanceOf = (S, A, a) => asked(S, A, `b:${lc(a)}`, () => read(`/api/v1/chain/account/${lc(a)}`).then((r) => (r.status === 404 ? "0" : r.status === 200 && r.body ? r.body.available || "?" : "?")), 15000);
// Whether an address has signed on the chain, as Send asks it
// (GET /api/v1/address/{a}: `signed`), else unknown.
const signedOf = (S, A, a) => asked(S, A, `s:${lc(a)}`, () => read(`/api/v1/address/${lc(a)}`).then((r) => (r.status === 200 && r.body && typeof r.body.signed === "boolean" ? r.body.signed : "?")), 60000);
// What the node says an identity is ("person" or "shared"), null when no
// identity has that ID.
const identityKindOf = (S, A, id) => asked(S, A, `k:${lc(id)}`, () => read(`${ID_API}/identities/${lc(id)}${HEAD}`).then((r) => { const d = dataOf(r); return d && typeof d === "object" ? (typeof d.kind === "string" ? d.kind : "?") : d; }), 60000);
// An identity named as a held payment's controller, by what the node says
// it is. A shared wallet has no way to sign for an escrow until a later
// rule gives it one, so the form refuses it. Null when it may control one.
export function controllerProblem(kind) {
  if (kind === undefined) return { wait: true, why: tr("Reading that identity…") };
  if (kind === null) return { why: tr("No identity on the chain has that ID.") };
  if (kind === "shared") return { why: tr("A shared wallet can't control an escrow yet. Name a wallet, or a person's identity.") };
  if (kind !== "person") return { why: tr("This validator didn't say what that ID is. Try again in a minute.") };
  return null;
}
// A screen's state as a path is drawn: each screen starts from its own
// empty form, and the wallet stays connected (escrow's pages, sponsor.js's).
export function enterScreen(S) {
  const F = flow(S);
  if (F.at !== S.path && !isBusy(F)) Object.assign(F, { at: S.path, form: {}, pre: null, msg: null, draft: null });
  return F;
}
// For another module's screens (sponsor.js): the reads and form parts.
export { asked as askOnce, read as readJson, dataOf, opsOf, identityKindOf, field, noteOf, textIn, isBusy, chooseWallet, otherWays, appWindow };
export const escrowOpen = (ops) => !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && o.name === "ESCROW_CREATE"));
export const prizeOpen = (ops) => escrowOpen(ops) && !(ops && ops.escrowPrize === false);

// ---------------------------------------------------------------- the screens
// Each screen's headline and the line under it.
export const KINDS = {
  [NEW_PATH]: { title: () => tr("Hold a payment."), lede: () => tr("Escrow holds your money until the controller releases it to the payees you name here. If it isn't released by the deadline, it comes back to you. The payees and amounts can't be changed later.") },
  [PRIZE_PATH]: { title: () => tr("Put up a prize."), lede: () => tr("Escrow holds your prize until the decision's result is counted. Then the chain pays the winners by place. Once it's fully funded, nobody can cancel it, not even you. If the result doesn't pay, it comes back to you.") },
  fund: { title: () => tr("Add to your escrow."), lede: () => tr("Only the wallet that set it up can add to it. Once the total is in, the escrow is funded.") },
  release: { title: ({ e }) => (e && e.template === "prize" ? tr("Pay the winners.") : tr("Release the payment.")), lede: ({ e }) => (e && e.template === "prize" ? tr("The result is counted. Anyone can send this, and it pays each winner's primary wallet.") : tr("This pays every payee the amount set when the escrow was made. It can't be undone.")) },
  refund: { title: () => tr("Send the money back."), lede: ({ e }) => tr`Anyone can send this once the escrow can't pay out. All of it goes to ${e ? short(e.refundTo) : "its refund address"}.` },
  cancel: { title: () => tr("Cancel this escrow."), lede: ({ e }) => tr`Everything in it goes back to ${e ? short(e.refundTo) : "its refund address"}. It can't be undone.` },
};

export function escrowPage(S, A) {
  const r = escrowRoute(S.path) || { page: ESCROW_PATH };
  // each screen starts from its own empty form; the wallet stays connected
  enterScreen(S);
  const main = (kids) => ({ top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "transactions", title: tr("Escrow") });
  const ops = opsOf(S, A);
  if (ops === null || ops === "?" || (ops && !escrowOpen(ops))) {
    return main(layout(".idflow", [h("h1.h1", tr("Escrow.")), h("p.lede", ops === "?" ? tr("This validator didn't answer. Try again in a minute.") : tr("The chain doesn't run escrow yet, so nothing can be signed here."))], [h("div.btns", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }))], []));
  }
  if (r.page === ESCROW_PATH) return main(findView(S, A));
  if (r.page === NEW_PATH || r.page === PRIZE_PATH) return main(flowView(S, A, r.page, null));
  const e = escrowOf(S, A, r.id);
  if (!r.action) return main(escrowView(S, A, r.id, e));
  return main(flowView(S, A, r.action, { id: r.id, e }));
}

// ---------------------------------------------------------------- a wallet's escrows
// GET /v1/escrows/for/{address} (the node's index): the escrows a wallet,
// or the identity it belongs to, is a party to, newest first, each with
// the wallet's roles in it. Its data checked: { list, complete, next };
// "?" for anything this page can't read.
const ROLES = ["funder", "controller", "payee", "refund"];
const ROLE_WORDS = { funder: "you put money in", controller: "you release it", payee: "it pays you", refund: "it comes back to you" };
export function escrowsOf(body) {
  const d = body && typeof body === "object" ? body.data : null;
  if (!d || typeof d !== "object" || !Array.isArray(d.escrows)) return "?";
  const list = d.escrows.map((e) => (e && isId(String(e.escrowId)) && Array.isArray(e.roles) && e.roles.length && e.roles.every((r) => ROLES.includes(r))
    && (e.template === "controlled" || e.template === "prize") && STATUS_WORDS[e.status] && digits(String(e.funded)) && digits(String(e.target)) && digits(String(e.deadline))
    ? { id: lc(e.escrowId), roles: e.roles, prize: e.template === "prize", status: e.status, funded: String(e.funded), target: String(e.target), deadline: Number(e.deadline) } : null));
  // a row this page can't read (a status it doesn't know yet) is left out, and the list says so
  const known = list.filter(Boolean);
  return { list: known, complete: d.complete !== false, skipped: list.length - known.length, next: body && typeof body.next === "string" && body.next ? body.next : null };
}
const forPage = (a, after) => read(`${ID_API}/escrows/for/${lc(a)}${HEAD}${after ? `&after=${encodeURIComponent(after)}` : ""}`)
  .then((r) => (r.status === 404 ? null : r.status === 200 ? escrowsOf(r.body) : "?"));
// One escrow in the list: what it is, its state, and the wallet's part in it.
function escrowRow(S, e) {
  const cur = curOf(S);
  return h("a.idrowlink", { href: `/escrow/${e.id}`, "data-nav": "" },
    h("b", e.prize ? tr("Prize") : tr("Held payment")), " ",
    h("span", `${STATUS_WORDS[e.status]}. ${amount(e.funded)} of ${amount(e.target)} ${cur} in. Deadline ${whenHere(Math.floor(e.deadline / 1000))}. `),
    h("span.dim", `${e.roles.map((r) => ROLE_WORDS[r]).join(", ").replace(/^./, (c) => c.toUpperCase())}.`), " ", h("span.mono.dim", short(e.id)));
}
// The list for wallet `a`: its first page, older ones after "Look further back".
function yourEscrows(S, A, a) {
  const F = flow(S);
  const first = asked(S, A, `ef:${lc(a)}`, () => forPage(a, null), 15000);
  const head = h("h2.h2.mt24", tr`Escrows of ${short(a)}`);
  if (first === undefined) return [head, h("p.cap", tr("Reading this wallet's escrows…"))];
  if (first === null) return [head, h("p.cap", tr("This validator doesn't list escrows yet. Open one by its ID."))];
  if (first === "?") return [head, h("p.cap", tr("This validator didn't answer. Try again in a minute."))];
  const more = F.efMore && F.efMore.key === lc(a) ? F.efMore : (F.efMore = { key: lc(a), list: [], next: first.next, read: false, busy: false });
  const list = [...first.list, ...more.list];
  const next = more.read ? more.next : first.next;
  const back = next ? h("div.btns.mt16", btn(more.busy ? tr("Reading…") : tr("Look further back"), { cls: "btn-ghost", disabled: more.busy, on: () => {
    more.busy = true;
    A.rerender();
    forPage(a, next).then((pg) => { more.busy = false; more.read = true; if (pg && typeof pg === "object") { more.list.push(...pg.list); more.next = pg.next; } else more.next = null; A.rerender(); }, () => { more.busy = false; A.rerender(); });
  } })) : null;
  return [head,
    list.length ? h("div.card", list.map((e) => h("p.small", escrowRow(S, e)))) : h("p.cap", tr("None that this wallet is a party to.")),
    first.complete ? null : h("p.cap", tr("This validator's records start after some of this wallet's transactions, so an older escrow may be missing here.")),
    first.skipped ? h("p.cap", tr`${first.skipped === 1 ? tr("One escrow") : tr`${first.skipped} escrows`} this page can't show yet ${first.skipped === 1 ? "is" : "are"} left out. Open ${first.skipped === 1 ? "it" : "them"} by ID.`) : null,
    back];
}

// /escrow: a wallet's escrows, open one by its ID, or start one.
function findView(S, A) {
  const F = flow(S), f = F.form;
  const id = lc(String(f.find || "").trim());
  const ok = isId(id);
  // the connected wallet's, else this validator's own address account's
  const who = F.account || (S.awards && isAddress(String(S.awards.account)) ? S.awards.account : null);
  return layout(".idflow", [h("h1.h1", tr("Escrow.")), h("p.lede", tr("Open an escrow by its ID to add to it, pay it out, send it back or cancel it. Its ID is on the page of the transaction that set it up, and the escrows a wallet is part of are listed here."))],
    [h("div.card.sendcard", h("label.fld", h("span.fl", h("span.flname", tr("Escrow ID"))),
      h("span.inp.addr", h("input.v.mono", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "0x…", value: f.find || "", "aria-label": tr("Escrow ID"), oninput: (ev) => { f.find = ev.target.value.replace(/\s+/g, ""); A.rerender(); } })),
      f.find && !ok ? h("div.fnote.bad", icon("alert", "g"), h("span", tr("An escrow ID is 0x and 64 letters or digits."))) : null)),
    h("div.btns.mt16", btn(tr("Open"), { href: ok ? `/escrow/${id}` : null, disabled: !ok }), btn(tr("Hold a payment"), { href: NEW_PATH, cls: "btn-ghost" }), btn(tr("Put up a prize"), { href: PRIZE_PATH, cls: "btn-ghost" })),
    who ? yourEscrows(S, A, who) : null], []);
}

// An escrow's own page: its status, what it holds, its deadline, its
// terms, and the actions open to the connected wallet.
// A just-signed escrow the node doesn't hold yet: what its transaction did,
// as the node says it. Once a block holds the escrow, escrowView shows it
// from the node.
const txOf = (S, A, id) => asked(S, A, `t:${id}`, () => read(`/api/v1/chain/tx/${id}`).then((r) => (r.status === 404 ? null : r.status === 200 && r.body && typeof r.body === "object" ? r.body : "?")), 5000);
const NOT_SENT = { refused: "This validator refused it.", expired: "No block took it before it expired.", replaced: "Another transaction from the same wallet took its place." };
function madeView(S, A, id, txId) {
  const t = txOf(S, A, txId);
  const see = h("div.btns.mt16", btn(tr("See the transaction"), { href: `/chain/tx/${txId}`, cls: "btn-ghost" }));
  const page = (title, lede, more) => layout(".idflow", [h("h1.h1", title), h("p.lede", lede)], [more, see, h("p.cap.mt12", tr("Escrow ID "), h("span.mono", id))], []);
  const tt = t && typeof t === "object" ? t : null;
  const said = (x) => (x && typeof x.words === "string" && x.words ? x.words : null);
  // seen in a block that wasn't kept (txstate.js): waiting for a later
  // block; past its expiry, to look for it first. A 503 or no answer
  // ("?") leaves the page as it was.
  const m = memo(S);
  const after = tt ? afterWords(m, rowAfterBlock(m, tt, { own: true, redraw: A && A.rerender ? () => A.rerender() : null }), txId, { now: nodeNow(S), at: (ms) => whenHere(Math.floor(ms / 1000)) }) : null;
  if (after) return page(after.label ? `${after.label}.` : "Your escrow is on its way.", after.note);
  if (tt && (tt.state === "failed" || (tt.result && tt.result.ok === false))) {
    return page("No escrow was set up.", tr`The chain refused it in its block: ${said(tt.result) || said(tt.error) || "it couldn't run."} Its fee was charged, and nothing else left your wallet.`);
  }
  if (tt && NOT_SENT[tt.state]) return page("No escrow was set up.", tr`${said(tt.error) || NOT_SENT[tt.state]} Nothing left your wallet.`);
  // done as soon as it is in a block with its result, with the note until
  // it is final; in a block with no result recorded, as before
  if (tt && (tt.state === "in_block" || tt.state === "final")) {
    if (!(tt.result && tt.result.ok === true)) return page("Escrow.", tr("Its block is in. Reading the escrow from the chain…"));
    return page(`${DONE}.`, `${tt.state === "final" ? "" : `${FINAL_SOON}. `}Reading the escrow from the chain…`);
  }
  return page("Your escrow is on its way.", tr("This page shows it from the chain once a block takes it, usually within a minute."), nothingToDo(tr("You can close this page.")));
}
function escrowView(S, A, id, e) {
  const cur = curOf(S);
  if (e === undefined) return layout(".idflow", [h("h1.h1", tr("Escrow.")), h("p.lede", tr("Reading it from the chain…"))], [], []);
  // signed here and not held by the node yet: what its transaction did
  const made = e === null ? madeTx(flow(S), id) : null;
  if (made) return madeView(S, A, id, made);
  if (e === null || e === "?") return layout(".idflow", [h("h1.h1", tr("Escrow.")), h("p.lede", e === null ? tr("This escrow isn't on the chain. It may have ended and been removed; its record shows where the money went.") : tr("This validator didn't answer. Try again in a minute."))], [h("div.btns", btn(tr("Back to Escrow"), { href: ESCROW_PATH, cls: "btn-ghost" }))], []);
  const prize = e.template === "prize";
  const deadline = Math.floor(Number(e.deadline) / 1000);
  const status = `${STATUS_WORDS[e.status] || e.status}. ${amount(e.funded)} of ${amount(e.target)} ${cur} in. Deadline ${whenHere(deadline)}.`;
  const rows = [
    h("dt", tr("Put in by")), h("dd", mono(e.funder)),
    prize ? [h("dt", tr("Decision")), h("dd", mono(e.result && e.result.decisionId)), h("dt", tr("Result time")), h("dd", whenHere(Math.floor(Number(e.result && e.result.time) / 1000)))]
      : [h("dt", tr("Controller")), h("dd", e.controller && e.controller.kind === "identity" ? [tr("identity "), mono(e.controller.account)] : mono(e.controller && e.controller.account))],
    ...(e.payouts || []).map((p) => [h("dt", prize ? placeWords(p.rank) : tr("Payee")), h("dd", prize ? `${amount(p.amount)} ${cur}` : [mono(p.payee), ` ${amount(p.amount)} ${cur}`])]),
    h("dt", tr("If not paid out")), h("dd", [tr("back to "), mono(e.refundTo)]),
  ];
  const F = flow(S);
  const acct = F.account;
  const mine = acct ? identityIdOf(S, A, acct) : null;
  const acts = actionsFor(e, acct, typeof mine === "string" && isId(mine) ? mine : null, nodeNow(S));
  const names = { fund: "Add to it", release: prize ? "Pay the winners" : "Release", refund: "Send it back", cancel: "Cancel" };
  const buttons = acct ? ACTIONS.filter((k) => acts[k].ok).map((k) => btn(names[k], { href: `/escrow/${id}/${k}`, cls: k === "release" ? "btn-primary" : "btn-ghost" })) : [];
  const refundAnyone = !acct && acts.refund.ok ? btn(tr("Send it back"), { href: `/escrow/${id}/refund`, cls: "btn-ghost" }) : null;
  return layout(".idflow", [h("h1.h1", prize ? tr("Prize.") : tr("Held payment.")), h("p.lede", status)],
    [h("div.card", h("dl.kv", rows)),
      h("div.btns.mt16", buttons, refundAnyone, !acct && !F.connectHere ? btn(tr("Connect a wallet to act on it"), { cls: "btn-ghost", on: () => { F.connectHere = true; A.rerender(); } }) : null),
      // the wallets in this browser, right here: once one is connected, its actions show above
      !acct && F.connectHere ? h("div.mt16", chooseWallet(S, A)) : null,
      h("p.cap.mt12", "ID ", h("span.mono", id))], []);
}
// An amount as the holder typed it: every decimal it has, none more.
const exactAmount = (u) => amount(BigInt(u).toString(), { dp: 18 }).replace(/\.?0+$/, "");
// A prize's place in words ("1st place"); the details list of its record
// says it the same way (txdetails.js).
export const placeWords = (n) => { const r = Number(n); const s = r % 10 === 1 && r % 100 !== 11 ? "st" : r % 10 === 2 && r % 100 !== 12 ? "nd" : r % 10 === 3 && r % 100 !== 13 ? "rd" : "th"; return `${r}${s} place`; };

// A screen: its headline, its form, the fee, the wallet and what to check
// in it, then Sign.
function flowView(S, A, key, on) {
  const K = KINDS[key];
  const F = flow(S);
  const ctx = { S, e: on && on.e && typeof on.e === "object" ? on.e : null };
  const head = [h("h1.h1", K.title(ctx)), h("p.lede", K.lede(ctx))];
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (!mayChange(S)) return lay([h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  if (on && on.e === undefined) return lay([h("p.cap", tr("Reading the escrow from the chain…"))], []);
  if (on && (on.e === null || on.e === "?")) return lay([h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", on.e === null ? tr("This escrow isn't on the chain.") : tr("This validator didn't answer. Try again in a minute.")))), h("div.btns.mt16", btn(tr("Back to Escrow"), { href: ESCROW_PATH, cls: "btn-ghost" }))], []);
  return signScreen(S, A, head, () => (key === NEW_PATH ? heldForm(S, A) : key === PRIZE_PATH ? prizeForm(S, A) : actionForm(S, A, key, on)), on ? `/escrow/${on.id}` : "/transactions");
}

// A screen's wallet, form, fee, what to check and Sign: escrow's screens,
// and another module's (sponsor.js) with its own headline and form.
// `build` makes the form once a wallet is connected: { ok, fields,
// warnings, what, amount, payer, spec(), check(), refusal }; spec() gives
// { op, opVersion, principal, signer, body, say }: `op` names the operation
// (its types are chain.js's TX_TYPES entry, by typeOfOp), opVersion is 1
// when not given, and `say` is its fields' words for an operation this
// module doesn't define. `back` is where Cancel goes.
export function signScreen(S, A, head, build, back = "/transactions") {
  const F = flow(S);
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (!mayChange(S)) return lay([h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  if (appTalks(S)) return lay(appWindow(S, A, S.path), []);
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A), otherWays(S, A));
  const form = build();
  const busy = isBusy(F);
  // an operation, or a version of it, that chain.js's table doesn't hold:
  // no fee is asked and nothing is drafted; the screen says so where the
  // fee goes, with no check table and Sign off
  const asked = form.ok ? form.spec() : null;
  const noType = !!asked && !typeOfOp(asked.op, asked.opVersion);
  // fees that just work (sponsorfee.js): a sponsorship that covers this pays, in fee mode 1
  if (!busy) F.cover = form.ok && !noType ? coverFor(S, A, { wallet: F.account, spec: form.spec(), ops: opsOf(S, A), now: nodeNow(S) }) : null;
  if (!busy) preDraft(S, A, form.ok && !noType ? draftReq(form.spec(), F.account, F.cover) : null, form.refusal || escrowRefusal);
  const fee = noType ? { node: h("div.fnote.bad", { "data-notype": "" }, icon("alert", "g"), h("span", NO_TYPE)), short: true } : form.ok ? feeLine(S, A, form) : null;
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg))) : null;
  const what = form.ok && form.what ? h("p.idfee.idwhat", { "data-what": "" }, form.what) : null;
  const check = form.ok && !(fee && fee.short) ? checkCard(S, form.check()) : null;
  const body = [form.fields, form.warnings && form.warnings.length ? h("div.card.idwarn", form.warnings.map((w) => h("p.small", icon("alert", "g"), " ", w))) : null, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, form, noType), check), actionRow(S, A, form, fee, back)];
  return lay(body, [h("div.wide-only.idcards", walletCard(S, form, noType), check)]);
}

// ---------------------------------------------------------------- the forms
const field = (label, extra, input, ...notes) => h("label.fld", h("span.fl", h("span.flname", label), extra || null), input, notes.filter(Boolean));
const noteOf = (kind, words) => (words ? h("div", { class: `fnote ${kind}` }, icon(kind === "bad" ? "alert" : "info", "g"), h("span", words)) : null);
function textIn(S, A, f, key, o = {}) {
  const busy = isBusy(flow(S));
  return h("span", { class: `inp${o.addr ? " addr" : ""}${busy ? " locked" : ""}` }, h(o.addr ? "input.v.mono" : "input.v", { type: "text", inputmode: o.numeric ? "decimal" : "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: o.placeholder || "", value: f[key] == null ? "" : f[key], disabled: busy, "aria-label": o.label || key, oninput: (ev) => { f[key] = o.addr ? ev.target.value.replace(/\s+/g, "") : ev.target.value; A.rerender(); } }));
}
// An address field's warning when the node says it has never signed: money
// paid there is final and never held.
function neverSigned(S, A, a) {
  if (!isAddress(a) || !checksumOk(a)) return null;
  const s = signedOf(S, A, a);
  return s === false ? tr`${short(a)} hasn't signed anything on the 6529 chain. Money paid out of escrow lands at once and is final: it is never held for a claim. If this is a contract wallet or a mistyped address, the money can't be moved or returned.` : null;
}

// Money paid out of escrow is final (M2): before the wallet
// opens, every address it can land at that hasn't signed on the chain, or
// that the node can't say of, is shown in full and confirmed, as Send's
// "Is this the right address?" does; keyed on those addresses, so a
// change asks again.
const fullAddr = (a) => `0x ${lc(a).slice(2).replace(/(.{4})(?=.)/g, "$1 ")}`;
const freshOf = (S, A, addrs) => [...new Set(addrs.filter((a) => isAddress(a)).map(lc))].filter((a) => signedOf(S, A, a) !== true);
function freshConfirm(S, list, tag) {
  if (!list.length) return null;
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet", many = list.length > 1;
  return { key: `${tag}:${list.join(",")}`, card: (yes, no) => h("div.card.replacecard", { role: "group", "data-addrcheck": "" },
    h("p.statehead", icon("alert", "g you"), h("b", many ? tr("Are these the right addresses?") : tr("Is this the right address?"))),
    h("p.small", tr`${many ? tr("These haven't") : tr("This hasn't")} signed anything on the 6529 chain, or this validator can't say. Money paid out of escrow lands at once and is final: at a mistyped address it is lost for good. Check every character against where you got ${many ? "them" : "it"}.`),
    list.map((a) => h("p.mono.mt12", { "data-full": "" }, fullAddr(a))),
    h("div.btns.mt16", btn(tr`Yes, sign with ${name}`, { on: yes }), btn(many ? tr("Change them") : tr("Change it"), { cls: "btn-ghost", on: no }))) };
}

function heldForm(S, A) {
  const F = flow(S), f = F.form;
  const acct = lc(F.account), cur = curOf(S);
  const ops = opsOf(S, A) || {};
  if (!f.payees) Object.assign(f, { payees: [{ payee: "", amount: "" }], controller: "you", days: "30" });
  const now = nodeNow(S);
  const c = checkHeld(f, { funder: acct, now, at: timeAnchor(f, "days", now, F.phase === "idle"), assetId: ops.currencyAsset || "" });
  const P = c.problems;
  const ctl = c.ok && c.controllerKind === CONTROLLER.IDENTITY ? controllerProblem(identityKindOf(S, A, c.controller)) : null;
  const rows = f.payees.map((r, i) => h("div.idrow",
    field(tr`Payee ${i + 1}`, null, textIn(S, A, r, "payee", { addr: true, placeholder: "0x…", label: tr`Payee ${i + 1}` }), noteOf("bad", r.payee ? P[`payee${i}`] : null), noteOf("dim", P[`payee${i}`] ? null : neverSigned(S, A, r.payee))),
    field(tr("Amount"), h("span", cur), textIn(S, A, r, "amount", { numeric: true, placeholder: "0.00", label: tr`Amount for payee ${i + 1}` }), noteOf("bad", r.amount ? P[`amount${i}`] : null)),
    f.payees.length > 1 ? h("button.linkbtn", { type: "button", onclick: () => { f.payees.splice(i, 1); A.rerender(); } }, tr("Remove")) : null));
  const add = f.payees.length < MAX_PAYOUTS ? h("button.linkbtn", { type: "button", onclick: () => { f.payees.push({ payee: "", amount: "" }); A.rerender(); } }, tr("Add a payee")) : null;
  const ctlChoice = h("div.choice", ["you", "other"].map((v) => h("label.radio", h("input", { type: "radio", name: "controller", checked: f.controller === v, onchange: () => { f.controller = v; A.rerender(); } }), v === "you" ? tr("You (this wallet)") : tr("Another wallet or an identity"))));
  const fields = h("div.card.sendcard", rows, add, noteOf("bad", P.payees),
    field(tr("Put in now"), h("span", `${cur}, the total unless you put in less`), textIn(S, A, f, "initial", { numeric: true, placeholder: c.total ? amount(c.total) : "0.00", label: tr("Put in now") }), noteOf("bad", P.initial), noteOf("dim", tr("You can put in less now and the rest later from the same wallet. Nothing can be released until the total is in."))),
    field(tr("Controller"), null, ctlChoice, f.controller === "other" ? textIn(S, A, f, "controllerAddress", { addr: true, placeholder: "0x…", label: tr("Controller") }) : null, noteOf("bad", f.controllerAddress ? P.controller : null), ctl ? noteOf(ctl.wait ? "dim" : "bad", ctl.why) : null, noteOf("dim", tr("The wallet or identity that can release the payment, or cancel it before the deadline."))),
    field(tr("Deadline"), h("span", tr("days from now")), textIn(S, A, f, "days", { numeric: true, label: tr("Deadline in days") }), noteOf("bad", P.days), !P.days && c.deadline ? noteOf("dim", tr`Last day to release: ${whenHere(Math.floor(c.deadline / 1000))}. After it, the money comes back.`) : null),
    field(tr("Money comes back to"), h("span", tr("Optional")), textIn(S, A, f, "refundTo", { addr: true, placeholder: tr`You (${short(acct)})`, label: tr("Money comes back to") }), noteOf("bad", f.refundTo ? P.refundTo : null), noteOf("dim", P.refundTo ? null : neverSigned(S, A, f.refundTo))));
  const warnings = [];
  if (c.ok && c.controllerKind === CONTROLLER.ADDRESS && same(c.controller, acct)) warnings.push(tr("You are the controller. You can cancel before the deadline and take the money back, so to the payees this is a promise you can take back."));
  // the payees, and a refund address other than this wallet, that haven't signed on the chain
  const fresh = c.ok ? freshOf(S, A, [...c.payouts.map((x) => x.payee), ...(f.refundTo ? [String(f.refundTo).trim()] : [])]) : [];
  if (fresh.some((a) => signedOf(S, A, a) === false)) warnings.push(tr("Some of these addresses haven't signed anything on the 6529 chain. Money paid out of escrow is final and never held for a claim: at a mistyped address or a contract wallet it is lost for good. You check each one in full before signing."));
  return {
    ok: c.ok && !!ops.currencyAsset && !ctl, fields, warnings, amount: c.initial, payer: acct, anchor: { f, key: "days" }, confirm: freshConfirm(S, fresh, "create"),
    what: c.ok ? [tr`${amount(c.initial)} of ${amount(c.total)} ${cur} goes into escrow for ${c.payouts.length === 1 ? "1 payee" : `${c.payouts.length} payees`}, released by `, c.controllerKind === CONTROLLER.IDENTITY ? ["identity ", mono(c.controller)] : same(c.controller, acct) ? "you" : mono(c.controller), `, or back to ${f.refundTo ? short(f.refundTo) : "you"} after the deadline.`] : null,
    spec: () => ({ op: "ESCROW_CREATE", principal: null, signer: acct, body: c.body }),
    check: () => [["template", "1", "a held payment"], ["target", c.total.toString(), `${amount(c.total)} ${cur} in all`], ["initialAmount", c.initial.toString(), `${amount(c.initial)} ${cur} now`],
      ["controllerKind", String(c.controllerKind), c.controllerKind === CONTROLLER.IDENTITY ? "an identity controls it" : "a wallet controls it"],
      // the controller and the deadline, then each payout as the wallet lists it (M3)
      ["controller", c.controller.slice(-8), c.controllerKind === CONTROLLER.IDENTITY ? "the identity that releases it" : same(c.controller, acct) ? "this wallet releases it" : "the wallet that releases it", true],
      ["deadline", String(c.deadline), `the last day to release it, ${whenHere(Math.floor(c.deadline / 1000))}`],
      ["refundTo", f.refundTo ? lc(f.refundTo) : ZERO20, f.refundTo ? "where it comes back to" : "all zeros: back to you"],
      // in the body's order (payees ascending), as the wallet lists them
      ...(c.body ? c.body.payouts : []).flatMap((x, i) => [["payee", lc(x.payee).slice(-8), `payee ${i + 1}`, true], ["amount", x.amount, `${exactAmount(x.amount)} ${cur} to payee ${i + 1}, written with 18 decimal places`]])],
  };
}

function prizeForm(S, A) {
  const F = flow(S), f = F.form;
  const acct = lc(F.account), cur = curOf(S);
  const ops = opsOf(S, A) || {};
  if (!f.places) Object.assign(f, { places: [{ rank: "1", amount: "" }], extraDays: "0" });
  if (!prizeOpen(ops)) return { ok: false, fields: h("div.card.sendcard", noteOf("bad", tr("Prizes aren't open on the chain yet. Hold a payment instead."))), spec: () => null, check: () => [] };
  const now = nodeNow(S);
  const decId = lc(String(f.decision || "").trim());
  // another decision: the time chosen for the last one isn't one of its own
  if (f.timeFor !== decId) { f.timeFor = decId; f.resultTime = ""; }
  const dec = isId(decId) ? decisionOf(S, A, decId) : undefined;
  const times = dec && typeof dec === "object" ? resultTimes(dec.config, Math.max(now + 60_000, Number(dec.nextResultTime) || 0), 8) : [];
  // the first of them until one is chosen; a chosen one too close now is said, never swapped for the next
  if (times.length && !f.resultTime) f.resultTime = String(times[0]);
  const moved = times.length > 0 && !!f.resultTime && !times.includes(Number(f.resultTime));
  const c = checkPrize(f, { funder: acct, now, assetId: ops.currencyAsset || "" });
  const P = c.problems;
  const pc = dec && typeof dec === "object" && c.deadline ? prizeCheck(dec, Number(f.resultTime), now) : dec === null ? prizeCheck(null) : null;
  const timePick = times.length ? h("select.v", { "aria-label": tr("Result time"), onchange: (ev) => { f.resultTime = ev.target.value; A.rerender(); } },
    moved ? h("option", { value: "", selected: true, disabled: true }, "Choose a result time") : null,
    times.map((t) => h("option", { value: String(t), selected: !moved && String(t) === String(f.resultTime) }, whenHere(Math.floor(t / 1000))))) : null;
  const rows = f.places.map((r, i) => h("div.idrow",
    field(tr("Place"), null, textIn(S, A, r, "rank", { numeric: true, label: tr`Place ${i + 1}` }), noteOf("bad", P[`rank${i}`])),
    field(tr("Amount"), h("span", cur), textIn(S, A, r, "amount", { numeric: true, placeholder: "0.00", label: tr`Amount for place ${i + 1}` }), noteOf("bad", r.amount ? P[`amount${i}`] : null)),
    f.places.length > 1 ? h("button.linkbtn", { type: "button", onclick: () => { f.places.splice(i, 1); A.rerender(); } }, tr("Remove")) : null));
  const add = f.places.length < MAX_PAYOUTS ? h("button.linkbtn", { type: "button", onclick: () => { f.places.push({ rank: String(f.places.length + 1), amount: "" }); A.rerender(); } }, tr("Add a place")) : null;
  const fields = h("div.card.sendcard",
    field(tr("Decision"), null, textIn(S, A, f, "decision", { addr: true, placeholder: "0x…", label: tr("Decision ID") }), noteOf("bad", f.decision ? P.decision : null), pc && pc.why ? noteOf("bad", pc.why) : dec === undefined && isId(decId) ? noteOf("dim", tr("Reading the decision…")) : null),
    timePick ? field(tr("Result time"), null, timePick, noteOf("bad", moved ? tr`${whenHere(Math.floor(Number(f.resultTime) / 1000))} is under a minute away now, too soon for a prize. Choose another result time.` : P.resultTime)) : null,
    rows, add, noteOf("bad", P.places),
    field(tr("Extra days"), h("span", tr("after the least deadline")), textIn(S, A, f, "extraDays", { numeric: true, label: tr("Extra days") }), noteOf("bad", P.extraDays), c.deadline ? noteOf("dim", tr`The deadline is ${whenHere(Math.floor(c.deadline / 1000))}, at least 7 days after the result time, so there's time to count it.`) : null),
    field(tr("Money comes back to"), h("span", tr("Optional")), textIn(S, A, f, "refundTo", { addr: true, placeholder: tr`You (${short(acct)})`, label: tr("Money comes back to") }), noteOf("bad", f.refundTo ? P.refundTo : null), noteOf("dim", P.refundTo ? null : neverSigned(S, A, f.refundTo))),
    noteOf("dim", prizeFeeWords(cur)));
  const D = Number(f.resultTime);
  const warnings = [];
  if (pc && !pc.why) {
    warnings.push(pc.scheduled ? tr`${whenHere(Math.floor(D / 1000))} is a scheduled result time of this decision.` : tr`${whenHere(Math.floor(D / 1000))} isn't one of this decision's result times. Nothing will pay, and the prize comes back after the deadline.`);
    warnings.push(tr("The decision's managers can pause this result or archive the decision before the result time. Either one sends the prize back."));
    if (pc.behind) warnings.push(tr("The result before this one hasn't been counted yet. If it isn't counted before this result time, this one is skipped and the prize comes back. Anyone can ask the chain to count a result, the winners included."));
    warnings.push(tr`If this result isn't counted by the deadline, the chain waits up to ${END_RETRIES} more days, then returns the prize.`);
  }
  return {
    // an unpaid result or an empty place pays the refund address at once and for good: in full first (M2's check)
    ok: c.ok && !moved && !!ops.currencyAsset && !!pc && !pc.why, fields, warnings, amount: c.total, payer: acct,
    confirm: freshConfirm(S, freshOf(S, A, f.refundTo ? [String(f.refundTo).trim()] : []), "prize"),
    what: c.ok ? [`A prize of ${amount(c.total)} ${cur} for this decision's result at ${whenHere(Math.floor(D / 1000))}, paid by place, or back to ${f.refundTo ? short(f.refundTo) : "you"} if it doesn't pay.`] : null,
    spec: () => ({ op: "ESCROW_CREATE", principal: null, signer: acct, body: c.body }),
    check: () => [["template", "2", "a prize"], ["target", c.total.toString(), `${amount(c.total)} ${cur} in all`], ["decisionId", decId.slice(-4), "the decision", true], ["deadline", String(c.deadline), `when it comes back if unpaid, ${whenHere(Math.floor(c.deadline / 1000))}`],
      ...(c.body ? c.body.payouts : []).flatMap((x) => [["rank", String(x.rank), placeWords(x.rank)], ["amount", x.amount, `${exactAmount(x.amount)} ${cur} for ${placeWords(x.rank)}, written with 18 decimal places`]]), ["resultTime", String(D), "the result that pays"],
      ["refundTo", f.refundTo ? lc(f.refundTo) : ZERO20, f.refundTo ? "where it comes back to" : "all zeros: back to you"]],
  };
}

// Fund, release, refund or cancel escrow `on.id`.
function actionForm(S, A, key, on) {
  const F = flow(S), f = F.form, e = on.e;
  const acct = lc(F.account), cur = curOf(S);
  const mine = identityIdOf(S, A, acct);
  const acts = actionsFor(e, acct, typeof mine === "string" && isId(mine) ? mine : null, nodeNow(S));
  const act = acts[key];
  const op = OP_OF[key];
  const facts = h("dl.kv", h("dt", tr("Status")), h("dd", STATUS_WORDS[e.status] || e.status), h("dt", tr("Holds")), h("dd", `${amount(e.funded)} of ${amount(e.target)} ${cur}`), h("dt", tr("Deadline")), h("dd", whenHere(Math.floor(Number(e.deadline) / 1000))));
  if (!act.ok) return { ok: false, fields: h("div.card.sendcard", facts, noteOf("bad", act.why)), spec: () => null, check: () => [] };
  let body = idBody(on.id), amt = null, what;
  let fields = h("div.card.sendcard", facts);
  if (key === "fund") {
    const rest = units(e.target) - units(e.funded);
    const v = parseAmount(f.amount);
    const why = v.problem || (v.units > rest ? tr`Up to ${amount(rest)} ${cur}, what's left to reach the total.` : null);
    fields = h("div.card.sendcard", facts, field(tr("Amount"), h("span", cur), textIn(S, A, f, "amount", { numeric: true, placeholder: amount(rest), label: tr("Amount") }), noteOf("bad", f.amount ? why : null), noteOf("dim", tr`Up to ${amount(rest)} ${cur}, what's left to reach the total.`)));
    if (why) return { ok: false, fields, spec: () => null, check: () => [] };
    amt = v.units;
    body = fundBody(on.id, v.units);
    what = tr`${amount(v.units)} ${cur} goes into the escrow${v.units === rest ? ", which is then fully funded" : ""}.`;
  } else if (key === "release") {
    what = e.template === "prize" ? tr("The winners are paid by place at their identities' primary wallets; a place with no winner goes back.") : tr`Each payee is paid at once: ${(e.payouts || []).map((p) => `${amount(p.amount)} ${cur} to ${short(p.payee)}`).join(", ")}.`;
  } else {
    what = tr`${amount(e.funded)} ${cur} goes back to ${short(e.refundTo)}.`;
  }
  const principal = act.principal;
  const warnings = key === "release" && e.template === "prize" ? ["Each winner is paid at their identity's primary wallet as it is now. A winner with no primary wallet, or a place with no winner, goes back to the refund address."] : [];
  // Release of a held payment: its payees that haven't signed, checked in full again (M2)
  const fresh = key === "release" && e.template !== "prize" ? freshOf(S, A, (e.payouts || []).map((x) => x.payee).filter(Boolean)) : [];
  if (fresh.some((a) => signedOf(S, A, a) === false)) warnings.push(tr("Some payees haven't signed anything on the 6529 chain. What they're paid is final: at a mistyped address it is lost for good. You check each one in full before signing."));
  return {
    ok: true, fields, warnings, amount: amt, payer: principal || acct, what, confirm: freshConfirm(S, fresh, `release:${on.id}`),
    spec: () => ({ op, principal, signer: acct, body }),
    check: () => [["escrowId", on.id.slice(-4), "this escrow", true], ...(key === "fund" ? [["amount", amt.toString(), `${amount(amt)} ${cur}`]] : [])],
  };
}

// ---------------------------------------------------------------- the draft and the fee
// `spec.extra`: more of the request a screen sets (Claim: a refused claim's
// nonce and nonceLane, so the new one takes its place), first, so it can
// never stand in for the operation, its signer, its body or its fee.
const draftReq = (spec, account, cover) => (spec && spec.body && typeOfOp(spec.op, spec.opVersion) ? { ...(spec.extra || {}), opType: spec.op, ...(spec.opVersion != null ? { opVersion: spec.opVersion } : {}), principal: spec.principal || null, signer: spec.signer || lc(account), body: spec.body, ...coverFields(cover) } : null);
function preDraft(S, A, req, refuse = escrowRefusal) {
  const F = flow(S);
  let key = null;
  try { key = req ? JSON.stringify(req) : null; } catch (_) { key = null; }
  if (!key) { if (F.preT) clearTimeout(F.preT); F.preT = null; F.pre = null; return; }
  if (F.pre && F.pre.key === key) return;
  if (F.preT) clearTimeout(F.preT);
  F.pre = { key, state: "wait" };
  F.preT = setTimeout(() => {
    F.preT = null;
    if (!F.pre || F.pre.key !== key) return;
    postJson(draftUrl(), req).then((r) => {
      if (!F.pre || F.pre.key !== key) return;
      // fee mode 1: the node's payer is the sponsorship shown, or it is set aside before Sign is offered
      if (req.feeMode === 1 && coverPayerProblem(F.cover, r && r.data)) { coverSetAside(S, F.cover, OTHER_PAYER); F.pre = null; return A.rerender(); }
      const fe = r && r.data && r.data.fee;
      F.pre = fe && digits(String(fe.maxFee)) ? { key, state: "ok", maxFee: String(fe.maxFee), worst: digits(String(fe.worst)) ? String(fe.worst) : null, maxWork: digits(String(fe.maxWork)) ? String(fe.maxWork) : null } : { key, state: "fail" };
      A.rerender();
    }, (e) => {
      if (!F.pre || F.pre.key !== key) return;
      // the sponsorship refused: set aside, and drafted again with the signer's own fee
      if (req.feeMode === 1 && coverRefused(S, F.cover, e)) { F.pre = null; return A.rerender(); }
      F.pre = { key, state: "fail", why: refuse(e) };
      A.rerender();
    });
  }, S.escPreMs != null ? S.escPreMs : 600);
}
// The fee line: about the figure at today's fees, at most the limit the
// wallet signs, and who pays it; Sign stays off while that wallet holds
// less than the fee and the amount.
function feeLine(S, A, form) {
  const F = flow(S), cur = curOf(S);
  const pre = F.pre;
  if (!pre || pre.state === "wait") return { node: h("p.idfee", tr("Fee: working it out…")), short: false };
  if (pre.state === "fail") return { node: h("div.fnote.bad", icon("alert", "g"), h("span", pre.why || tr("This validator couldn't work out the fee. Nothing was signed."))), short: true };
  const about = pre.worst || pre.maxFee;
  // a fee taken from what the transaction moves (Claim: `feeFrom` {
  // words, short(maxFee) }): no balance to check, and its own reason to
  // keep Sign off at this fee
  if (form.feeFrom) {
    const line = h("p.idfee", tr`Fee: about ${feeAmount(about)} ${cur}, at most ${feeAmount(pre.maxFee, true)}, ${form.feeFrom.words}.`);
    const why = form.feeFrom.short ? form.feeFrom.short(big(pre.maxFee)) : null;
    return { node: why ? h("div.idfeewrap", line, h("div.fnote.bad", icon("alert", "g"), h("span", why))) : line, short: !!why, most: pre.maxFee };
  }
  const payer = form.payer;
  // a sponsorship pays the fee: the wallet needs the amount alone
  const sponsored = !!(F.cover && F.cover.use);
  const payerWords = sponsored ? [] : isId(payer) ? ["Paid by your identity, or this wallet when it holds too little"] : ["Paid by this wallet"];
  const bal = isId(payer) ? null : balanceOf(S, A, payer);
  // sponsored, the wallet holds the fee only for a failure the sponsorship doesn't pay
  const need = (sponsored && F.cover.paysFailures ? 0n : BigInt(pre.maxFee)) + (form.amount || 0n);
  const short_ = digits(bal) && BigInt(bal) < need;
  const line = h("p.idfee", tr`Fee: about ${feeAmount(about)} ${cur}, at most ${feeAmount(pre.maxFee, true)}.`, sponsored ? null : [" ", payerWords, digits(bal) ? ` (${amount(bal)} ${cur})` : "", "."]);
  const cover = coverLine(S, A, F.cover);
  if (!short_) return { node: cover ? h("div.idfeewrap", line, cover) : line, short: false, most: pre.maxFee };
  return { node: h("div.idfeewrap", line, cover, h("div.fnote.bad", icon("alert", "g"), h("span", tr`This wallet holds ${amount(bal)} ${cur}, less than this needs. Send it a little ${cur} from another wallet.`))), short: true, most: pre.maxFee };
}

// ---------------------------------------------------------------- the wallet
function checkCard(S, lines) {
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet";
  const most = F.draft && F.draft.fee ? String(F.draft.fee.maxFee) : F.pre && F.pre.state === "ok" ? F.pre.maxFee : null;
  const all = [...lines, ...(most ? [["maxFee", most, "the most the fee can be, written with 18 decimal places"]] : []), ...coverCheckLines(F.cover)];
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("p.small.idwallet", tr`${name} opens a Signature request from this page. Under Message, find these lines.`),
    h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
      h("tbody", all.map(([k, v, meaning, ends]) => h("tr", h("td", h("span.idfield", k), v ? [" ", ends ? h("span.idends", "ends ", h("span.tail", v)) : h("span.tail", v)] : null), h("td", meaning || "–"))))));
}
// `noType`: the screen's kind of change isn't in chain.js's table, so the
// card says nothing about signing (the screen says why where the fee goes).
function walletCard(S, form, noType = false) {
  const F = flow(S), name = F.wallet.info.name || "Your wallet";
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (name || "?").slice(0, 1)), name), h("div.waddr", short(F.account)),
    noType ? null : h(form.ok ? "div.wline" : "div.wline.dim", icon(form.ok ? "checkc" : "info", "g"), h("span", (form.walletLine || ["This wallet signs.", "Fill in the form; Sign opens once it's complete."])[form.ok ? 0 : 1])));
}
function chooseWallet(S, A) {
  const F = flow(S), wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
    h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()), h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
  F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  h("div.btns.mt20", btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" }))];
}
function otherWays(S, A) {
  return h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser. ")), tr("Open this step there with a one-time link."), deviceLinks(S, A, S.path))),
    h("li", icon("key", "g"), h("span", h("b", tr("A hardware wallet. ")), "Connect it through MetaMask or Rabby in your browser."))));
}
function appWindow(S, A, path) {
  const url = sessionLink(S, A, path);
  return [h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true", onclick: (e) => { if (!url) { e.preventDefault(); A.flash(tr("The link is on its way. Press again in a moment.")); } } }, icon("globe", ""), h("span", tr("Sign in your browser")))),
    h("p.cap.mt12", tr("This opens the step in your default browser, signed in. Your wallet signs there."))];
}
async function connect(S, A, w) {
  const F = flow(S);
  const req = ++F.req;
  Object.assign(F, { wallet: w, phase: "connecting", msg: null });
  A.rerender();
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (F.req !== req) return;
    const acct = accounts && accounts[0] ? String(accounts[0]) : "";
    if (!isAddress(acct)) throw Object.assign(new Error("no account"), { code: -1 });
    Object.assign(F, { account: acct, phase: "idle" });
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { wallet: null, phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  }
  A.rerender();
}

// ---------------------------------------------------------------- signing
function actionRow(S, A, form, fee, back) {
  const F = flow(S), name = F.wallet.info.name || "your wallet";
  if (isBusy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words), h("p.small.dim.m0", F.phase === "signing" ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until you sign."))),
      F.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; Object.assign(F, { phase: "idle", draft: null }); A.rerender(); } }) : null);
  }
  const ok = form.ok && !(fee && fee.short) && !!(F.pre && F.pre.state === "ok");
  // A second look before the wallet opens (a screen's build() gives
  // `confirm`: { key, card(yes, no) }, as Send's "Is this the right
  // address?"): Sign shows the card where this row was; yes signs, no goes
  // back to the form. Keyed on what it asks about, so any change asks again.
  const c = ok && form.confirm && form.confirm.key ? form.confirm : null;
  if (c && F.confirming === c.key) {
    return c.card(() => { Object.assign(F, { confirmed: c.key, confirming: null }); start(S, A, form); }, () => { F.confirming = null; A.rerender(); });
  }
  const sign = () => (c && F.confirmed !== c.key ? (F.confirming = c.key, A.rerender()) : start(S, A, form));
  return h("div.signrow", h("div.btns", btn(tr`Sign with ${name}`, { on: sign, disabled: !ok }), btn(tr("Cancel"), { href: back, cls: "btn-quiet" })), ok ? h("p.cap", tr("Nothing changes until you sign.")) : null);
}
// Where a signed transaction's page is: a new escrow's own page, by the ID
// its ESCROW_CREATE gives it (ids.js), which shows it from the node once a
// block holds it; anything else, its transaction's page.
function afterSign(F, spec, txId) {
  if (spec.op !== "ESCROW_CREATE") return `/chain/tx/${txId}`;
  const id = escrowIdOf(txId);
  (F.made || (F.made = {}))[id] = txId;
  keepMade(id, txId);
  return `/escrow/${id}`;
}
// The escrows created in this tab, by ID, with their creates' transaction
// IDs, kept in sessionStorage too, so a reload before the block still says
// "on its way". Storage can be off: then in memory only.
const MADE_KEY = "validator.escrow.made";
function keepMade(id, txId) {
  try {
    const all = JSON.parse(window.sessionStorage.getItem(MADE_KEY) || "{}") || {};
    all[id] = txId;
    window.sessionStorage.setItem(MADE_KEY, JSON.stringify(all));
  } catch (_) { /* storage off */ }
}
function madeTx(F, id) {
  if (F.made && F.made[id]) return F.made[id];
  try {
    const t = (JSON.parse(window.sessionStorage.getItem(MADE_KEY) || "{}") || {})[id];
    return typeof t === "string" && /^0x[0-9a-f]{64}$/.test(t) ? t : null;
  } catch (_) { return null; }
}
async function start(S, A, form) {
  const F = flow(S);
  const spec = form.spec();
  if (!spec || !form.ok) return;
  if (!typeOfOp(spec.op, spec.opVersion)) { Object.assign(F, { msg: NO_TYPE }); return A.rerender(); }
  const refuse = form.refusal || escrowRefusal;
  // an end counted in days from a time set half an hour ago or more: set
  // it again, and the holder checks the new end before signing
  if (anchorStale(form.anchor, nodeNow(S))) {
    timeAnchor(form.anchor.f, form.anchor.key, nodeNow(S), true);
    Object.assign(F, { msg: tr("This page was open a while, so the end date moved on with the clock. Check it, then sign again.") });
    return A.rerender();
  }
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const shown = F.pre && F.pre.state === "ok" ? big(F.pre.maxFee) : null;
  // the work limit the fee shown was asked for (the pre-draft's): the draft may claim no more
  const preWork = F.pre && F.pre.state === "ok" ? F.pre.maxWork || null : null;
  const cover = F.cover && F.cover.use ? F.cover : null;
  const ask = draftReq(spec, F.account, cover);
  Object.assign(F, { phase: "drafting", msg: null, draft: null });
  A.rerender();
  let d;
  try {
    const r = await postJson(draftUrl(), ask);
    d = r && r.data;
  } catch (e) {
    if (F.req !== req) return;
    const off = coverRefused(S, cover, e);
    Object.assign(F, { phase: "idle", msg: off ? `${cover.name}'s sponsorship can't pay for this: ${off} Nothing was changed. Sign again to pay the fee yourself.` : refuse(e) });
    return A.rerender();
  }
  if (F.req !== req) return;
  // the fee limit the wallet signs: the draft must say it (a whole number),
  // and one above the figure shown is shown first, never signed past
  const dm = d && d.fee && digits(String(d.fee.maxFee)) ? big(String(d.fee.maxFee)) : null;
  if (d && d.typedData && shown !== null && dm !== null && dm > shown) {
    F.pre = { key: JSON.stringify(ask), state: "ok", maxFee: dm.toString(), worst: d.fee.worst != null ? String(d.fee.worst) : null, maxWork: F.pre && F.pre.maxWork };
    Object.assign(F, { phase: "idle", draft: null, msg: tr`Fees went up while you filled this in. The fee can now be as much as ${feeAmount(dm.toString(), true)} ${curOf(S)}. Check it, then sign again.` });
    return A.rerender();
  }
  const problems = d && d.typedData ? checkEscrowDraft(d.typedData, { op: spec.op, opVersion: spec.opVersion, say: spec.say, body: spec.body, principal: spec.principal, signer: lc(F.account), networkId: S.chain && S.chain.network_id, txId: d.txId,
    maxFee: dm === null ? null : dm.toString(), mostFee: shown === null ? null : shown.toString(), maxWork: preWork, ruleVersion: S.chain && S.chain.rule_version != null ? S.chain.rule_version : null,
    now: nodeNow(S), mainnet: !!(S.session && S.session.network === "mainnet"), ...(cover ? { fee: coverFee(cover) } : {}) }) : ["it isn't a draft"];
  // who pays, as the node says (feePayer): the sponsorship shown, paying a failure as the screen said
  const payer = d && d.typedData ? coverPayerProblem(cover, d) : null;
  if (payer) { problems.push(payer); if (cover) coverSetAside(S, cover, OTHER_PAYER); }
  // the screen's own check (`draftCheck(d)`: words, or null; Claim: in
  // place of a refused one)
  const own = d && d.typedData && form.draftCheck ? form.draftCheck(d) : null;
  if (own) problems.push(own);
  // the work this change can take grew since its fee was worked out (since rule version 9 a wallet's
  // policy read can add to it): the fee is worked out again and shown before any wallet sees it
  if (problems.length === 1 && problems[0] === WORK_GREW) {
    Object.assign(F, { phase: "idle", pre: null, msg: tr(`The work this change can take went up since its fee was shown, so the fee is being worked out again. Check it, then sign again. Nothing was changed.`) });
    return A.rerender();
  }
  if (problems.length) {
    Object.assign(F, { phase: "idle", msg: tr`This validator prepared a different change from the one you asked for, so it never reached ${name}: ${problems[0]}. Nothing was changed.` });
    return A.rerender();
  }
  F.draft = d;
  F.phase = "signing";
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await F.wallet.provider.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(d.typedData)] }));
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", draft: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was changed.` : tr`${name} didn't sign. Nothing was changed.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", draft: null, msg: tr`${name} gave a signature the chain can't use. Nothing was changed.` }); return A.rerender(); }
  F.phase = "sending";
  A.rerender();
  try {
    const r = await postJson(submitUrl(), { unsigned: d.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    const id = lc((r && r.data && r.data.txId) || d.txId);
    Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null });
    if (form.sent) form.sent(id);
    A.go(afterSign(F, spec, id));
  } catch (e) {
    if (F.req !== req) return;
    if (lostAnswer(e)) { Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null }); if (form.sent) form.sent(lc(d.txId)); return A.go(afterSign(F, spec, lc(d.txId))); }
    // the screen's own keeping of a signed one the node refused (`refused(e,
    // d)`; Claim: its place, for the claim signed again)
    if (form.refused) form.refused(e, d);
    const off = coverRefused(S, cover, e);
    Object.assign(F, { phase: "idle", draft: null, msg: off ? `${cover.name}'s sponsorship can't pay for this: ${off} Nothing was changed. Sign again to pay the fee yourself.` : refuse(e) });
    A.rerender();
  }
}

// ---------------------------------------------------------------- the Transactions page's entries
// Escrow's entries in the Money group, each shown where this module has
// its screen (`has`) and only once /ops says the chain runs its operation
// (`ops`, opsOf), so the page never offers a screen that can only say it
// doesn't run yet; while /ops is unknown none is listed.
export function escrowEntries(has = hasEscrowScreen, ops = null) {
  const runs = (...names) => !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && names.includes(o.name)));
  const create = runs("ESCROW_CREATE"), act = runs("ESCROW_FUND", "ESCROW_RELEASE", "ESCROW_REFUND", "ESCROW_CANCEL");
  return [
    create && has(NEW_PATH) ? { route: NEW_PATH, glyph: "lock", name: "Hold a payment", line: tr("Escrow holds your money for set payees until a controller releases it, or it comes back. Your wallet signs."), open: true } : null,
    create && has(PRIZE_PATH) ? { route: PRIZE_PATH, glyph: "sparkle", name: "Put up a prize", line: tr("Escrow pays a decision's winners by place once its result is counted. Your wallet signs."), open: true } : null,
    act && has(ESCROW_PATH) ? { route: ESCROW_PATH, glyph: "wallet", name: "Act on an escrow", line: tr("Add to one, pay it out, send it back or cancel it, opened by its ID. The wallet allowed to do it signs."), open: true } : null,
  ].filter(Boolean);
}
