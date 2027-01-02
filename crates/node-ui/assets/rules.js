import { tr } from "./language.js";
// Signing rules and shared accounts (rule version 9): the screens that
// make them, and what an identity's page shows of them.
//
// A shared account is an account of its own whose members approve its
// transactions under rules it stores. An identity may hold the same kind
// of rules over its own wallets. Each rule says how many of the members
// must sign one class of change: spending, the members and the rules
// themselves, and an optional recovery. Stricter rules apply at once;
// looser ones wait 2 days, and a recovery 30, so the current rules'
// signers can cancel them.
//
// Every screen here ends the same way: the node drafts the transaction,
// with room for the co-signers its rule needs, this page checks the draft
// (cosign.js checkRequestTyped, and the body against what was asked), the
// connected wallet signs it first, and it becomes a signing request
// (cosign.js) that the other members sign, in this browser or their own.
// A change one wallet may make alone is sent at once. Every figure comes
// from this validator's own node; nothing is looked up anywhere else.

import { h, icon, btn, getJson, postJson, appTalks, whenHere, copyText, timeMs, opsOpen, walletCap, walletStop } from "./lib.js";
import { sessionLink, discover } from "./grant.js";
import { displayHandle, isAddress, checksumOk, addressWord, amount, feeAmount, parseAmount, keccak256, COVER_BEFORE_SEAT, VALIDATOR_COVER, STOLEN_COVER, coverWith, SEAT_COVER, seatRuleNow, controlRuleNow, ruleKnown } from "./chain.js";
import { myWallet } from "./chainauth.js";
import { layout, nodeNow, refusalOf, signChecked, FEE_NOT_SHOWN } from "./send.js";
import { draftCtx, checkedDraft } from "./wallet-api.js";
import { noteSent, noteTx, spaceOfHeader, nextNonce, heldNumberWait, holdNumber, freeNumbers, reserveNumbers, reserveAt, unsentWait, lineFor, staleWhy, changeWait, waitNote, requestDead, DEAD_WORDS } from "./pending.js";
import {
  ID_API, DESCRIBE, SUBMIT, SIGN_PATH, lc, same, short, normalizeSig, keepRequest, dropRequest, chooseWallet, connectWallet, listen,
  ruleWords, classWords, listWords, checkRequestTyped, effectFailWords, effectLines, submitWords, readError, requestTitle, cos, keptRequests,
  recoveryPersonOf, treeMembers, sendable, aloneWords, DISCARD_WORDS, smallestWords, feeLimitWords, waitWords,
} from "./cosign.js";
import { PROPOSAL_RE, proposeScreen, proposalsList, proposalPage, proposalReads, byProposal, proposalRecordLines } from "./proposals.js";
import { ruleChangesRun, ruleProposalReads, howField, proposalForm } from "./ruleproposal.js";
import { proposeStopScreen, proposeRecoveryScreen, proposesPair, CANCEL_OP, RECOVERY_OP } from "./proposalactions.js";
import { PTDH_REQUEST_OPS } from "./ptdh.js";
import { pastItsDate } from "./wallet-rules.js";
import { policyFit, LATER_RULES } from "./fit.js";
import { revokeBody, expiryWords, hasNoExpiry, collectionName, ALL_COLLECTIONS, walletRulesState } from "./identity.js";
import { IDENTITY_FREED, otherFreed, appointmentCounts } from "./idextras.js";
export { recoveryPersonOf, treeMembers, aloneWords };

// ---------------------------------------------------------------- paths
export const RULES_PATHS = ["/shared", "/shared/create", "/identity/rules", "/identity/rules/cancel", "/identity/rules/add", "/identity/rules/remove", "/identity/recovery"];
const SHARED_RE = /^\/shared\/(0x[0-9a-fA-F]{64})(?:\/(rules|send|cancel|recovery|fund|propose|proposals|propose-rules|propose-stop|propose-recovery))?$/;
export const isRulesPath = (p) => RULES_PATHS.includes(p) || SHARED_RE.test(p) || PROPOSAL_RE.test(p);
const HEAD = "?at=head";
const ZERO32 = "0x" + "0".repeat(64);
const sec = (ms) => Math.floor(Number(ms) / 1000);
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const mayChange = (S) => !(S.session && S.session.admin === false);
// The rule set's figures, until the node says otherwise (rule version 9's
// entry values: P61 3.2's [S]).
export const POLICY_DELAY_MS = 172_800_000;
export const RECOVERY_DELAY_MS = 2_592_000_000;
export const POLICY_FEE_PER_DAY = "10000000000000000000";
export const REJOIN_MS = 86_400_000;
export const MAX_MEMBERS = 16;
// The chain's own figures, as GET ops gives them: how long looser rules
// and a recovery wait, the fees an account with rules may pay in a day
// for transactions its spending rule didn't approve, and a removed
// wallet's wait before it joins another identity.
const opsOf = (S) => (S && S.idv && S.idv.ops) || {};
const msOf = (v, dflt) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : dflt; };
export const policyDelay = (S) => msOf(opsOf(S).policyDelayMs, POLICY_DELAY_MS);
export const recoveryDelay = (S) => msOf(opsOf(S).recoveryDelayMs, RECOVERY_DELAY_MS);
export const feePerDay = (S) => (digits(String(opsOf(S).policyFeePerDay)) ? String(opsOf(S).policyFeePerDay) : POLICY_FEE_PER_DAY);
const rejoinWait = (S) => msOf(opsOf(S).rejoinWaitMs, REJOIN_MS);
// Base units in words: "10 $fake6529".
const coins = (S, units) => `${amount(String(units), { dp: 18 }).replace(/\.?0+$/, "")} ${curOf(S)}`;
// The daily fee allowance, in words, for the rules screens.
export const allowanceWords = (S) => tr`With rules set, fees your session keys spend, and fees your identity's balance pays for changes one wallet makes alone, are capped at ${coins(S, feePerDay(S))} a day.`;
// A wait in words: "a day", "2 days", "an hour", "6 hours".
export function waitText(ms) {
  const HOUR = 3_600_000, DAY = 24 * HOUR;
  if (ms >= DAY && ms % DAY === 0) return ms === DAY ? "a day" : tr`${ms / DAY} days`;
  if (ms >= HOUR && ms % HOUR === 0) return ms === HOUR ? "an hour" : tr`${ms / HOUR} hours`;
  const m = Math.ceil(ms / 60_000);
  return m === 1 ? "a minute" : tr`${m} minutes`;
}
// How long a request stays open: 23 hours, inside the chain's longest
// window (maxValidityMs, a day), so members on other computers have most
// of a day to sign.
export const REQUEST_VALID_MS = 23 * 3_600_000;

// ---------------------------------------------------------------- the policy's flat form
// Node ops and classes (P61 1.9).
export const OP = { MEMBER: 1, ALL: 2, ANY: 3, AT_LEAST: 4 };
export const CLASS = { money: 1, policy: 2, recovery: 3 };
const hex2 = (n) => "0x" + Number(n).toString(16).padStart(2, "0");
// A rule that needs `k` of the members at `idxs`: one MEMBER node each,
// then ALL, ANY or AT_LEAST over them (a single member alone).
export function thresholdNodes(k, idxs) {
  const n = idxs.length;
  const leaves = idxs.map((i) => ({ op: OP.MEMBER, inputs: [], arg: hex2(i) }));
  if (n === 1) return leaves;
  const kk = Math.max(1, Math.min(n, Number(k) || 1));
  const op = kk >= n ? OP.ALL : kk === 1 ? OP.ANY : OP.AT_LEAST;
  return [...leaves, { op, inputs: idxs.map((_, j) => j), arg: op === OP.AT_LEAST ? hex2(kk) : "0x" }];
}
// The body POLICY_SET, RECOVERY_START and SHARED_CREATE take: version 1,
// the members as address words, and each class's rule over all of them.
// `r`: { money, policy, recovery (null for none), wait }, each a k, and
// `wait` the hours a payment waits once approved (null for none). A
// shared wallet's recovery person (`person`) is a member of the recovery
// rule alone, after the others: never one of the signers spending or
// changing the rules. With `wait` the spending rule is a proposal's (1.12):
// its k members' approvals and a DELAY of that many hours, under ALL.
export const OP_DELAY = 6;
export function policyBody(members, r, person = null) {
  const idxs = members.map((_, i) => i);
  const nodes = [];
  for (const [name, c] of Object.entries(CLASS)) {
    if (name === "recovery" && person) { nodes.push({ class: c, op: OP.MEMBER, inputs: [], arg: hex2(members.length) }); continue; }
    if (r[name] == null) continue;
    const run = thresholdNodes(r[name], idxs);
    if (name === "money" && r.wait != null) {
      const top = run.length - 1;
      run.push({ op: OP_DELAY, inputs: [], arg: "0x" + Number(r.wait).toString(16).padStart(8, "0") });
      run.push({ op: OP.ALL, inputs: [top, top + 1], arg: "0x" });
    }
    for (const n of run) nodes.push({ class: c, ...n });
  }
  const all = person ? [...members, person] : members;
  return { version: 1, members: all.map((a) => ({ kind: 1, id: addressWord(a) })), nodes };
}
// A threshold's tree, as the node writes one (policy.rs tree): for words
// before any draft.
export function thresholdTree(k, n) {
  const of = Array.from({ length: n }, (_, i) => ({ op: "member", member: i }));
  if (n === 1) return of[0];
  const kk = Math.max(1, Math.min(n, Number(k) || 1));
  return kk >= n ? { op: "all", of } : kk === 1 ? { op: "any", of } : { op: "atLeast", k: kk, of };
}
// A rule's k when it is a plain threshold over all `n` members, else null.
export function thresholdOf(tree, n) {
  if (!tree) return null;
  if (tree.op === "member") return n === 1 ? 1 : null;
  const of = tree.of || [];
  if (of.length !== n || !of.every((x) => x && x.op === "member")) return null;
  return tree.op === "all" ? n : tree.op === "any" ? 1 : tree.op === "atLeast" ? Number(tree.k) : null;
}

// ---------------------------------------------------------------- the reads
const rv = (S) => S.rv || (S.rv = { shared: {}, wallets: {} });
// `changed()`: app.js draws the page again (its redraw key holds none of
// these), called when what a read sets differs from what it held.
export function rulesReads(S, get, changed = () => {}) {
  const V = rv(S);
  const ids = S.path.startsWith("/identity") || S.path === "/transactions", list = S.path === "/shared";
  // Sets V[k] to x, and asks for a redraw when it changed.
  const put = (k, x) => { const was = JSON.stringify(V[k]); V[k] = x; if (JSON.stringify(x) !== was) changed(); };
  get("chain", "/api/v1/chain", 15000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
  get("chainMe", "/api/v1/chain/me", 60000, (v) => { S.chainMe = v; }, (e) => { if (e && e.status === 404) S.chainMe = null; });
  get("id:ops", `${ID_API}/ops`, 60000, (v) => { const I = S.idv || (S.idv = { tx: {} }); const was = rulesOpen(S); I.ops = v.data; if (rulesOpen(S) !== was) changed(); }, (e) => { if (e && e.status === 404) (S.idv || (S.idv = { tx: {} })).ops = null; });
  // The identity's rules, by its own id once Identity's read names it.
  const id = S.idv && S.idv.mine;
  if (ids && id && id.principalId) {
    const p = lc(id.principalId);
    get(`rules:id:${p}`, `${ID_API}/policy/${p}${HEAD}`, 15000,
      (v) => { put("idErr", null); put("idFor", p); put("id", v.data); },
      (e) => { if (e && e.status === 404) { put("idErr", null); put("idFor", p); put("id", null); } else put("idErr", p); });
  }
  // What this validator's wallet is a member of: a scan of every account's
  // rules, so asked only on Shared wallets, and once a minute.
  const me = myWallet(S);
  if (me && list) {
    get("rules:mine", `${ID_API}/policy/by-member/${lc(me)}${HEAD}`, 60000,
      (v) => { put("mineErr", null); put("mine", v.data); },
      (e) => { if (e && e.status === 404) { put("mineErr", null); put("mine", null); } else put("mineErr", true); });
  }
  proposalReads(S, get, put, changed);
  ruleProposalReads(S, get, put, changed);
  const m = SHARED_RE.exec(S.path);
  if (m) {
    const k = lc(m[1]);
    const set = (x) => { const was = JSON.stringify(V.shared[k]); V.shared[k] = x; if (JSON.stringify(x) !== was) changed(); };
    get(`rules:shared:${k}`, `${ID_API}/shared/${m[1]}${HEAD}`, 10000, (v) => { put("sharedErr", null); set(v.data); }, (e) => { if (e && e.status === 404) set(null); else if (V.shared[k] === undefined) put("sharedErr", k); });
  }
}
// The identity's rules in force: the policy JSON, null for none,
// undefined while unknown.
export function identityRules(S) {
  const V = S.rv || {};
  const id = S.idv && S.idv.mine;
  if (!id || V.id === undefined || V.idFor !== lc(id.principalId)) return undefined;
  return V.id && V.id.policy ? V.id : null;
}
// Whether the last read of the identity's rules failed with none held, and
// the words each screen says then (6529.io's identity page says the same).
export const ID_RULES_UNREAD = "This page couldn't read your signing rules. It asks again in a moment.";
export function rulesReadFailed(S) {
  const V = S.rv || {};
  const id = S.idv && S.idv.mine;
  return !!id && identityRules(S) === undefined && V.idErr === lc(id.principalId);
}
export const rulesInForce = (S) => !!identityRules(S);
// Whether the chain runs signing rules yet (GET ops lists POLICY_SET).
export const rulesOpen = (S) => opsOpen(S, "POLICY_SET");

// Small reads a form needs, asked once and kept a minute.
export function asked(S, A, key, load, ttl = 60000) {
  const F = flowOf(S), now = Date.now();
  const v = F.ask[key];
  if (v && "at" in v && now - v.at < ttl) return v.value;
  if (v && v.busy) return v.value;
  F.ask[key] = { busy: true, value: v ? v.value : undefined };
  load().then((value) => { F.ask[key] = { at: Date.now(), value }; A.rerender(); }, () => { F.ask[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return v ? v.value : undefined;
}
// What the chain says of a wallet: { proven, boundTo, accounts }, "?" when
// the node didn't say, undefined while asked.
function walletOf(S, A, a) {
  return asked(S, A, `w:${lc(a)}`, () => getJson(`${ID_API}/policy/wallet/${lc(a)}${HEAD}`).then((r) => r.data || "?"));
}
// Whether a wallet has its own approval rules on 6529: the Wallet tab's
// wallets and MetaMask wallets protected there, whose wallet rules the
// chain keeps (GET /wallets/{W}; their signers include passkeys or a
// recovery code, key types 6 and 5, which the route doesn't name). Such a
// wallet can't be a shared wallet's member or recovery person: a shared
// wallet's requests are signed here in a browser wallet (cosign.js), and
// its own rules' other signers can't sign them. The words were agreed on
// 2 Dec, one text for both kinds, since the page can't tell them
// apart. true, false (no rules: a 404 whose code is
// no_rules), "?" when the node didn't say, undefined while asked.
export const PASSKEY_MEMBER_WORDS = "This wallet has its own approval rules on 6529, so it can't approve for a shared wallet yet and can't be a member. Choose a wallet without its own rules, such as one a wallet app in your browser holds alone.";
export const PASSKEY_PERSON_WORDS = "This wallet has its own approval rules on 6529, so it can't approve for a shared wallet yet and can't be the recovery person. Choose a wallet without its own rules, such as one a wallet app in your browser holds alone.";
export function signsWithPasskey(S, A, a) {
  return asked(S, A, `pk:${lc(a)}`, async () => {
    const r = await fetch(`${ID_API}/wallets/${lc(a)}${HEAD}`, { credentials: "same-origin", cache: "no-store" });
    let body = null;
    try { body = await r.json(); } catch (_) { body = null; }
    if (r.ok) return !!(body && body.data && body.data.policy && Array.isArray(body.data.policy.members) && body.data.policy.members.length);
    // only the route's own "no rules" answer says so: any other 404 (a
    // node without the route, say) didn't
    return r.status === 404 && body && body.error && body.error.code === "no_rules" ? false : "?";
  });
}
// A shared wallet's member or recovery person, as the chain must take it:
// a wallet without its own approval rules, and that has signed on the
// chain. `who` names it in the proven words. A note [kind, words], or null.
function sharedMemberNote(S, A, a, who) {
  const pk = signsWithPasskey(S, A, a);
  if (pk === true) return ["bad", who === "the recovery person" ? PASSKEY_PERSON_WORDS : PASSKEY_MEMBER_WORDS];
  const w = walletOf(S, A, a);
  if (pk === undefined || w === undefined) return ["dim", tr("Checking…")];
  if (pk === "?") return ["dim", tr("This validator didn't say how this wallet signs.")];
  if (w === "?") return ["dim", tr("This validator didn't say whether it has signed on the chain.")];
  if (!w.proven) return ["bad", tr`It has never signed anything on the 6529 chain, so it can't be ${who} yet. Send any transaction from that wallet first.`];
  return null;
}
export function identityOfWallet(S, A, a) {
  return asked(S, A, `i:${lc(a)}`, () => getJson(`${ID_API}/identities/by-wallet/${lc(a)}${HEAD}`).then((r) => r.data || "?", (e) => (e && e.status === 404 ? false : "?")));
}

// ---------------------------------------------------------------- the flow
export const flowOf = (S) => S.rf || (S.rf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: null });
const busy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);

// The shared accounts this browser has opened or made, so a creator who is
// no member finds the account again.
const SEEN_KEY = "validator.shared.seen";
export function seenShared() { try { const v = JSON.parse(window.localStorage.getItem(SEEN_KEY) || "[]"); return Array.isArray(v) ? v.filter((x) => /^0x[0-9a-f]{64}$/.test(x)) : []; } catch (_) { return []; } }
export function rememberShared(id) {
  const all = [lc(id), ...seenShared().filter((x) => x !== lc(id))].slice(0, 50);
  try { window.localStorage.setItem(SEEN_KEY, JSON.stringify(all)); } catch (_) { /* storage off */ }
}

// The members this browser knows for each shared wallet: those of the
// rules it signed here (a shared wallet it made, rules it changed or a
// recovery it started), never the node's read of them. A member the read
// names that isn't among them is flagged on the form before anyone signs,
// so one slipped in stands out.
const MEMBERS_KEY = "validator.shared.members";
function membersRecord() { try { const v = JSON.parse(window.localStorage.getItem(MEMBERS_KEY) || "{}"); return v && typeof v === "object" && !Array.isArray(v) ? v : {}; } catch (_) { return {}; } }
export function knownSharedMembers(id) {
  const l = membersRecord()[lc(id)];
  return Array.isArray(l) ? l.filter((a) => isAddress(a)).map(lc) : [];
}
export function rememberSharedMembers(id, addrs) {
  if (!/^0x[0-9a-f]{64}$/.test(lc(id))) return;
  const all = membersRecord();
  all[lc(id)] = [...new Set([...knownSharedMembers(id), ...(addrs || []).filter((a) => isAddress(a)).map(lc)])].slice(0, 64);
  const keys = Object.keys(all);
  for (const k of keys.slice(0, Math.max(0, keys.length - 50))) if (k !== lc(id)) delete all[k];
  try { window.localStorage.setItem(MEMBERS_KEY, JSON.stringify(all)); } catch (_) { /* storage off */ }
}
export const UNSEEN_MEMBER = "Your validator lists this wallet as a member, but this browser has no record of it. Check the address with the other members before you sign.";
export const UNSEEN_PERSON = "Your validator lists this wallet as the recovery person, but this browser has no record of it. Check the address with the other members before you sign.";
// A form field's address the read put there and this browser doesn't know
// for the shared wallet (prefillShared's `prefilled` and `known`).
const unseen = (f, a) => !!a && Array.isArray(f.prefilled) && f.prefilled.includes(a) && !(f.known || []).includes(a);

// ---------------------------------------------------------------- the pages
export function rulesPage(S, A) {
  const p = S.path;
  const ident = p.startsWith("/identity");
  const top = ident ? { on: "identity", crumb: tr("Identity") } : { on: "transactions", crumb: tr("Shared wallets") };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.idpage.rulespage", kids)), tab: ident ? "identity" : "transactions", title: ident ? tr("Signing rules") : tr("Shared wallets") });
  const c = S.chain;
  if (c === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (c === null) return wrap(answer(tr("Signing rules aren't here yet."), tr("This release of the validator doesn't run the 6529 chain.")));
  if (c.state === "off" || c.state === "stopped") return wrap(answer(ident ? tr("Signing rules") : tr("Shared wallets"), tr("The 6529 chain isn't running on this computer, so it can't show them now.")));
  if (S.idv && S.idv.ops === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (!rulesOpen(S)) return wrap(answer(ident ? tr("Signing rules aren't open yet.") : tr("Shared wallets aren't open yet."), tr("They open with a chain update.")));
  if (ident) {
    const id = S.idv && S.idv.mine;
    if (!id) return wrap(S.idv && S.idv.mine === null ? answer(tr("Signing rules"), tr("This wallet has no identity yet."), h("div.btns", btn(tr("Go to Identity"), { href: "/identity" }))) : h("p.loading", tr("Reading the 6529 chain…")));
    const R = identityRules(S);
    if (R === undefined) return wrap(rulesReadFailed(S) ? answer(tr("Signing rules"), ID_RULES_UNREAD) : h("p.loading", tr("Reading the identity's signing rules…")));
    return wrap(identityScreen(S, A, id, R));
  }
  if (p === "/shared") return wrap(sharedList(S, A));
  if (p === "/shared/create") return wrap(createScreen(S, A));
  const pm = PROPOSAL_RE.exec(p);
  if (pm) return wrap(proposalPage(S, A, lc(pm[1])));
  const m = SHARED_RE.exec(p);
  const acct = (S.rv && S.rv.shared || {})[lc(m[1])];
  if (acct === undefined) return wrap((S.rv && S.rv.sharedErr) === lc(m[1]) ? answer(tr("Shared wallet"), tr("This validator couldn't read the shared wallet. It asks again in a moment.")) : h("p.loading", tr("Reading the shared wallet…")));
  if (acct === null) return wrap(answer(tr("No such shared wallet here."), tr("This validator has no shared wallet with that ID."), h("div.btns", btn(tr("Shared wallets"), { href: "/shared", cls: "btn-ghost" }))));
  rememberShared(m[1]);
  if (!m[2]) return wrap(sharedView(S, A, acct));
  return wrap(sharedScreen(S, A, acct, m[2]));
}
function answer(title, lede, extra) {
  return h("div.idanswer", { "data-answer": "" }, h("h1.h1.mb12", title), h("p.lede", lede), extra ? h("div.mt24", extra) : null);
}

// What signing rules do for the validator, on the screen that sets or
// changes them: before rule version 12 they leave it out (0.31.1, the
// safety auditor: chain.js COVER_BEFORE_SEAT); from 12 they choose it
// (chain.js SEAT_COVER); with the rule version not read, only what holds
// either way (RULES_COVER_UNSURE), as Identity's rules say it.
export const coverNote = (cls = "", S = null) => h(`div.fnote.covernote${cls}`, icon("info", "g"), h("span",
  !ruleKnown(S && S.chain) ? coverText(RULES_COVER_UNSURE) : seatRuleNow(S.chain) ? SEAT_COVER : coverText(COVER_BEFORE_SEAT)));
// Identity's signing rules in plain words: with none, two lines open and
// the rest behind a fold; the validator's note there in its plain form.
// Before the identity control rule (rule version 11, chain.js
// controlRuleNow) any one wallet signs each change; under it a join,
// another wallet's removal and the first rules need the long-standing
// wallets (chain-exec control.rs:5-27), as 6529.io's identity page says.
export const RULES_NONE = "None. Any one wallet of this identity signs each change.";
export const RULES_NONE_CONTROL = "None. Each wallet signs on its own, but adding or removing another wallet needs your long-standing wallets.";
export const RULES_HOW = "How signing rules work";
export const RULES_FIRST = "A wallet can remove only itself, and money at its own address stays its to spend. Every wallet signs the first rules, so set them while you hold every wallet.";
// Under the control rule a wallet still takes itself out alone (it isn't
// a control change, control.rs:5-6); more than half of the long-standing
// wallets apply the first rules at once, fewer wait and any long-standing
// wallet can cancel them (control.rs:19-27, chain-tx rules.rs:2862-2869).
export const RULES_FIRST_CONTROL = "A wallet can take itself out on its own, and money at its own address stays its to spend. Your long-standing wallets set the first rules: signed by more than half of them, the rules apply at once; signed by fewer, they wait, and any long-standing wallet can cancel them.";
// The words with no rules in force when neither read says whether the
// control rule runs: what holds with it and without it.
export const RULES_NONE_UNSURE = "None.";
export const RULES_FIRST_UNSURE = "A wallet can take itself out on its own, and money at its own address stays its to spend.";
export const RULES_NONE_SUB_UNSURE = "Set them to choose which wallets must sign each kind of change.";
// Whether the control rule decides for an identity with no rules in force,
// for the words only: true, false, or null when the page can't tell.
// - On a screen with the control read (`ctl`, from controlOf): its
//   controlRule. While that read is missing, rule version 11 or later says
//   the rule runs; nothing else is taken from the rule version, so the
//   words from before the rule never stand in for a missing read.
// - Sign never goes by this: such a screen holds Sign until its read is in
//   (controlHeld).
export const controlRead = (ctl) => !!(ctl && typeof ctl === "object");
export const controlDecides = (S, ctl) => (controlRead(ctl) ? !!ctl.controlRule : controlRuleNow(S && S.chain) ? true : null);
export const controlHeld = (ctl) => !controlRead(ctl);
// On a screen without the control read: GET /chain's rule version, null
// while it isn't read.
export const controlByChain = (S) => (ruleKnown(S && S.chain) ? controlRuleNow(S.chain) : null);
const byChain = (S, on, off, unsure) => { const c = controlByChain(S); return c ? on : c === false ? off : unsure; };
export const rulesNone = (S) => byChain(S, RULES_NONE_CONTROL, RULES_NONE, RULES_NONE_UNSURE);
export const rulesFirst = (S) => byChain(S, RULES_FIRST_CONTROL, RULES_FIRST, RULES_FIRST_UNSURE);
// The control rule's view of identity p (GET identities/{p}/control, the
// node's own route; chain-api reads.rs:998-1062): { controlRule, decides,
// wallets [{ wallet, standing }], seniors, atOnceSigners,
// memberChangeDelayMs, pending }, "?" when the node didn't say, undefined
// while asked.
export function controlOf(S, A, p) {
  if (!p) return undefined;
  return asked(S, A, `ctl:${lc(p)}`, () => getJson(`${ID_API}/identities/${lc(p)}/control${HEAD}`).then((r) => (r && r.data && typeof r.data === "object" && !Array.isArray(r.data) ? r.data : "?")), 30000);
}
// Whether wallet w is long-standing (senior) in a control read.
export const longStanding = (ctl, w) => !!(ctl && typeof ctl === "object" && (ctl.wallets || []).some((x) => x && same(x.wallet, w) && x.standing === "senior"));
export const CONTROL_READING = "Checking which of your identity's wallets are long-standing…";
export const CONTROL_UNREAD = "This page couldn't read which of your identity's wallets are long-standing. It asks again in a moment.";
// What rules do for the validator, on Identity's signing rules and the
// control tab: before rule version 12 the auditor's words (chain.js
// COVER_BEFORE_SEAT); from 12, where rules make naming the validator a
// POLICY change (chain-exec validator_seat.rs:6-14), both cases as the
// validator's page says them (VALIDATOR_COVER); with the rule version not
// read, only what holds either way. Each ends with STOLEN_COVER.
export const RULES_COVER = COVER_BEFORE_SEAT;
export const RULES_COVER_SEAT = VALIDATOR_COVER;
const ANY_WALLET_SEATS = "Without signing rules, any wallet in your identity can start a validator and take your validator's place and awards from the next day.";
export const RULES_COVER_UNSURE = `${ANY_WALLET_SEATS} ${STOLEN_COVER}`;
export const rulesCoverWords = (S) => (!ruleKnown(S && S.chain) ? RULES_COVER_UNSURE : seatRuleNow(S.chain) ? RULES_COVER_SEAT : RULES_COVER);
// A cover note's words with its last ones, How keys work's stolen-wallet
// answer, as the link to it (chain.js STOLEN_GUIDE, coverWith).
export const coverText = (t) => coverWith(h, t);
const rulesCover = (S, cls = "") => h(`div.fnote.covernote${cls}`, icon("info", "g"), h("span", coverText(rulesCoverWords(S))));
// Under no rules, what rules do against one stolen wallet: a change of
// wallets is a POLICY change, signed by bound members by the minimal-set
// rule (chain-tx envelope.rs:1186-1198, shared.rs:803-806), so one wallet
// signs it alone only where the POLICY rule holds with it alone; a wallet
// no rule names still takes only itself out (envelope.rs:1086-1102).
// The first rules' caption: the node's reading of the draft asks every
// wallet of the identity (chain-api policy.rs:783-785), so this page
// needs each to sign, though the chain doesn't; under the control rule
// each must be long-standing too (firstNotLongStanding).
export const FIRST_NEEDS_ALL = "This page needs every wallet of the identity to sign the first rules. A lost wallet, or a contract wallet that can't sign, stops it. Set them early, while you hold every wallet.";
export const FIRST_NEEDS_ALL_CONTROL = "This page needs every wallet of the identity to sign the first rules, and each must be long-standing. A lost wallet, or a contract wallet that can't sign, stops it. Set them while you hold every wallet.";
export const RULES_STOLEN = "With signing rules, one stolen wallet can add or remove other wallets only if your rules let it sign those changes alone.";
// Under rules in force from rule version 12 they choose the validator
// (chain.js SEAT_COVER): RULES_COVER would say the opposite.
export const RULES_SEAT = "Your signing rules choose which wallet's validator stands for your identity. Until you choose, the validator of an identity with one wallet counts, and with two or more wallets none counts.";
const rulesSeat = (cls = "") => h(`div.fnote.covernote${cls}`, icon("info", "g"), h("span", RULES_SEAT));

// ---------------------------------------------------------------- rules in words
// A policy (the node's JSON) as rows: [class words, rule words].
export function ruleRows(policy, kind, names) {
  if (!policy) return [];
  return (policy.rules || []).map((r) => [classWords(r.class, kind), upFirst(ruleWords(r.tree, policy.members, names))]);
}
const upFirst = (t) => (t ? t.charAt(0).toUpperCase() + t.slice(1) : t);
export const nameOf = (S) => { const me = lc(myWallet(S)); const acct = flowOf(S).account; return (a) => (same(a, me) ? `${short(a)} (this validator)` : same(a, acct) ? `${short(a)} (connected)` : null); };
function rulesCard(S, policy, kind) {
  // a shared wallet's recovery person, named as such
  const person = kind === "shared" ? recoveryPersonOf(policy) : null;
  const base = nameOf(S);
  const names = (a) => base(a) || (person && same(a, person) ? `${short(a)} (recovery person)` : null);
  const rows = ruleRows(policy, kind, names);
  return h("dl.kv.words.rulekv", rows.map(([k, v]) => [h("dt", k), h("dd", v)]),
    !policy.recovery ? [h("dt", tr("Recovery")), h("dd", tr("None."))] : null);
}
// The waiting card's words: with the date it applies, or, past it while
// the network checks the wallets that signed it, none.
export function waitingCardWords(w, now) {
  if (pastItsDate(w, now)) {
    return w.kind === "recovery" ? tr("A recovery waits. Its members and rules replace these once the network has checked the wallets that signed it, unless a member cancels it first.")
      : tr("Looser rules wait. They apply once the network has checked the wallets that signed them, unless a member cancels them first.");
  }
  const when = whenHere(sec(w.appliesAtMs));
  return w.kind === "recovery" ? tr`A recovery waits. Its members and rules replace these on ${when} unless a member cancels it.`
    : tr`Looser rules wait. They apply on ${when} unless a member cancels them.`;
}
// The change waiting on an account, in words, with its Cancel; for a
// shared wallet whose members stop it by proposal (rule version 15), a link
// to propose stopping it (`proposeHref`).
function waitingCard(S, A, R, kind, cancelHref, proposeHref = null) {
  const w = R && R.pending;
  if (!w) return null;
  const words = waitingCardWords(w, nodeNow(S));
  return h("div.card.you.rulewait.mt16", { role: "status" },
    h("p.statehead", icon("clock", "g"), h("span", h("b", words))),
    rulesCard(S, w.policy, kind),
    mayChange(S) ? h("div.btns.mt12", btn(w.kind === "recovery" ? tr("Cancel the recovery") : tr("Cancel the change"), { href: cancelHref, cls: "btn-sm btn-ghost" }),
      proposeHref ? btn(tr("Propose stopping it"), { href: proposeHref, cls: "btn-sm btn-ghost" }) : null) : null);
}

// The signing requests this browser holds for an account, each a link to
// its page: who still signs is there.
function requestsHere(S, principal) {
  const rs = keptRequests(nodeNow(S), principal);
  if (!rs.length) return null;
  return h("div.rulereqs.mt16", h("span.label", tr("Waiting for signatures in this browser")),
    h("ul.card.txp-list", rs.map((r) => h("li", h("a.txp-row", { href: `${SIGN_PATH}/${r.txId}`, "data-nav": "" },
      h("span.txp-m", h("b", r.what || tr("A signing request")), h("span.sub", requestDead(S, r) ? DEAD_WORDS : tr`${r.sigs.length} ${r.sigs.length === 1 ? "signature" : "signatures"} so far.${timeMs(r.until) === null ? "" : ` Runs out ${whenHere(sec(r.until))}.`}`)),
      icon("arrow", "g chev"))))));
}

// The identity page's section (identity.js mainView): the rules in force
// or that there are none, a waiting change with its date and Cancel.
export function rulesSection(S, A, id) {
  if (!rulesOpen(S)) return null;
  const R = identityRules(S);
  // shared wallets and requests, reached from here until Transactions
  // lists them
  const more = h("p.m0.mt12.rulemore", h("a.idm-more", { href: "/shared", "data-nav": "" }, tr("A shared wallet needs more than one person to sign"), icon("arrow", "g")), " ", h("a.idm-more", { href: SIGN_PATH, "data-nav": "" }, tr("Sign a request someone sent you"), icon("arrow", "g")));
  if (R === undefined) {
    return rulesReadFailed(S) ? h("section.section.idsec.rulesec", h("div.idsechead", h("h2.sechead", tr("Signing rules"))),
      h("div.card.idcard", h("p.small.m0", ID_RULES_UNREAD)), more) : null;
  }
  const can = mayChange(S);
  const head = h("div.idsechead", h("h2.sechead", tr("Signing rules")),
    can ? btn(R ? tr("Change") : tr("Set signing rules"), { href: "/identity/rules", cls: "btn-sm btn-ghost" }) : null);
  if (!R) {
    // two lines open, the rest in two short paragraphs behind a fold
    return h("section.section.idsec.rulesec", head, h("div.card.idcard",
      h("p.small.m0", rulesNone(S)),
      h("p.cap.m0.mt8", RULES_STOLEN),
      h("details.how.mt8", { "data-key": "how:rules:none" }, h("summary", RULES_HOW),
        // the note after it ends with the way to How keys work's
        // stolen-wallet answer, the one link here
        h("p.cap.m0.coverway", rulesFirst(S)),
        rulesCover(S, ".mt8"))), more);
  }
  // the identity's wallets its rules don't name: they sign only what no
  // rule governs (its profile, handle, ratings)
  const outside = (id.wallets || []).filter((w) => !(R.policy.members || []).some((m) => same(m.address, w)));
  const alone = aloneWords(R.policy, "identity");
  return h("section.section.idsec.rulesec", head, h("div.card.idcard",
    rulesCard(S, R.policy, "identity"),
    alone ? h("div.fnote.warn.mt8", icon("alert", "g"), h("span", alone)) : null,
    outside.length ? h("p.cap.m0.mt8", tr`Not in these rules: ${listWords(outside.map(short))}. ${outside.length === 1 ? tr("It signs") : tr("They sign")} only changes no rule covers, such as the profile or a rating.`) : null,
    seatRuleNow(S.chain) ? rulesSeat(".mt8") : rulesCover(S, ".mt8"),
    // Add a wallet stops at the most (lib.js walletStop), as Wallets does
    can ? h("div.btns.mt12", (id.wallets || []).length < walletStop(S) ? btn(tr("Add a wallet"), { href: "/identity/rules/add", cls: "btn-sm btn-ghost", icon: "plus" }) : null, btn(tr("Remove a wallet"), { href: "/identity/rules/remove", cls: "btn-sm btn-ghost" }),
      R.policy.recovery ? btn(tr("Start a recovery"), { href: "/identity/recovery", cls: "btn-sm btn-quiet" }) : null) : null),
  waitingCard(S, A, R, "identity", "/identity/rules/cancel"),
  requestsHere(S, id.principalId), more);
}
// ---------------------------------------------------------------- warnings
// What a set of rules risks, in words: one member alone meeting the rule
// for the members and rules, a rule no lost key can be survived under, no
// recovery. `o`: { n, money, policy, recovery (null for none), kind }.
export function ruleWarnings(o) {
  const out = [];
  const { n, kind } = o;
  // a shared wallet's recovery is its recovery person
  const recovers = o.recovery != null || !!o.person;
  const addOne = kind === "shared" ? "Add a recovery person." : "Add one.";
  // one wallet alone meets the rule for the wallets and the rules: one
  // member, or any one of several
  if (n >= 1 && Number(o.policy) === 1) {
    out.push(kind === "identity" ? tr`${n === 1 ? "That one wallet" : "One wallet"} alone can change these rules and add or remove wallets. Anyone who steals it can too.`
      : tr`${n === 1 ? "That one member" : "One member"} alone can change the members and rules. Anyone who steals that key can too.`);
  }
  if (n === 2 && Number(o.policy) === 2 && !recovers) {
    out.push(kind === "identity" ? tr("Both wallets must sign changes to these rules. If you lose either key, only a recovery rule gets you back in. Add one.")
      : tr`Both members must sign changes to the rules. If either key is lost, only a recovery gets the wallet back. ${addOne}`);
  } else if (n > 2 && Number(o.policy) === n && !recovers) {
    out.push(tr`All ${n} must sign changes to the rules. If one key is lost, only a recovery gets ${kind === "identity" ? "you" : "the wallet"} back. ${addOne}`);
  }
  if (kind === "shared" && !recovers) {
    const k = Number(o.policy);
    out.push(k === 1 ? tr("With no recovery person, if every member's key is lost, the wallet is locked for good.") : tr`With no recovery person, if fewer than ${k} members can still sign, the wallet is locked for good.`);
  }
  if (o.recovery != null && Number(o.recovery) < Number(o.policy)) {
    out.push(tr`A recovery needs fewer signatures than changing the rules. ${Number(o.recovery)} ${Number(o.recovery) === 1 ? "member" : "members"} can start one; the others have ${waitText(o.recoveryMs || RECOVERY_DELAY_MS)} to cancel it.`);
  }
  return out;
}

// ---------------------------------------------------------------- the rules editor
// Members and a k for each rule. `f`: the form's state; `members`: the
// addresses; `kind`: "identity" or "shared". Returns { fields, r: {money,
// policy, recovery} }.
function pick(n, k, dflt) { const v = Number(k); return Number.isInteger(v) && v >= 1 && v <= n ? v : dflt; }
function ruleChooser(C, f, key, label, n, dflt) {
  const { A, busy: locked } = C;
  if (n === 1) return h("div.fld", h("span.fl", h("span.flname", label)), h("p.small.m0", tr("The one member.")));
  const k = pick(n, f[key], dflt);
  const chip = (v, words) => h("button", { type: "button", class: `idchip${k === v && f[`${key}Custom`] !== true ? " on" : ""}`, "aria-pressed": k === v && f[`${key}Custom`] !== true ? "true" : "false", disabled: locked, onclick: () => { f[key] = v; f[`${key}Custom`] = false; A.rerender(); } }, words);
  const presets = [[1, n === 1 ? "That one" : "Any one"]];
  if (n >= 3) presets.push([2, `Any 2 of ${n}`]);
  if (n >= 2) presets.push([n, n === 2 ? "Both" : `All ${n}`]);
  const custom = f[`${key}Custom`] === true || !presets.some(([v]) => v === k);
  return h("div.fld", h("span.fl", h("span.flname", label)),
    h("div.idchips", presets.map(([v, w]) => chip(v, w)),
      n > 3 ? h("button", { type: "button", class: `idchip${custom ? " on" : ""}`, "aria-pressed": custom ? "true" : "false", disabled: locked, onclick: () => { f[`${key}Custom`] = true; A.rerender(); } }, tr("Choose")) : null),
    custom && n > 3 ? h("span", { class: `inp mt8${locked ? " locked" : ""}` }, h("input.v", { type: "number", min: "1", max: String(n), step: "1", value: String(k), disabled: locked, "aria-label": `${label}: how many`, oninput: (e) => { f[key] = Number(e.target.value); A.rerender(); } }), h("span.unit", `of ${n}`)) : null);
}
// How a shared wallet's payments go, where the chain runs proposals
// (rule version 10): members sign one transaction together, or approve a
// proposal over time and the payment waits `waitDays` after the rule is
// met. Until members can approve with wallets of their own rules, only
// wallets that sign with one Ethereum key approve.
export const WAIT_DAYS = 2;
// The longest wait the form offers: 14 days, and never more than a
// proposal's longest window (the node's maxProposalMs) less a week to
// approve. The wait starts at the first send after the approvals, and a
// proposal ends unpaid at its closing time (chain-exec handlers/proposal.rs),
// so the approvals and the wait must both finish before it closes.
export const WAIT_DAYS_PIN = 14;
export const APPROVE_DAYS = 7;
const DAY_MS = 86_400_000;
export function waitDaysMax(S) {
  const most = Number(opsOf(S).maxProposalMs);
  const room = Number.isFinite(most) && most > 0 ? Math.floor((most - APPROVE_DAYS * DAY_MS) / DAY_MS) : WAIT_DAYS_PIN;
  return Math.max(0, Math.min(WAIT_DAYS_PIN, room));
}
export const APPROVE_FOR_NOW = "For now, only members whose wallets sign with one Ethereum key, in a wallet app, can approve. A member who later adds signing rules to its own wallet can no longer approve.";
export const BOTH_BEFORE_CLOSE = "The approvals and the wait must both finish before the proposal closes.";
export const NO_AWARDS = "While payments go by proposal, the shared wallet can't claim awards or change where they go: a proposal carries only a payment.";
const proposalsRun = (S) => (opsOf(S).ops || []).some((o) => o && o.name === "PROPOSAL_CREATE");
function waitDays(f, most) { const v = Number(f.waitDays); return Number.isInteger(v) && v >= 1 && v <= most ? v : null; }
export function rulesEditor(C, f, members, kind, o = {}) {
  const n = members.length;
  const shared = kind === "shared";
  const run = proposalsRun(C.S);
  const most = waitDaysMax(C.S);
  // a wait this screen can offer: proposals run, and stay open long enough
  // for a day's wait after a week of approvals (maxProposalMs of 8 days)
  const offer = run && most >= 1;
  // the wait the shared wallet has now (prefillShared): kept as it is,
  // never dropped, unless the holder sets whole days here
  const keptHours = shared && f.waitHours != null && !f.waitTouched ? Number(f.waitHours) : null;
  const overTime = shared && !!f.overTime && (offer || keptHours != null);
  const days = overTime && offer ? waitDays(f, most) : null;
  const wait = days != null ? days * 24 : overTime ? keptHours : null;
  // a spending rule with a time or weight condition this form can't keep:
  // anything but its approvals and one wait
  const unkept = shared && f.moneyOdd ? f.moneyOdd : null;
  const r = {
    money: pick(n, f.money, Math.min(2, n)),
    policy: pick(n, f.policy, n >= 3 ? 2 : n),
    // an identity's recovery: some of its own wallets; a shared wallet's:
    // a recovery person (personField)
    recovery: f.recoveryOn && !shared ? pick(n, f.recovery, 1) : null,
    wait,
  };
  const names = o.names || (() => null);
  const list = members.map((a, i) => ({ index: i, address: a }));
  const say = (k) => `${upFirst(ruleWords(thresholdTree(k, n), list, names))} ${n === 1 || Number(k) === 1 ? "signs" : "sign"}.`;
  const sayOverTime = (k) => `${upFirst(ruleWords({ op: "all", of: [thresholdTree(k, n), { op: "delay", hours: wait || WAIT_DAYS * 24 }] }, list, names))}.`;
  const chip = (on, words, set) => h("button", { type: "button", class: `idchip${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: C.busy, onclick: () => { set(); C.A.rerender(); } }, words);
  const P = shared && f.recoveryOn && !o.noRecovery ? personField(C, f, members) : null;
  // who can cancel a payment while it waits: the rule for changing the
  // members and rules (POLICY_CANCEL kind 3)
  const cancels = ruleWords(thresholdTree(r.policy, n), list, names);
  const how = shared && (offer || keptHours != null) ? [
    offer ? h("div.fld", h("span.fl", h("span.flname", tr("How payments go"))),
      h("div.idchips", chip(!overTime, tr("Members sign together"), () => { f.overTime = false; }),
        chip(overTime, tr("Members approve over time"), () => { f.overTime = true; if (f.waitDays == null && f.waitHours == null) f.waitDays = WAIT_DAYS; }))) : null,
    overTime && offer ? h("div.fld", h("span.fl", h("span.flname", tr("Payments wait"))),
      h("span", { class: `inp${C.busy ? " locked" : ""}` }, h("input.v", { type: "number", min: "1", max: String(most), step: "1", value: f.waitDays == null ? "" : String(f.waitDays), disabled: C.busy, "aria-label": tr("Payments wait: days"), oninput: (e) => { f.waitDays = Number(e.target.value); f.waitTouched = true; C.A.rerender(); } }), h("span.unit", tr("days before they can go"))),
      wait == null ? h("p.fielderr", icon("alert", "g"), tr`A whole number of days, 1 to ${most}.`) : null) : null,
    overTime && keptHours != null && days == null ? h("p.cap.m0", tr`Payments wait ${waitWords(keptHours)} now. ${offer ? tr("That stays as it is unless you set whole days above.") : run ? tr("Proposals on this validator close too soon for a wait to be set here, so this screen keeps that as it is.") : tr("This validator doesn't run proposals, so this screen keeps that as it is.")}${keptHours > most * 24 ? tr(" A wait this long can leave no time to send a payment before its proposal closes.") : ""}`) : null,
    overTime ? h("p.cap.m0", tr`Members approve a proposed payment over time, each when they can. Once enough have approved, anyone can start its wait; when the wait is over, anyone can send it. During the wait, ${cancels} can cancel it. ${BOTH_BEFORE_CLOSE} ${NO_AWARDS} ${APPROVE_FOR_NOW}`) : null,
  ] : [];
  const fields = n ? [
    how,
    ruleChooser(C, f, "money", overTime ? "Approvals a payment needs" : classWords("money", kind), n, r.money),
    h("p.cap.m0.rulesay", overTime ? sayOverTime(r.money) : say(r.money)),
    ruleChooser(C, f, "policy", classWords("policy", kind), n, r.policy),
    h("p.cap.m0.rulesay", say(r.policy)),
    o.noRecovery ? null : h("div.fld", h("span.fl", h("span.flname", tr("Recovery"))),
      h("div.idchips", chip(!f.recoveryOn, tr("None"), () => { f.recoveryOn = false; }), chip(!!f.recoveryOn, shared ? tr("Add a recovery person") : tr("Add a recovery rule"), () => { f.recoveryOn = true; }))),
    f.recoveryOn && !o.noRecovery && !shared ? [ruleChooser(C, f, "recovery", "Who can start a recovery", n, r.recovery), h("p.cap.m0.rulesay", tr`${upFirst(ruleWords(thresholdTree(r.recovery, n), list, names))} can start one. It applies after ${waitText(recoveryDelay(C.S))} unless it is cancelled.`)] : null,
    P ? P.fields : null,
  ] : [];
  return { fields, r, person: P ? P.person : null, ok: (!P || P.ok) && (!overTime || wait != null), unkept };
}
// A spending rule this screen can't keep, in words: `kept` names what
// the screen does about it.
export function unkeptWords(u, kept) {
  return tr`This shared wallet's spending rule has a time or weight condition this screen can't keep. ${kept}`;
}
const UNKEPT_CHANGE = "So it doesn't change these rules: the rules stay as they are.";
export const UNKEPT_RECOVERY = "After this recovery, the members sign payments together, with no condition.";
// A shared wallet's recovery person: one address, not a member. It can't
// spend or change the rules; it can start a recovery, which replaces the
// members and rules after the chain's wait unless the members cancel it.
// What that costs the members: while a recovery waits no looser rules,
// and the fees of what the spending rule didn't approve, up to the
// chain's daily allowance, from the shared wallet.
function personField(C, f, members) {
  const { S, A } = C;
  const raw = String(f.person || "").trim(), a = lc(raw);
  let n = null;
  if (!a) n = ["dim", "One wallet you trust, such as a friend's or a second wallet of your own."];
  else if (!isAddress(a)) n = ["bad", "An address is 0x and 40 letters or digits."];
  else if (!checksumOk(raw)) n = ["bad", "One letter's case is wrong. Check the address where you copied it."];
  else if (/^0x0{40}$/.test(a)) n = ["bad", "That's the zero address."];
  else if (members.some((m) => same(m, a))) n = ["bad", "That wallet is a member. The recovery person is someone else."];
  else n = sharedMemberNote(S, A, a, "the recovery person");
  const ok = !!a && !n;
  const flag = ok && unseen(f, a) ? h("div.fnote.warn", icon("alert", "g"), h("span", UNSEEN_PERSON)) : null;
  const fields = h("label.fld", h("span.fl", h("span.flname", tr("Recovery person"))),
    h("span", { class: `inp addr${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "0x…", value: f.person || "", disabled: C.busy, "aria-label": tr("Recovery person"), oninput: (e) => { f.person = e.target.value.replace(/\s+/g, ""); A.rerender(); } })),
    n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1]))
      : h("div.mt8", h("p.cap.m0", tr`They can't spend or change the rules. They can start a recovery that replaces the members and rules after ${waitText(recoveryDelay(S))}, unless the members cancel it.`),
        h("p.cap.m0", tr`While a recovery waits, the members can't set looser rules. The fees of changes the spending rule didn't approve, such as a recovery, can take up to ${coins(S, feePerDay(S))} a day from the shared wallet.`)), flag);
  return { fields, person: ok ? a : null, ok };
}

// ---------------------------------------------------------------- the screen frame
// A change's screen: its headline and line, its fields, the fee and who
// pays, what happens and who must sign, the wallet and what to check in
// it, then Sign. `form(C)` returns { fields, ready, who: { ok, words },
// spec() (op, principal, signer, body, cosigners, validMs), notes, back,
// stops(reading) (why the node's reading of the draft stops it before
// any wallet signs, said in place of who signs it, or null) }.
export function screen(S, A, o) {
  const F = flowOf(S);
  if (F.path !== S.path) { clearPre(F); Object.assign(F, { path: S.path, form: {}, msg: null, phase: "idle" }); }
  const head = [h("h1.h1", o.title), o.lede ? h("p.lede", o.lede) : null];
  // o.note first in the body, on every state of the screen
  const lay = (body, side) => layout(".idflow.rulesflow", head, o.note ? [o.note, body] : body, side);
  if (!mayChange(S)) return lay([h("p.cap", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  if (appTalks(S)) {
    const url = sessionLink(S, A, S.path);
    return lay([h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer" }, icon("globe", ""), h("span", tr("Sign in your browser")))), h("p.cap.mt12", BROWSER_SIGN_WORDS)], []);
  }
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A, F, o.back), []);
  listen(S, A, F);
  const C = { S, A, F, f: F.form, busy: busy(F), acct: lc(F.account), name: (F.wallet && F.wallet.info.name) || "your wallet" };
  const form = o.form(C);
  const ok = form.ready && (!form.who || form.who.ok);
  const pre = ok && !busy(F) ? preDraft(S, A, form.spec()) : busy(F) ? F.pre : clearPre(F);
  const d = pre && pre.state === "ok" ? pre : null;
  const stopped = d && form.stops ? form.stops(d.desc) || null : null;
  const fails = d && d.desc && d.desc.effect && d.desc.effect.fails ? effectFailWords(d.desc.effect) : stopped;
  const notes = (form.notes || []).filter(Boolean);
  const refused = (form.refused || []).filter(Boolean);
  // drawn twice (wide and phone), each its own nodes; nothing to check in
  // the wallet while the node's reading stops the change
  const side = () => [walletCard(S, A, form), ok && d && !stopped ? checkCard(S, d, form) : null];
  const body = [
    form.fields,
    form.held || null,
    refused.length ? h("div.rulenotes", refused.map((x) => h("div.fnote.bad", icon("alert", "g"), h("span", x)))) : null,
    notes.length ? h("div.rulenotes", notes.map((x) => h("div.fnote.warn", icon("alert", "g"), h("span", x)))) : null,
    ok ? preview(S, d, pre, form) : null,
    ok && form.blocked ? form.blocked : null,
    fails ? h("div.fnote.bad.mt12", icon("alert", "g"), h("span", fails)) : null,
    F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg)), waitChoices(A, F)) : null,
    // on a phone the wallet and what to check in it come right above Sign,
    // so the table is in view when the wallet opens
    h("div.phone-only.idcards.mt16", side()),
    actionRow(S, A, form, d, !!fails, o.back),
  ];
  return lay(body, [h("div.wide-only.idcards", side())]);
}

// The fee, who pays, what happens and who signs, from the background draft.
function preview(S, d, pre, form) {
  const cur = curOf(S);
  if (!pre || pre.state === "wait") return h("p.idfee", tr("Fee: working it out…"));
  if (pre.state === "fail") return h("div.fnote.bad.mt12", icon("alert", "g"), h("span", pre.words));
  const f = d.draft.fee || {}, p = d.draft.feePayer || null;
  const who = !p ? "" : p.kind === "wallet" ? `, from ${same(p.account, flowOf(S).account) ? "your wallet" : `wallet ${short(p.account)}`}` : form.shared ? ", from the shared wallet's balance" : form.payerWords || ", from the identity's balance";
  const lines = effectLines(d.desc, {});
  // stopped by the node's reading: no fee and no one to sign, since
  // nothing can be signed
  const stop = !!(form.stops && form.stops(d.desc));
  const need = stop ? null : signersWords(S, d.desc, !!form.control);
  return h("div.rulepreview.mt12",
    !stop && digits(String(f.maxFee)) ? h("p.idfee", tr`Fee: up to ${feeAmount(String(f.maxFee), true)} ${cur}${who}.`) : null,
    lines.map((x) => h("p.small.m0", x)),
    need ? h("p.small.m0", need) : null);
}
// The first rules under the control rule: the wallets the node's reading
// lists, every wallet of the identity (chain-api policy.rs:783-785), that
// aren't long-standing, which the chain refuses 0x2116 (chain-exec
// control.rs:10-12). Null while the control read is out, or when all are.
export function firstNotLongStanding(desc, ctl) {
  const r = (desc && desc.rule) || {};
  if (r.kind !== "every" || !ctl || typeof ctl !== "object") return null;
  const late = (r.wallets || []).map((w) => w.address).filter((a) => !longStanding(ctl, a));
  if (!late.length) return null;
  return `This page asks every wallet of the identity to sign the first rules, and the 6529 Network takes them only from long-standing wallets. ${late.length === 1 ? `${short(late[0])} isn't long-standing yet.` : `${listWords(late.map(short))} aren't long-standing yet.`}`;
}
// Who must sign, from the node's reading of the unsigned draft.
export function signersWords(S, desc, control = false) {
  const r = (desc && desc.rule) || {};
  const names = nameOf(S);
  if (r.kind === "one") return null;
  if (r.kind === "every") return `${control ? "These wallets sign these first rules" : "Every wallet of the identity signs these first rules"}: ${listWords((r.wallets || []).map((w) => short(w.address)))}. You sign first, then the others, here or in their own app.`;
  if (r.kind === "rule") {
    const more = Number(r.fewestMore);
    const rule = ruleWords(r.tree, r.members, names);
    if (!r.entry0Member) return tr`Its rule needs ${rule}, and the connected wallet isn't one of them.`;
    // a wallet joining signs too (IDENTITY_JOIN's joiner)
    const joins = desc.joiner ? ` The new wallet ${short(desc.joiner)} signs too.` : "";
    if (more <= 1) return tr`Its rule needs ${rule}. ${desc.joiner ? "Your signature meets it." : "Your signature is enough."}${joins}`;
    return tr`Its rule needs ${rule}. You sign first, then ${more - 1} more ${more - 1 === 1 ? "member" : "members"}, here or in their own app.${joins}`;
  }
  if (r.kind === "none") return tr("No wallet can sign this: the account has no rule for it.");
  return null;
}

function walletCard(S, A, form) {
  const F = flowOf(S), name = (F.wallet && F.wallet.info.name) || "Your wallet";
  const who = form.who || { ok: true, words: "" };
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", name.slice(0, 1)), name), h("div.waddr", short(F.account)),
    h(who.ok ? "div.wline" : "div.wline.bad", icon(who.ok ? "checkc" : "alert", "g"), h("span", who.words)),
    !who.ok ? h("div.btns.mt16", btn(tr("Connect again"), { cls: "btn-sm btn-ghost", on: () => connectWallet(S, A, F, F.wallet) })) : null);
}
// What the wallet shows for the draft, and what it means.
function checkCard(S, d, form) {
  const F = flowOf(S), name = (F.wallet && F.wallet.info.name) || "your wallet";
  const cur = curOf(S);
  const m = d.draft.typedData.message || {}, hd = m.header || {}, b = m.body || {};
  const tail = (x) => `…${String(x || "").slice(-4).toLowerCase()}`;
  const lines = [["primaryType", d.draft.typedData.primaryType, form.kindWords || "the kind of change"]];
  if (!same(hd.principal, ZERO32)) lines.push(["principal", tail(hd.principal), form.shared ? "the shared wallet" : "your identity"]);
  if (Array.isArray(b.members)) {
    // a shared wallet's recovery person, named as such
    const P = policyFromBody(b), person = form.shared || d.draft.typedData.primaryType === "SharedCreate" ? recoveryPersonOf({ members: P.members, rules: P.rules }) : null;
    b.members.forEach((x, i) => { const a = "0x" + String(x.id).slice(-40).toLowerCase(); lines.push([`members[${i}].id`, tail(x.id), tr`Member ${i + 1}: ${a}${person && same(a, person) ? " (the recovery person)" : ""}`]); });
  }
  if (Array.isArray(b.nodes)) lines.push(["nodes", tr`${b.nodes.length} entries`, "the rules above, step by step"]);
  if (b.wallet) lines.push(["wallet", tail(b.wallet), `${form.walletWords || "the wallet"}: ${lc(b.wallet)}`]);
  if (b.amount != null) lines.push(["amount", String(b.amount), smallestWords(b.amount, cur)]);
  if (b.recipient) lines.push(["recipient", tail(b.recipient), Number(b.recipientKind) === 2 ? tr`who receives it: 0x${String(b.recipient).slice(-40).toLowerCase()}` : tr`who receives it: shared wallet ${lc(b.recipient)}`]);
  if (b.kind != null && !Array.isArray(b.members)) lines.push(["kind", String(b.kind), Number(b.kind) === 2 ? "the waiting recovery" : "the waiting change"]);
  // a proposal's (rule version 10): the shared wallet, the payment, when
  // approvals close, which proposal, and the approval it carries
  if (b.account) lines.push([tr("account"), tail(b.account), tr`the shared wallet that pays: ${lc(b.account)}`]);
  // what it proposes (rule version 15's form names it in two numbers;
  // opVersion 1's opType line stays as it was: none)
  if (b.action && b.opType != null && b.opVersion != null) lines.push(["opType", String(b.opType), Number(b.opType) === 0x0901 ? "what it proposes: a payment" : "what it proposes"]);
  if (b.action && b.opVersion != null) lines.push(["opVersion", String(b.opVersion), "the payment's version"]);
  if (b.action && b.action.amount != null) lines.push(["action.amount", String(b.action.amount), tr`${amount(String(b.action.amount), { dp: 18 }).replace(/\.?0+$/, "")} ${cur}, written with 18 decimal places`]);
  if (b.action && b.action.recipient) lines.push(["action.recipient", tail(b.action.recipient), Number(b.action.recipientKind) === 2 ? tr`who receives it: 0x${String(b.action.recipient).slice(-40).toLowerCase()}` : tr`who receives it: shared wallet ${lc(b.action.recipient)}`]);
  if (b.expiresAt != null) lines.push(["expiresAt", String(b.expiresAt), tr`approvals close ${whenHere(sec(b.expiresAt))}`]);
  if (b.proposalId) lines.push(["proposalId", tail(b.proposalId), tr`the proposal: ${lc(b.proposalId)}`]);
  if (Array.isArray(b.approvals)) lines.push(["approvals", tr`${b.approvals.length} entry`, "your approval, signed a moment ago"]);
  if (Array.isArray(b.creatorIndices)) lines.push(["creatorIndices", b.creatorIndices.length ? tr`${b.creatorIndices.length} entries` : "empty", "empty for a shared wallet's proposal"]);
  // a form that names its body's fields itself (a proposal of new rules,
  // ruleproposal.js): its lines in place of these
  const rows = form.checkLines ? [...lines.filter(([k]) => k === "primaryType" || k === "principal"), ...form.checkLines(m)] : lines;
  rows.push(["maxFee", String(hd.maxFee), feeLimitWords(hd.maxFee, cur)]);
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
      h("tbody", rows.map(([k, v, meaning]) => h("tr", h("td", h("span.idfield", k), v ? [" ", h("span.tail", v)] : null), h("td", meaning || "–"))))));
}

function actionRow(S, A, form, d, fails, back) {
  const F = flowOf(S), name = (F.wallet && F.wallet.info.name) || "your wallet";
  if (busy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting the change ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words), h("p.small.dim.m0", F.phase === "signing" ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until it is signed and sent."))),
      F.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; Object.assign(F, { phase: "idle" }); A.rerender(); } }) : null);
  }
  const ok = form.ready && (!form.who || form.who.ok) && !!d && !fails && !form.blocked;
  return h("div.signrow", h("div.btns", btn(tr`Sign with ${name}`, { on: () => start(S, A, form), disabled: !ok }), btn(tr("Cancel"), { href: back || "/transactions", cls: "btn-quiet" })),
    ok ? h("p.cap", tr("Nothing changes until it is signed and sent.")) : null);
}

// ---------------------------------------------------------------- drafting
// The draft request for a change: its co-signers are stand-ins for the
// size and work of the signatures its rule needs (the chain charges the
// work used). With `spec.nonce` it asks for that number, and with
// `spec.nonceLane` for that line; without them the node drafts in
// line 0 at the next number its head holds, which signFirst raises past
// this browser's own changes (nextNonces).
// The lines a recovery and a stop take: the chain gives a recovery lines 8
// to 15 and a stop line 2 or 8 to 15 (wallet-api.js LANES), and their
// numbers are counted per line (nextNonces), so the two take lines of their
// own: a stop never waits behind a recovery this browser keeps from the
// same signer.
export const RECOVERY_LANE = 8;
export const STOP_LANE = 9;
// A signing wallet's own rules, for the check on those lines: none for a
// member of the account's rules (a member can't hold rules of its own,
// 0x2212), unknown (undefined) for any other wallet, so the check refuses
// it here rather than the chain after a wallet prompt.
export const ownRulesOf = (policy, wallet) => (((policy && policy.members) || []).some((m) => same(m.address, wallet)) ? null : undefined);
export const draftReq = (spec) => ({ opType: spec.op, ...(spec.opVersion != null && Number(spec.opVersion) !== 1 ? { opVersion: Number(spec.opVersion) } : {}), principal: spec.principal || null, signer: spec.signer, body: spec.body, ...(spec.cosigners && spec.cosigners.length ? { cosigners: spec.cosigners } : {}), validForMs: spec.validMs || REQUEST_VALID_MS, ...(spec.nonce != null ? { nonce: String(spec.nonce), nonceLane: Number(spec.nonceLane || 0) } : spec.nonceLane != null ? { nonceLane: Number(spec.nonceLane) } : {}) });

// ---------------------------------------------------------------- numbers
// A change's number (nonce) is its place in its namespace: its principal,
// entry 0's keyId and its line (nonceLane), the keyId 0 for a shared
// wallet (pending.js nonceSpace). The node drafts the next number its
// head holds, which counts nothing still on its way. Two changes from one
// signer drafted before the first lands would share it, and at most one
// of them lands.

// A request's header as its unsigned bytes hold it (chain-tx
// Envelope::unsigned_bytes, TxHeader::encode): schema 0x4001 version 1,
// the network, then the rule version, principal, key type, keyId, authRef
// (a 0, or a 1 and 32 bytes), nonceLane, nonce, notBefore and expiresAt
// (ms). Null for other bytes.
export function headerOfUnsigned(u) {
  const x = String(u || "").toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]+$/.test(x) || !x.startsWith("40010001")) return null;
  const at = (i, n) => x.slice(2 * i, 2 * (i + n));
  const word = (i) => BigInt(`0x${at(i, 8)}`).toString();
  const ref = at(105, 1);
  const o = ref === "00" ? 106 : ref === "01" ? 138 : 0;
  if (!o || x.length < 2 * (o + 28)) return null;
  return { networkId: `0x${at(4, 32)}`, principal: `0x${at(40, 32)}`, keyId: `0x${at(73, 32)}`, nonceLane: parseInt(at(o, 4), 16), nonce: word(o + 4), notBefore: word(o + 12), expiresAt: word(o + 20) };
}
// The numbers a change takes, and what holds them, are pending.js's (one
// store, one policy): these names stay for the screens that call them, and
// the one-at-a-time gate for the screens not yet on the whole draft check
// (changeWait: the proposals' steps).
export { holdNumber, freeNumbers, heldNumberWait, changeWait };
export const nextNonces = (S, spec, hd, k = 1, changed = () => {}) => nextNonce(S, spec, hd, k, changed);
// Beside a wait for a request this browser keeps unsent (pending.js
// waitNote, on the flow `F`): finish signing it on its page, or discard it
// here, so the next change can take its number, in the request page's
// own words for discarding (cosign.js DISCARD_WORDS). Every screen that
// signs draws it in its message card.
export function waitChoices(A, F) {
  const w = F && F.waitReq;
  if (!w || !w.id || w.msg !== F.msg) return null;
  return [h("p.cap.mt12.m0", DISCARD_WORDS), h("div.btns.mt8", btn(tr("Finish signing it"), { href: `${SIGN_PATH}/${w.id}`, cls: "btn-sm btn-ghost" }),
    btn(tr("Discard it"), { cls: "btn-sm btn-quiet", on: () => { dropRequest(w.id); Object.assign(F, { msg: null, waitReq: null }); A.rerender(); } }))];
}
// The check before a screen signs something of its own ahead of the
// change (a proposal's approval): whether the change can take a number
// now, and which, as signFirst decides after its draft (nextNonces).
// `spec` as signFirst takes it (its principal, signer and `shared` are
// read); `header`: the message.header of a draft of that change the screen
// holds, already checked (checkRulesDraft); `k` numbers in a row. It
// drafts, signs, sends and holds nothing. Resolves to { nonces } (decimal
// strings) or { words } to show before anything is signed.
export async function numberFor(S, spec, header, k = 1, changed = () => {}) {
  const next = nextNonces(S, spec, header, k, changed);
  return next.wait ? { words: next.wait } : { nonces: next.nonces };
}
const PRE_MS = 600;
function clearPre(F) { if (F.preT) clearTimeout(F.preT); F.preT = null; F.pre = null; return null; }
// Drafted and read in the background once the holder stops typing: the
// draft's fee and payer, and the node's reading of it (what happens, who
// signs). Nothing is signed or kept by the node.
function preDraft(S, A, spec) {
  const F = flowOf(S);
  let key = null;
  try { key = JSON.stringify(draftReq(spec)); } catch (_) { key = null; }
  if (!key) return clearPre(F);
  if (F.pre && F.pre.key === key) return F.pre;
  if (F.preT) clearTimeout(F.preT);
  F.pre = { key, state: "wait" };
  F.preT = setTimeout(async () => {
    F.preT = null;
    if (!F.pre || F.pre.key !== key) return;
    try {
      const draft = (await postJson(`${ID_API}/draft`, JSON.parse(key))).data;
      const desc = (await postJson(DESCRIBE, { unsigned: draft.unsigned, signatures: [] })).data;
      if (F.pre && F.pre.key === key) F.pre = { key, state: "ok", draft, desc };
    } catch (e) {
      const moved = rulesMoved(S, spec, e);
      if (F.pre && F.pre.key === key) F.pre = { key, state: "fail", words: moved ? RULES_MOVED : draftWords(e) };
      // the list is read again at once; a form it still names stays refused
      if (moved) {
        A.rerender();
        await opsAgain(S);
        if (F.pre && F.pre.key === key && opsName(S, spec)) F.pre.words = RULES_UNREAD;
      }
    }
    A.rerender();
  }, S.rulesPreMs != null ? S.rulesPreMs : PRE_MS);
  return F.pre;
}
const DRAFT_WORDS = {
  // under signing rules any wallet may name another; the chain gives it
  // for a removal no wallet signed (chain-exec handlers/membership.rs:157-173)
  REMOVE_NOT_SELF: "Only a wallet can sign this removal.",
  BAD_ENUM: "The chain doesn't take a transfer to that kind of account.",
};
export function draftWords(e) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  if (err && err.code === "not_admitted") return tr("The chain's rules don't run this change yet.");
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(String((err && err.message) || ""));
  if (m && DRAFT_WORDS[m[1]]) return DRAFT_WORDS[m[1]];
  if (m) return tr("The chain would refuse it as it stands.");
  if (e && e.status === 404) return tr("This validator doesn't draft these changes. They come with an update.");
  if (e && (e.status === 503 || e.status === 504)) return tr("This validator didn't answer in time. Try again in a minute.");
  return tr("This validator couldn't prepare the change. Check the form, then try again.");
}
// A draft the node refuses because its rules don't run that form (422
// not_admitted), of a form the ops list this page holds names: the rules
// moved on since the list was read and retired the form, as rule version
// 15 retires PROPOSAL_CREATE at opVersion 1. "Yet" would be wrong, so the
// words say the rules changed, and the list is read again at once rather
// than at the next minute's read: a screen that takes its form from the
// list then asks for the one the rules run.
export const RULES_MOVED = "The chain's rules changed since this page read them. Reading them again…";
export const RULES_READ = "The chain's rules changed since this page read them. Check the change again, then sign.";
export const RULES_UNREAD = "The chain's rules changed since this page read them, and this validator didn't give the new ones. It asks again in a minute.";
// Whether the ops list this page holds names `spec`'s operation at its
// opVersion (an older list without opVersions names opVersion 1).
export function opsName(S, spec) {
  const ops = S && S.idv && S.idv.ops;
  const v = Number(spec.opVersion || 1);
  return !!ops && Array.isArray(ops.ops) && ops.ops.some((o) => !!o && o.name === spec.op && Number(o.opVersion == null ? 1 : o.opVersion) === v);
}
const rulesMoved = (S, spec, e) => !!(e && e.data && e.data.error && e.data.error.code === "not_admitted") && opsName(S, spec);
// GET ops again, as rulesReads takes it (a 404 is no list), one read at a
// time.
function opsAgain(S) {
  if (!S.opsAgain) {
    const I = () => S.idv || (S.idv = { tx: {} });
    S.opsAgain = getJson(`${ID_API}/ops`).then((v) => { I().ops = v.data; }, (e) => { if (e && e.status === 404) I().ops = null; }).then(() => { S.opsAgain = null; });
  }
  return S.opsAgain;
}

// A value as it compares: a number or decimal string as its decimal, the
// rest in lower case; objects key by key.
export function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])]));
  if (typeof v === "number" || (typeof v === "string" && /^\d+$/.test(v))) { try { return BigInt(v).toString(); } catch (_) { return String(v); } }
  return lc(v);
}
// The draft the node sent, checked against what the holder asked, before
// any wallet sees it. Returns the problems in words; empty when it is
// that change, for that account, signed first by that wallet.
export function checkRulesDraft(d, spec, o) {
  const p = checkRequestTyped(d && d.typedData, { opName: spec.op, opVersion: spec.opVersion, body: spec.body, txId: d && d.txId, networkId: o.networkId, mainnet: o.mainnet });
  if (p.length) return p;
  // the form asked for: the node's own word for it too
  if (d.opVersion != null && Number(d.opVersion) !== Number(spec.opVersion || 1)) p.push("it is another form of the change than the one asked");
  const m = d.typedData.message, hd = m.header;
  if (JSON.stringify(canon(m.body)) !== JSON.stringify(canon(spec.body))) p.push("its body isn't the one you chose");
  if (!same(hd.principal, spec.principal || ZERO32)) p.push("it is for another account");
  if (!same(hd.keyId, addressWord(spec.signer))) p.push("its first signer isn't the connected wallet");
  const nb = big(hd.notBefore), ex = big(hd.expiresAt), now = BigInt(Math.floor(o.now));
  const asked = BigInt(spec.validMs || REQUEST_VALID_MS);
  if (nb === null || ex === null || ex <= nb || ex > now + asked + 120_000n) p.push("it stays valid longer than asked");
  else if (ex < now + asked - 600_000n) p.push("it was made more than ten minutes ago");
  else if (nb > now + 60_000n) p.push("its start time isn't now");
  if (o.maxFee != null && big(hd.maxFee) !== big(o.maxFee)) p.push("its fee limit isn't the one shown");
  // the line asked for (0 when none was: the node's own), and the number
  // when one was asked for
  if (big(hd.nonceLane) === null || Number(hd.nonceLane) !== Number(spec.nonceLane || 0)) p.push("it would wait in another line than the one asked");
  if (spec.nonce != null && big(hd.nonce) !== big(spec.nonce)) p.push("its number isn't the one asked for");
  return p;
}

// ---------------------------------------------------------------- signing
// A form's Sign: its number is chosen after its draft, stacked after this
// browser's own changes, or it waits for one unsent (signFirst).
async function start(S, A, form) {
  const spec = form.spec();
  const F = flowOf(S);
  if (!spec || !form.ready || (form.who && !form.who.ok) || F.managers || busy(F)) return;
  // the fee limit the screen showed when Sign was pressed (the form's
  // background draft), kept before any step that must go first: each of
  // its steps clears the form's draft, so the change is held to this one
  const seen = spec.shown == null ? preFee(F) : null;
  // a step that must go first, such as revoking the managers a removal
  // would free (`managersNote`); it says why it stopped, and gives the
  // nonce after its own
  const pre = form.before ? await form.before() : true;
  if (!pre) return;
  const step = { ...(form.shared ? { ...spec, shared: true } : spec), ...(pre.nothing ? { nothing: pre.nothing } : {}), ...(seen !== null ? { shown: seen.toString() } : {}) };
  return signFirst(S, A, F, pre.nonce != null ? { ...step, nonce: pre.nonce, nonceLane: 0 } : step);
}
// A draft refused by the whole check or by checkRulesDraft: the check's
// sentence (send.js refusalOf), with what already went out when a step
// sent it, and the reason under Details.
function refuseRules(F, A, r, spec) {
  const msg = spec.nothing ? `${r.words} ${spec.nothing}` : r.words;
  Object.assign(F, { phase: "idle", msg, why: r.why, whyOf: msg });
  return A.rerender();
}
// The fee limit a form's background draft shows (F.pre: this module's
// draft, or identity.js's figure), or null while none shows.
const preFee = (F) => (F.pre && F.pre.state === "ok" ? big(F.pre.draft ? F.pre.draft.fee && F.pre.draft.fee.maxFee : F.pre.maxFee) : null);
// The stop when a fresh draft's fee limit is above the one the holder saw.
export const feesWentUp = (maxFee, cur) => `Fees went up while you filled this in. The fee can now be as much as ${feeAmount(String(maxFee), true)} ${cur}. Check it, then sign again.`;
// Sign first, then hand the request to the members (cosign.js), or send it
// when this one signature is all its rule needs. `F`: a screen's flow, this
// module's or identity.js's ({ wallet, account, phase, msg, req, pre }).
// `spec.shown`: the fee limit a confirm showed (else the form's background
// draft's); `spec.nothing` and `spec.refused`: what stands after a stop
// when a step already sent something, and after a refused send;
// `spec.shared`: the principal is a shared wallet, for the gate's record.
// The number it chooses is held for this press until it returns, so a
// second flow in this window never takes it meanwhile.
// Once the first signature is in: { txId, sent (it went to the node, its
// answer lost or not), lost, until, at }; undefined on any stop before.
export async function signFirst(S, A, F, spec) {
  const token = {};
  try { return await signing(S, A, F, spec, token); } finally { freeNumbers(S, token); }
}
async function signing(S, A, F, spec, token) {
  const req = ++F.req;
  const name = (F.wallet && F.wallet.info.name) || "your wallet";
  // what stands after a refusal or a cancel: a step that sent something
  // before this transaction (a proposal's signed approval) says so
  const none = spec.nothing || "Nothing was changed.";
  // a stop's words, with what already went out when a step sent it
  const also = (words) => (spec.nothing ? `${words} ${spec.nothing}` : words);
  const shown = spec.shown != null ? big(spec.shown) : preFee(F);
  // a change that keeps the wallet or identity safe (a stop, a recovery)
  // takes another free safety line when this browser holds a number
  // unsent on its own, so no two versions of one number go out (pending.js
  // lineFor); it waits only when every line it takes is held
  const line = lineFor(S, spec, token);
  if (line.wait) { Object.assign(F, { phase: "idle", msg: waitNote(F, line, also(line.wait)) }); return A.rerender(); }
  if (line.lane !== Number(spec.nonceLane || 0)) spec = { ...spec, nonceLane: line.lane };
  // a change in its namespace that holds a number unsent (a held merge or
  // join, a press at the wallet in any tab): it waits, and nothing is
  // drafted (pending.js unsentWait); a request this browser keeps is
  // weighed after the draft, against the node's next number
  const unsent = unsentWait(S, spec, token, () => A.rerender());
  if (unsent) { Object.assign(F, { phase: "idle", msg: also(unsent) }); return A.rerender(); }
  Object.assign(F, { phase: "drafting", msg: null });
  A.rerender();
  // `since`: the node's own next number, from the first draft
  let d, since = null;
  // drafted at the number asked for; else at the node's, and drafted
  // again at a higher one when this browser's own changes hold it
  for (;;) {
    try { d = (await postJson(`${ID_API}/draft`, draftReq(spec))).data; } catch (e) {
      if (F.req !== req) return;
      // a form the rules retired since the list was read: the list is read
      // again first, so the screen then shows the form they run
      if (rulesMoved(S, spec, e)) {
        await opsAgain(S);
        if (F.req !== req) return;
        Object.assign(F, { phase: "idle", msg: also(opsName(S, spec) ? RULES_UNREAD : RULES_READ) });
        return A.rerender();
      }
      Object.assign(F, { phase: "idle", msg: also(draftWords(e)) });
      return A.rerender();
    }
    if (F.req !== req) return;
    // the node's reported fee must be the limit the signature would
    // hold, and a rise is read from that signed limit itself
    const problems = checkRulesDraft(d, spec, { networkId: S.chain && S.chain.network_id, mainnet: !!(S.session && S.session.network === "mainnet"), now: nodeNow(S), maxFee: d && d.fee && d.fee.maxFee });
    if (problems.length) return refuseRules(F, A, refusalOf(null, problems[0]), spec);
    const hd = d.typedData.message.header;
    if (spec.nonce != null) {
      // a number asked for (a step of a run, or the one chosen below): never
      // one this browser's other changes, or another press in any tab,
      // hold; held for this press as one across every tab (reserveAt)
      const held = await reserveAt(S, spec, hd, { token, F, req }, { since });
      if (F.req !== req) return;
      if (held.wait) { Object.assign(F, { phase: "idle", msg: waitNote(F, held, also(held.wait)) }); return A.rerender(); }
      break;
    }
    // chosen and held as one across every tab (pending.js reserveNumbers)
    const next = await reserveNumbers(S, spec, hd, 1, { token, F, req }, () => A.rerender());
    if (F.req !== req) return;
    if (next.wait) { Object.assign(F, { phase: "idle", msg: waitNote(F, next, also(next.wait)) }); return A.rerender(); }
    if (big(next.nonces[0]) === big(hd.nonce)) break;
    spec = { ...spec, nonce: next.nonces[0], nonceLane: Number(hd.nonceLane) };
    since = hd.nonce;
  }
  // the draft is held to the fee limit shown: before one shows,
  // nothing is signed, and the form draws its fee for the next press
  if (shown === null) {
    F.pre = null;
    Object.assign(F, { phase: "idle", msg: also(FEE_NOT_SHOWN) });
    return A.rerender();
  }
  const dm = big(d.typedData.message.header.maxFee);
  if (dm !== null && dm > shown) {
    F.pre = null;
    Object.assign(F, { phase: "idle", msg: also(feesWentUp(dm.toString(), curOf(S))) });
    return A.rerender();
  }
  // the one whole check (wallet-api.js checkedDraft) on the draft as it
  // will be signed: exactly the change asked, in the line and at the number
  // asked, its fee limit at most the one shown and within the chain's fees;
  // the page's own typed data in place of the node's. Then a number this
  // browser has seen used is refused (pending.js staleWhy).
  let ck;
  // On lines 8 to 15 the check reads the signing wallet's own rules. A
  // screen that knows them says so (spec.walletRules: a recovery or stop
  // says none for a member of the account's rules, which can't hold rules
  // of its own, 0x2212, and leaves them unknown for any other wallet);
  // else an identity's or shared wallet's change is taken as none, the
  // chain's own check of a wallet's rules holding regardless. At principal
  // zero the check is given nothing, so it refuses those lines.
  const own = Object.prototype.hasOwnProperty.call(spec, "walletRules") ? { walletRules: spec.walletRules } : spec.principal ? { walletRules: null } : {};
  try { ck = checkedDraft(d, { ...draftReq(spec), keyType: 1, nonceLane: Number(spec.nonceLane || 0) }, draftCtx(S, { mostFee: shown.toString(), ...own })); } catch (e) { return refuseRules(F, A, refusalOf(e), spec); }
  const stale = staleWhy(S, ck.typedData.message.header, !!spec.shared);
  if (stale) return refuseRules(F, A, refusalOf(null, stale), spec);
  d = ck;
  // the node's reading of the draft before any wallet sees it: a change the
  // chain would refuse, or a first signer whose signature counts for
  // nothing under the rule, never reaches the wallet
  let before;
  try { before = (await postJson(DESCRIBE, { unsigned: d.unsigned, signatures: [], entry0Key: lc(F.account) })).data; } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: also(readError(e)) });
    return A.rerender();
  }
  if (F.req !== req) return;
  // a step's own check first (a proposal's approval: whose, and whether it
  // can count), then the chain's refusal in general words
  const stop = (spec.check ? spec.check(before, F.account) : null) || signWords(before, F.account);
  if (stop) { Object.assign(F, { phase: "idle", msg: `${stop} ${spec.nothing || `Nothing reached ${name}.`}` }); return A.rerender(); }
  F.phase = "signing";
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await signChecked(F.wallet, F.account, ck));
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${name}. ${none}` : tr`${name} didn't sign. ${none}` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", msg: tr`${name} gave a signature the chain can't use. ${none}` }); return A.rerender(); }
  let after;
  try { after = (await postJson(DESCRIBE, { unsigned: d.unsigned, signatures: [{ sig }] })).data; } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: also(readError(e)) });
    return A.rerender();
  }
  if (F.req !== req) return;
  const row = (after.signatures || [])[0] || {};
  if (!row.ok || !same(row.address, F.account)) {
    Object.assign(F, { phase: "idle", msg: tr`${name} signed with another account than ${short(F.account)}. ${none}` });
    return A.rerender();
  }
  const txId = lc(d.txId);
  keepRequest(txId, { unsigned: d.unsigned, sigs: [sig], until: Number(d.typedData.message.header.expiresAt), at: Date.now(), what: requestTitle(after, { cur: curOf(S) }), principal: after.principal && after.principal.id });
  if (spec.op === "SHARED_CREATE" && after.effect && after.effect.account) rememberShared(after.effect.account);
  // the members of the rules this browser signed, as known for the shared wallet
  const sharedId = spec.op === "SHARED_CREATE" ? after.effect && after.effect.account : after.principal && after.principal.kind === "shared" ? after.principal.id : null;
  if (sharedId && spec.body && Array.isArray(spec.body.members)) rememberSharedMembers(sharedId, spec.body.members.map((m) => "0x" + String(m.id || "").slice(-40)));
  let sent = false, lost = false;
  const until = Number(d.typedData.message.header.expiresAt), at = nodeNow(S);
  if (sendable(after)) {
    F.phase = "sending";
    A.rerender();
    // for the gate (pending.js): this change's namespace while it's on its
    // way, and its number, which the next change from here skips
    const gate = { op: spec.op, at: nodeNow(S), until: Number(d.typedData.message.header.expiresAt), space: spaceOfHeader(d.typedData.message.header, !!spec.shared), nonce: String(d.typedData.message.header.nonce) };
    try { await postJson(SUBMIT, { unsigned: d.unsigned, signatures: after.submit }); cos(S).sent[txId] = { txId, status: "pending" }; noteSent(S, txId, gate); } catch (e) {
      // refused: a 4xx with an answer this validator wrote (node-ui's own,
      // such as a session that ended, carries its words alone), or any
      // answer naming the chain's code. It never reached the pool, so this
      // browser no longer keeps it, and its number is free for the next
      // try. Any other failure (a page in place of the validator's answer,
      // or a 5xx without a code) is a lost answer: it can have gone out.
      const err = e && e.data && e.data.error;
      const refused = !(e && e.lost) && !!e && e.data != null && ((e.status >= 400 && e.status < 500) || !!(err && typeof err === "object" && err.code));
      if (refused) { dropRequest(txId); Object.assign(F, { phase: "idle", msg: spec.nothing ? `${submitWords(e, "")} ${spec.refused || spec.nothing}` : submitWords(e) }); return A.rerender(); }
      cos(S).sent[txId] = { txId, status: "pending" };
      noteSent(S, txId, gate);
      lost = true;
    }
    sent = true;
  }
  // a step before another (`spec.stay`): its screen stays as it is
  if (spec.stay) {
    Object.assign(F, { phase: "idle", msg: null, pre: null });
    A.rerender();
    return { txId, sent, nonce: String(d.typedData.message.header.nonce) };
  }
  Object.assign(F, { phase: "idle", msg: null, form: {}, pre: null });
  // the request's page keeps the wallet, so the next one in this browser
  // is a switch of account away
  Object.assign(cos(S), { wallet: F.wallet, account: lc(F.account), msg: null });
  // a proposal's step, once sent, goes back to what it changed
  A.go(sent && spec.then ? spec.then : `${SIGN_PATH}/${txId}`);
  return { txId, sent, lost, until, at };
}

// ---------------------------------------------------------------- managers
// A delegation manager (use case 998, Delegation Management) acts for an
// identity only while it has no signing rules, under the managers rule of
// a later rule version: the chain refuses its changes while the
// identity's rules are in force or waiting (today a manager acts for no
// one). A leaving or removal that leaves no other wallet the rules in
// force, or a waiting change of them, name in the identity ends them (1.9's
// unbinding rule). Its screen then lists the managers that would act for
// the identity: its own (IDENTITY scope) and those of each wallet that
// stays in it (ADDRESS scope, which P61 1.14 counts as the identity's),
// not the leaving wallet's own. Each has a DELEGATION_REVOKE, ticked by
// default, which the identity signs (scope 2 for a staying wallet's). The
// ticked ones go one by one, each at the next nonce of the signer's
// namespace and recorded in a block before the next step, and the removal
// after the last at the nonce after it, so none can act in between and no
// two of them contest one nonce.
export const MANAGER_USE = 998;
// Whether removing `w` ends identity `id`'s rules: those in force, or a
// waiting change of them, name it and no other wallet still in it.
export function endsRules(S, id, w) {
  return !!endsHow(S, id, w);
}
// How removing `w` ends identity `id`'s rules: "now" when those in force
// name it and no other wallet still in it, "waiting" when only a waiting
// change of them does (the removal ends them if that change applies),
// else null.
export function endsHow(S, id, w) {
  const R = identityRules(S);
  if (!R || !w) return null;
  const bound = new Set((id.wallets || []).map(lc));
  const ends = (pol) => {
    const named = ((pol && pol.members) || []).map((m) => lc(m.address));
    return named.includes(lc(w)) && !named.some((a) => !same(a, w) && bound.has(a));
  };
  return ends(R.policy) ? "now" : ends(R.pending && R.pending.policy) ? "waiting" : null;
}
// The pages of one holder's delegation managers in force (GET
// delegations/by-holder, filtered to use case 998 and live at the head),
// every page to the end; a read that can't finish fails.
const PAGES_MAX = 20;
async function managersPages(holder) {
  const out = [];
  let after = "";
  for (let i = 0; i < PAGES_MAX; i++) {
    const r = await getJson(`${ID_API}/delegations/by-holder/${lc(holder)}${HEAD}&useCase=${MANAGER_USE}&live=1${after ? `&after=${after}` : ""}`);
    if (!r || !Array.isArray(r.data)) throw new Error("no list");
    out.push(...r.data);
    if (!r.next) return out;
    after = encodeURIComponent(String(r.next));
  }
  throw new Error("too many pages");
}
// Whether a record is in force at the node's now: an expiry of 0 never
// ends (chain-exec Delegation::expired_at).
const inForce = (S, r) => { const e = big(r.expiry); return e !== null && (e === 0n || e * 1000n > BigInt(Math.floor(nodeNow(S)))); };
// The managers a removal of `w` would free: the identity's own and each
// staying wallet's, those that can act (idextras.js appointmentCounts: set
// on the chain, for all tokens, in term); null while read, "?" when a read
// failed. A staying wallet whose own wallet rules are on keeps its
// managers from acting either way (idextras.js freedManagers), so it isn't
// listed; each staying wallet's rules are read first, so no wallet is
// listed, nor Sign offered, before its read answers.
export function managersOf(S, A, id, w) {
  const st = (id.wallets || []).map(lc).filter((a) => !same(a, w)).map((a) => [a, walletRulesState(S, A, a)]);
  if (st.some(([, s]) => s === "failed")) return "?";
  if (st.some(([, s]) => s === "reading")) return null;
  const holders = [lc(id.principalId), ...st.filter(([, s]) => s !== "ruled").map(([a]) => a)];
  const reads = holders.map((x) => asked(S, A, `mgr:${x}`, () => managersPages(x), 60000));
  if (reads.some((x) => x === "?")) return "?";
  if (reads.some((x) => x === undefined)) return null;
  return reads.flatMap((rows, i) => rows.filter((r) => appointmentCounts(r, nodeNow(S))
    && (i === 0 ? r.scope === "identity" : r.scope === "wallet" && same(r.holder, holders[i]))));
}
// Managers by whose they are: the identity's first ([null, rows]), then
// each wallet's ([address, rows]) in the order read.
function groupsOf(rows) {
  const out = new Map();
  for (const r of rows) {
    const k = r.scope === "identity" ? null : lc(r.holder);
    if (!out.has(k)) out.set(k, []);
    out.get(k).push(r);
  }
  return [...out].sort(([a], [b]) => (a === null ? -1 : b === null ? 1 : 0));
}
const managerKey = (r) => [r.scope, lc(r.holder), lc(r.collection), lc(r.delegate), r.allTokens ? 1 : 0, lc(r.tokenId)].join("|");
export const MANAGERS_WORDS = "This change ends your identity's signing rules. Managers can act for an identity without signing rules, so revoke any you no longer want first.";
export const MANAGERS_WORDS_WAITING = "This change can end your identity's signing rules: it does if their waiting change applies. Managers can act for an identity without signing rules, so revoke any you no longer want first.";
// One manager in words: who, in full, whose, its collections, its end date.
export function managerWords(r) {
  const coll = same(r.collection, ALL_COLLECTIONS) ? "any collection" : collectionName(r.collection);
  const end = expiryWords(r);
  const whose = r.scope === "identity" ? "for your identity" : `set by wallet ${short(r.holder)}`;
  return `${lc(r.delegate)}, ${whose}, for ${coll}, ${hasNoExpiry(r) ? "with no end date" : `until ${end}`}`;
}
// How long a revoke's fee stands before it is asked again.
export const REVOKE_FEE_MS = 60_000;
// The most one revoke can cost, as this validator drafts one now: the
// first ticked manager's revoke, drafted in the background and checked
// (checkRulesDraft), kept on F.revokeFee ({ key, state, maxFee, at }).
// Every revoke of a press is held to the figure shown when Sign was
// pressed (revokeManagers), so none is signed before the page has shown
// it: one revoke's work and size are fixed, so at one base fee each drafts
// the same limit. While the revokes run, that figure stands and nothing
// is asked; else it is asked again after REVOKE_FEE_MS (the figure before
// stays shown until the answer) and after a stop (revokeManagers clears
// it). The figure, or null until shown.
function revokeFee(S, A, F, id, rows) {
  const q = F.revokeFee;
  if (F.managers) return q && q.state === "ok" ? q.maxFee : null;
  const r = rows[0];
  if (!r || !F.account) return null;
  const principal = lc(id.principalId), signer = lc(F.account);
  const holder = r.scope === "identity" ? principal : r.holder;
  const spec = { op: "DELEGATION_REVOKE", principal, signer, body: revokeBody({ ...r, holder }), nonceLane: 0 };
  const key = JSON.stringify(draftReq(spec));
  const fresh = q && q.key === key && (q.state === "wait" || q.asking || Date.now() - q.at < REVOKE_FEE_MS);
  if (!fresh) {
    F.revokeFee = q && q.key === key && q.state === "ok" ? { ...q, asking: true } : { key, state: "wait" };
    // an answer that comes back while the revokes run is dropped: they are
    // held to the figure shown when Sign was pressed
    const set = (v) => { if (F.revokeFee && F.revokeFee.key === key && !F.managers) { F.revokeFee = v; A.rerender(); } };
    postJson(`${ID_API}/draft`, draftReq(spec)).then((x) => {
      const d = x && x.data;
      const fee = d && d.fee && /^\d+$/.test(String(d.fee.maxFee)) ? String(d.fee.maxFee) : null;
      const bad = fee === null || checkRulesDraft(d, spec, { networkId: S.chain && S.chain.network_id, mainnet: !!(S.session && S.session.network === "mainnet"), now: nodeNow(S), maxFee: fee }).length > 0;
      set(bad ? { key, state: "fail", at: Date.now() } : { key, state: "ok", maxFee: fee, at: Date.now() });
    }).catch(() => set({ key, state: "fail", at: Date.now() }));
  }
  return F.revokeFee.state === "ok" ? F.revokeFee.maxFee : null;
}
// The managers' card on a removal of `w`, with their revokes, ticked by
// default: { node, ready (false until every read is in and a revoke's fee
// is shown), rows (the ticked ones, not yet recorded as revoked) }. `F`
// keeps which were unticked, which this screen revoked, and the steps
// under way (`F.managers`).
// `then`: what follows the revokes, in words.
export function managersNote(S, A, F, id, w, then) {
  const how = endsHow(S, id, w);
  if (!how) return { node: null, ready: true, rows: [] };
  const list = managersOf(S, A, id, w);
  if (list === "?") return { node: h("div.fnote.bad.mt12", icon("alert", "g"), h("span", tr("This validator couldn't read the delegation managers this change would free, so nothing is offered to sign. It asks again in a minute."))), ready: false, rows: [] };
  if (list === null) return { node: h("div.fnote.dim.mt12", icon("info", "g"), h("span", tr("Reading the delegation managers this change would free…"))), ready: false, rows: [] };
  const done = F.revokedManagers || {};
  const left = list.filter((r) => !done[managerKey(r)]);
  if (!left.length) return { node: null, ready: true, rows: [] };
  const keep = F.keepManagers || (F.keepManagers = {});
  const rows = left.filter((r) => !keep[managerKey(r)]);
  const idle = (!F.phase || F.phase === "idle") && !F.managers;
  const fee = rows.length ? revokeFee(S, A, F, id, rows) : null;
  const feeLine = !rows.length ? null : fee !== null ? `Each revoke can cost up to ${feeAmount(fee, true)} ${curOf(S)}.` : F.revokeFee && F.revokeFee.state === "fail" ? "This validator couldn't work out a revoke's fee, so nothing is offered to sign. Try again in a moment." : "Working out each revoke's fee…";
  const node = h("div.card.mt16.managers",
    h("p.statehead", icon("alert", "g"), h("span", how === "now" ? MANAGERS_WORDS : MANAGERS_WORDS_WAITING)),
    // the identity's, then each staying wallet's, under the card's own words (idextras.js freedManagersCard)
    groupsOf(left).map(([holder, rows]) => [h("p.small.m0", h("b", holder ? otherFreed(holder) : IDENTITY_FREED)),
      h("ul.idwlist", rows.map((r) => {
        const k = managerKey(r), on = !keep[k];
        return h("li.idwrow", h("label.check",
          h("input", { type: "checkbox", checked: on, disabled: !idle, "aria-label": tr`Revoke manager ${lc(r.delegate)}`, onchange: () => { keep[k] = on; A.rerender(); } }),
          h("span", tr`Revoke ${managerWords(r)}`)));
      }))]),
    F.managers ? h("p.small.m0", { role: "status" }, F.managers.words)
      : h("p.cap.m0", rows.length ? tr`${rows.length === 1 ? "It is" : `These ${rows.length} are`} revoked first, each signed in your wallet and recorded on the chain before the next, ${then}.` : tr("None is revoked: they can act once the rules end.")));
  return { node: [node, feeLine ? h("p.cap.m0.mt8", feeLine) : null], ready: !rows.length || fee !== null, rows };
}
// How long a revoke may take to be recorded: polled every `pollMs`, at
// most `tries` times.
export const RECORDING = { pollMs: 2000, tries: 150 };
// Whether `txId` is in a block: true, its failing code ("0x2120") or
// "failed" when it failed there, null when it wasn't recorded in time.
// Each answer is the gate's too (pending.js noteTx), so a revoke that
// landed holds the namespace no longer.
async function recorded(S, txId) {
  for (let i = 0; i < RECORDING.tries; i++) {
    let t = null;
    try { t = (await getJson(`${ID_API}/tx/${lc(txId)}`)).data; } catch (_) { t = null; }
    if (t) noteTx(S, txId, t);
    if (t && (t.status === "in_block" || t.status === "final")) return true;
    if (t && t.status === "failed") return String((t.result && t.result.code) || "failed").toLowerCase();
    await new Promise((r) => setTimeout(r, RECORDING.pollMs));
  }
  return null;
}
// DELEGATION_ABSENT (chain-tx codes.rs), as GET /tx/{id} gives a failing
// result's code.
const DELEGATION_ABSENT_CODE = "0x2120";
// The ticked managers' revokes, one by one, each signed by `signer` for
// the identity at the next nonce of its namespace and recorded in a block
// before the next. Returns { nonce } for the step after them (null: the
// node's next) and `nothing`, what a stop of that step says stands (the
// revokes on the chain), or false with words on the screen.
export async function revokeManagers(S, A, F, principal, signer, all) {
  // never one this screen already saw recorded (a press from a stale draw)
  const rows = all.filter((r) => !(F.revokedManagers || {})[managerKey(r)]);
  const n = rows.length;
  let nonce = null;
  let done = 0;
  // a stop asks the revoke's fee again (revokeFee), so the next press is
  // held to a figure drawn after it
  const stopped = (words) => { F.managers = null; F.revokeFee = null; F.msg = words; F.phase = "idle"; A.rerender(); return false; };
  const went = () => (done ? `${done} of ${n} managers ${done === 1 ? "was" : "were"} revoked before it stopped. The wallet wasn't removed.` : "Nothing was changed.");
  // every revoke held to the one figure the card showed when Sign was
  // pressed (revokeFee): read once, before the first
  const quoted = F.revokeFee && F.revokeFee.state === "ok" ? F.revokeFee.maxFee : null;
  if (quoted === null) return stopped(FEE_NOT_SHOWN);
  F.alreadyRevoked = 0;
  for (const r of rows) {
    const before = F.alreadyRevoked ? `${F.alreadyRevoked === 1 ? "1 manager was" : `${F.alreadyRevoked} managers were`} already revoked. ` : "";
    F.managers = { words: `${before}Revoking manager ${done + 1} of ${n}: sign it in your wallet.` };
    const holder = r.scope === "identity" ? principal : r.holder;
    const step = { op: "DELEGATION_REVOKE", principal, signer, body: revokeBody({ ...r, holder }), stay: true, nothing: done ? went() : null, shown: quoted };
    // every step on lane 0, the first too: the node gives the first its
    // next nonce there, and each later one asks for its own
    Object.assign(step, nonce !== null ? { nonce: nonce.toString(), nonceLane: 0 } : { nonceLane: 0 });
    const out = await signFirst(S, A, F, step);
    if (!out || !out.sent) {
      if (out && !out.sent) return stopped(`This revoke needs other signers, so it became a signing request. ${went()}`);
      F.managers = null;
      F.revokeFee = null;
      A.rerender();
      return false;
    }
    F.managers = { words: tr`Waiting for manager ${done + 1} of ${n}'s revoke to be recorded on the chain…` };
    F.phase = "sending";
    A.rerender();
    const ok = await recorded(S, out.txId);
    // A revoke that fails in its block as DELEGATION_ABSENT named no record.
    // That is a manager already revoked (an earlier press's revoke recorded
    // after this screen stopped waiting) only if the holder's managers, read
    // again, no longer hold that delegate for that collection; else the
    // revoke named another record than the manager's (a key the read gave
    // wrong), the manager stays, and nothing more goes.
    let already = false;
    if (ok === DELEGATION_ABSENT_CODE) {
      let live = null;
      try { live = await managersPages(holder); } catch (_) { live = null; }
      if (live === null) return stopped(`A revoke found no record to revoke, and this validator couldn't read the managers again to tell whether it was already revoked. ${went()}`);
      const stays = live.some((x) => Number(x.useCase) === MANAGER_USE && inForce(S, x) && x.scope === r.scope && same(x.delegate, r.delegate) && same(x.collection, r.collection));
      if (stays) return stopped(`A revoke didn't match manager ${lc(r.delegate)}'s record on the chain, so that manager is still in force. ${went()}`);
      already = true;
    }
    if (ok !== true && !already) return stopped(`${ok === null ? "A revoke wasn't recorded in time." : "A revoke failed on the chain."} ${went()}`);
    if (already) F.alreadyRevoked = (F.alreadyRevoked || 0) + 1;
    done++;
    (F.revokedManagers || (F.revokedManagers = {}))[managerKey(r)] = true;
    nonce = BigInt(out.nonce) + 1n;
  }
  F.managers = null;
  F.phase = "idle";
  return { nonce: nonce === null ? null : nonce.toString(), nothing: done ? `${done === 1 ? "1 manager was" : `${done} managers were`} revoked first. The wallet wasn't removed.` : null };
}

// A wallet only the waiting change names: no member of the rules in force,
// so the chain refuses it as the first signer of its own removal (0x0205);
// a member removes it under Remove a wallet, which drops that change (or
// recovery) and leaves the rules in force as they are (chain-exec
// bindings/mod.rs:320-322).
const waitingWhat = (R) => (R && R.pending && R.pending.kind === "recovery" ? "recovery" : "change");
const waitingNames = (R) => `A waiting ${waitingWhat(R)} of your signing rules names this wallet, so it can't leave by itself. A member of the rules removes it under Remove a wallet. Removing it drops that ${waitingWhat(R)}, and the rules in force stay.`;
// What a named wallet's going does to the rules, the same on Leave and
// Remove a wallet (CHAIN-SPEC 1.9's unbinding rule, chain-exec
// bindings/mod.rs:265-322 policy_unbound): every rule becomes ALL over the
// members still bound, and a waiting rules change or recovery is dropped;
// with no other member bound the rules end, and from rule version 11 the
// identity control rule has the long-standing wallets sign a join,
// another wallet's removal or first rules (chain-exec control.rs:1-28).
// Only the waiting change naming it: that change goes, the rules in force
// stay. `verb`: "Leaving" or "Removing it". Null when neither names it.
export const RULES_DROPPED = "A rules change or recovery waiting to take effect is dropped.";
export const RULES_ENDED = "Each wallet then signs on its own, but adding or removing another wallet needs your long-standing wallets.";
export function rulesAfterGoing(R, w, verb) {
  const named = (p) => !!(p && (p.members || []).some((m) => same(m.address, w)));
  if (!R || !R.policy) return null;
  if (named(R.policy)) {
    const rest = (R.policy.members || []).filter((m) => !same(m.address, w) && m.bound !== false);
    if (!rest.length) return `${verb} ends your signing rules. ${RULES_ENDED} ${RULES_DROPPED}`;
    const who = rest.length === 1 ? `${short(rest[0].address)} alone signs each change they cover` : "each change they cover needs every wallet they name that stays";
    return `${verb} changes your signing rules. Until you set new ones, ${who}. ${RULES_DROPPED}`;
  }
  if (named(R.pending && R.pending.policy)) return `Only the waiting ${waitingWhat(R)} of your signing rules names it. Removing it drops that ${waitingWhat(R)}, and the rules in force stay.`;
  return null;
}
// A wallet the rules in force name whose signature the rule for changing
// wallets and rules can't count: no set of the members meets that rule
// with it and fails without it (signersWith). The chain takes a named
// wallet's own leaving only under that rule (chain-tx envelope.rs
// self_removal_governed :1086-1102), its signers judged by the
// minimal-set rule (envelope.rs:1186-1198, shared.rs minimal_set_ok
// :803-806), so such a wallet never leaves by itself. With no such rule
// the page says what it did before.
// A named wallet whose own signature meets that rule (6529.io's words).
export const RULES_LEAVE_ALONE = "Your signing rules let this wallet leave by signing for itself.";
export const RULES_UNCOUNTED = "Your signing rules don't count this wallet's signature, so it can't leave by itself. A wallet the rules count removes it under Remove a wallet.";
function uncounted(policy, w) {
  const m = ((policy && policy.members) || []).find((x) => same(x.address, w));
  const r = ((policy && policy.rules) || []).find((x) => x.class === "policy");
  return !!(m && r && signersWith(r.tree, m.index) === Infinity);
}
// Whether wallet w leaves only by Remove a wallet, signed by the rules'
// own wallets: only the waiting change names it, or the rules in force
// name it without counting its signature.
export function leavesOnlyByOthers(S, w) {
  const R = identityRules(S);
  const named = (p) => !!(p && (p.members || []).some((m) => same(m.address, w)));
  if (!R || !R.policy) return false;
  if (!named(R.policy)) return !!(R.pending && named(R.pending.policy));
  return uncounted(R.policy, w);
}
// Remove a wallet under the rules, that wallet chosen (Identity's Leave of
// a wallet only the waiting change names).
export function removeUnderRules(S, A, w) {
  const F = flowOf(S);
  clearPre(F);
  Object.assign(F, { path: "/identity/rules/remove", form: { wallet: lc(w) }, msg: null, phase: "idle" });
  A.go("/identity/rules/remove");
}
// What a wallet leaving does to the identity's signing rules (Identity's
// Leave, identity.js removalWords): who signs its leaving, then
// rulesAfterGoing's words. Null when the wallet isn't a member, or there
// are no rules.
export function leavingWords(S, w) {
  const R = identityRules(S);
  const named = (p) => !!(p && (p.members || []).some((m) => same(m.address, w)));
  if (!R || !R.policy || !(named(R.policy) || named(R.pending && R.pending.policy))) return null;
  // the chain takes a named wallet's leaving only under the rule for the
  // wallets and the rules, so one stolen wallet can't rewrite them
  const rule = (R.policy.rules || []).find((r) => r.class === "policy");
  if (!named(R.policy)) return waitingNames(R);
  // three cases under the rule: never by itself, by itself, or with others
  if (uncounted(R.policy, w)) return `${RULES_UNCOUNTED} ${rulesAfterGoing(R, w, "Removing it")}`;
  if (rule && meetsAlone(R.policy, "policy", w)) return `${RULES_LEAVE_ALONE} ${rulesAfterGoing(R, w, "Leaving")}`;
  const needs = rule ? `Your signing rules name it, so its leaving needs ${ruleWords(rule.tree, R.policy.members)}. It signs first, then the others, here or in their own app.` : "Your signing rules name it.";
  return `${needs} ${rulesAfterGoing(R, w, "Leaving")}`;
}

// Why the first signer shouldn't sign a draft, from the node's reading of
// it with no signature yet; null when it may.
// When the connected wallet has its own approval rules on 6529 and they
// need more than its signature: a shared wallet's change
// (PASSKEY_MEMBER_WORDS, the member field's words), or an identity's.
// This release has no way to add the wallet's other approvals here, so
// neither names a next step.
// Under "Sign in your browser": what the button opens.
export const BROWSER_SIGN_WORDS = "This opens this page in your default browser, signed in. Your wallet signs there.";
export const OWN_RULES_WORDS = "This wallet has its own approval rules on 6529, and they need more than its signature for this change, so it can't sign it here yet.";
export function signWords(d, acct) {
  if (!d) return tr("This validator couldn't read the change.");
  if (d.effect && d.effect.fails) return effectFailWords(d.effect);
  if (d.admission) return tr("The chain's rules would refuse this change as it stands.");
  const r = d.rule || {};
  if (r.kind === "none") return tr("The account has no rule for this change, so no wallet can sign it.");
  // a wallet with rules of its own: the node's judgement of the connected
  // wallet's key alone, when it was asked with it (entry0Key)
  if (r.kind === "wallet" && r.entry0Alone && same(r.entry0Alone.key, acct) && r.entry0Alone.ok === false) return d.principal && d.principal.kind === "shared" ? PASSKEY_MEMBER_WORDS : OWN_RULES_WORDS;
  if (r.kind === "rule") {
    const m = (r.members || []).find((x) => same(x.address, acct));
    if (!m || m.bound === false) return tr("The connected wallet isn't a member of the rule for this change.");
    if (!m.helps) return tr("The connected wallet's signature doesn't count toward the rule for this change.");
  }
  if (r.kind === "every" && !(r.wallets || []).some((w) => same(w.address, acct))) return tr("The connected wallet isn't in the identity.");
  return null;
}

// The delegation uses the money rule governs: each redirects value (all
// uses, minting, airdrops, the primary address).
export const MONEY_USES = [1, 2, 3, 997];
// The rule version from which giving proxy TDH and moving a proxy's end date
// are money for an identity with rules (P65's row at rule version 12):
// ending a proxy, from either side, and rating with proxy TDH stay one wallet's.
export const PTDH_MONEY_FROM = 12;
// The chain's rule version, as the page reads it for every row (GET
// chain's rule_version, chain.js rulesV7 and rulesV8).
const ruleVersionOf = (S) => Number(S && S.chain && S.chain.rule_version) || 0;
// The class an identity's change falls in while rules are in force (rule
// version 9, as the chain's `policy_class` reads the body; `rv`, the
// chain's rule version): "money", "policy", or null for a change one
// wallet makes alone.
export function ruledClass(spec, R = null, rv = 0) {
  if (!spec || !spec.principal) return null;
  const named = (p, w) => !!(p && (p.members || []).some((m) => same(m.address, w)));
  switch (spec.op) {
    case "IDENTITY_JOIN": return "policy";
    // a wallet leaving itself: the rule for wallets and rules when the
    // rules in force or their waiting change name it
    case "IDENTITY_REMOVE": {
      const w = spec.body && spec.body.wallet;
      if (!same(w, spec.signer)) return "policy";
      return R && R.policy && (named(R.policy, w) || named(R.pending && R.pending.policy, w)) ? "policy" : null;
    }
    case "DELEGATION_SET":
    case "DELEGATION_REVOKE": return MONEY_USES.includes(Number(spec.body && spec.body.useCase)) ? "money" : null;
    case "BALANCE_TRANSFER": return "money";
    // from rule version 12: giving proxy TDH and a proxy's new end date
    case "PTDH_GRANT":
    case "PTDH_END_SET": return Number(rv) >= PTDH_MONEY_FROM ? "money" : null;
    default: return null;
  }
}
// Proxy TDH under the identity's rules (money from rule version 12): a
// proxy or its new end date goes as any money change does, signed here
// first and then by the rule's other signers (signFirst, Sign a request).
// What stops it before Sign is a wallet the money rule doesn't name, or
// rules with no money rule: its signature never counts (`lentTdhStop`).
// Whether the members in `set` (indexes) meet a rule's tree (the node's
// JSON: member, all, any, atLeast).
const meetsSet = (t, set) => {
  if (!t) return false;
  if (t.op === "member") return set.has(Number(t.member));
  const n = (t.of || []).filter((x) => meetsSet(x, set)).length;
  return t.op === "all" ? n === (t.of || []).length && n > 0 : t.op === "any" ? n >= 1 : t.op === "atLeast" ? n >= Number(t.k) : false;
};
// The fewest signatures that meet a rule's tree with member `i`'s counting
// among them (the set meets it, and without `i` it doesn't): one when it
// meets the rule alone; Infinity when its signature can't count. Found by
// trying the sets of the tree's members, at most 16 of them, so a member
// in two branches counts once.
export function signersWith(tree, i) {
  const ms = [...treeMembers(tree)].filter((m) => m !== Number(i)).slice(0, 15);
  if (!treeMembers(tree).has(Number(i))) return Infinity;
  let best = Infinity;
  for (let mask = 0; mask < 1 << ms.length; mask++) {
    const set = new Set([Number(i), ...ms.filter((_, j) => mask & (1 << j))]);
    if (set.size >= best || !meetsSet(tree, set)) continue;
    set.delete(Number(i));
    if (!meetsSet(tree, set)) best = set.size + 1;
  }
  return best;
}
// Whether `signer` meets the rule for class `cls` on its own: a bound
// member the node's reading of the rules lists as meeting it alone (or,
// with no such list, whose own signature meets its tree).
export function meetsAlone(policy, cls, signer) {
  const r = ((policy && policy.rules) || []).find((x) => x.class === cls);
  const m = ((policy && policy.members) || []).find((x) => same(x.address, signer));
  if (!r || !m || m.bound === false) return false;
  return Array.isArray(r.alone) ? r.alone.map(Number).includes(Number(m.index)) : signersWith(r.tree, m.index) === 1;
}
// Why giving proxy TDH, or moving a proxy's end date, can't be signed from
// wallet `signer` under the identity's rules, in words; null when it can
// (no rules govern it, or the money rule names the wallet), undefined
// while the rules are read.
export function lentTdhStop(S, op, signer) {
  if (!PTDH_REQUEST_OPS.includes(op) || !ruledClass({ op, principal: true }, null, ruleVersionOf(S)) || !rulesOpen(S)) return null;
  const R = identityRules(S);
  if (R === undefined) return undefined;
  if (!R || !R.policy) return null;
  const pol = R.policy, lend = op === "PTDH_GRANT";
  const r = (pol.rules || []).find((x) => x.class === "money");
  if (!r) return tr`Your identity's rules have no rule for ${lend ? "granting proxy TDH" : "when a proxy ends"}, so no wallet can sign it.`;
  const m = (pol.members || []).find((x) => same(x.address, signer));
  if (m && m.bound !== false && treeMembers(r.tree).has(Number(m.index))) return null;
  // its signature never counts: a wallet the money rule names starts it,
  // one that meets the rules on its own named first
  const others = (pol.members || []).filter((x) => x.bound !== false && !same(x.address, signer) && treeMembers(r.tree).has(Number(x.index)));
  const alone = others.filter((x) => meetsAlone(pol, "money", x.address)).map((x) => short(x.address));
  const named = others.map((x) => short(x.address));
  const go = lend ? "Grant proxy TDH" : "Change it";
  return [tr`Your identity's rules don't let this wallet ${lend ? "grant proxy TDH" : "change when a proxy ends"}.`,
    alone.length ? tr`${go} from ${listWords(alone, "or")}, which ${alone.length === 1 ? "meets" : "each meet"} them on ${alone.length === 1 ? "its" : "their"} own.`
      : named.length ? tr`${go} from a wallet they name for it: ${listWords(named, "or")}.` : tr`No wallet of your identity can ${lend ? "grant proxy TDH" : "change it"} under these rules.`].join(" ");
}

// An identity screen's change (identity.js) under the identity's rules:
// with stand-ins for the co-signers its rule needs and a day to gather
// them; null when no rule governs it, undefined while the rules are read.
export function underRules(S, spec) {
  // a wallet leaving itself is governed only when the rules name it, so
  // it waits for them too
  const rv = ruleVersionOf(S);
  const could = spec && spec.op === "IDENTITY_REMOVE" ? !!spec.principal : !!ruledClass(spec, null, rv);
  if (!could || !rulesOpen(S)) return null;
  const R = identityRules(S);
  if (R === undefined) return undefined;
  const cls = ruledClass(spec, R, rv);
  if (!R || !cls) return null;
  const extra = spec.op === "IDENTITY_JOIN" || (spec.op === "IDENTITY_REMOVE" && !same(spec.body.wallet, spec.signer)) ? [spec.body.wallet] : [];
  // proxy TDH from a wallet that meets the rule alone: one signature, so
  // its draft keeps the one-signature room a proxy's send is sized for
  const lone = PTDH_REQUEST_OPS.includes(spec.op) && meetsAlone(R.policy, cls, spec.signer);
  return { op: spec.op, principal: spec.principal, signer: spec.signer, body: spec.body, cosigners: lone ? [] : standIns(R.policy, cls, spec.signer, extra), validMs: REQUEST_VALID_MS };
}

// Stand-ins for the co-signers a rule needs at most: other members, as
// many as its largest minimal set less one (entry 0).
export function standIns(policy, cls, signer, extra = []) {
  if (!policy) return [];
  const r = (policy.rules || []).find((x) => x.class === cls);
  const most = r && Number(r.most) > 1 ? Number(r.most) - 1 : 0;
  return (policy.members || []).map((m) => lc(m.address)).filter((a) => !same(a, signer) && !extra.some((x) => same(x, a))).slice(0, most);
}
// Whether the connected wallet is a member that counts in `cls`'s rule:
// one in some set of signers that meets it and doesn't without it, as
// `uncounted` reads it; a member of the tree that no such set needs signs
// for nothing (the node's reading of the draft stops it).
export function memberWho(policy, cls, acct, kind, name) {
  const r = (policy.rules || []).find((x) => x.class === cls);
  const counts = (x) => !!r && x.bound !== false && signersWith(r.tree, x.index) !== Infinity;
  const m = (policy.members || []).find((x) => same(x.address, acct));
  if (m && counts(m)) return { ok: true, words: cls === "recovery" ? tr("It may start a recovery, so it signs first.") : tr("A member of this rule, so it signs first.") };
  const list = (policy.members || []).filter(counts).map((x) => short(x.address));
  if (!r) return { ok: false, words: tr("These rules have no rule for this change, so no wallet can sign it.") };
  return { ok: false, words: tr`It isn't a member of this rule. Switch in ${name} to ${list.length ? listWords(list, "or") : "a member"}.` };
}

// ---------------------------------------------------------------- Transactions
// The Transactions page's group for these screens (txfamilies.js
// txEntries): the page lists each while the chain runs the operation it
// names. Sign a request and Signing rules need signing rules (POLICY_SET),
// the shared wallets' screens shared wallets (SHARED_CREATE). `o.identity`:
// this wallet's identity, null for none, undefined while unknown.
export function txEntries(S, o = {}) {
  const e = (route, glyph, name, line, op) => ({ route, glyph, name, line, op });
  const id = o.identity !== null;
  return {
    key: "rules", label: tr("Shared wallets and signing rules"), entries: [
      e(SIGN_PATH, "cert", tr("Sign a request"), tr("Paste a code another member sent you. Your validator reads it before your wallet signs."), "POLICY_SET"),
      e("/shared", "person", tr("Shared wallets"), tr("Send from one, add to it, or change its rules. Enough of its members sign."), "SHARED_CREATE"),
      e("/shared/create", "plus", tr("Create a shared wallet"), tr("One wallet that several people control together. A wallet in an identity creates it."), "SHARED_CREATE"),
      id ? e("/identity/rules", "key", tr("Signing rules"), tr("How many of your identity's wallets must sign its money and wallet changes."), "POLICY_SET") : null,
    ].filter(Boolean),
  };
}

// ---------------------------------------------------------------- records
// What a record of the four operations, and of a co-signed transaction,
// adds to records.js's sentence (its TYPES say what each type did): the
// lines of its details from the operation's own fields as the node
// decodes them (`t.body`: the typed data's body; `t.signers`: [{ address,
// role }], role 0 the first signer, 2 a co-signer, 4 a joining wallet).
// Never an op code, a field name or a node on screen.

// A policy's flat form (a POLICY_SET, RECOVERY_START or SHARED_CREATE
// body) read back as the node reads one: its members and each class's
// rule as a tree from the run's last node.
const CLASS_NAME = { 1: "money", 2: "policy", 3: "recovery" };
export function policyFromBody(body) {
  const members = ((body && body.members) || []).map((m, index) => ({ index, address: "0x" + String(m.id || "").slice(-40).toLowerCase() }));
  const runs = [];
  for (const n of body && Array.isArray(body.nodes) ? body.nodes : []) {
    const c = Number(n.class);
    if (!runs.length || runs[runs.length - 1].c !== c) runs.push({ c, nodes: [] });
    runs[runs.length - 1].nodes.push(n);
  }
  const argNum = (a) => { const x = String(a || "0x").replace(/^0x/, ""); return x ? parseInt(x, 16) : 0; };
  const tree = (nodes, i, depth = 0) => {
    const n = nodes[i];
    if (!n || depth > 8) return null;
    const of = () => (n.inputs || []).map(Number).filter((j) => j < i).map((j) => tree(nodes, j, depth + 1));
    switch (Number(n.op)) {
      case OP.MEMBER: return { op: "member", member: argNum(n.arg) };
      case OP.ALL: return { op: "all", of: of() };
      case OP.ANY: return { op: "any", of: of() };
      case OP.AT_LEAST: return { op: "atLeast", k: argNum(n.arg), of: of() };
      case 5: return { op: "after", ms: String(argNum(n.arg)) };
      case OP_DELAY: return { op: "delay", hours: argNum(n.arg) };
      default: return { op: "weight" };
    }
  };
  const rules = runs.map((r) => ({ class: CLASS_NAME[r.c] || "other", tree: tree(r.nodes, r.nodes.length - 1) }));
  return { members, rules, recovery: rules.some((r) => r.class === "recovery") };
}

// A new shared account's ID: ObjectId(txId, 0, PRINCIPAL), keccak256 of
// TAG("6529.ObjectId.v1"), txId, 0 and 0x0101, each a 32-byte word.
const word32 = (n) => Array.from({ length: 32 }, (_, i) => (i === 30 ? (n >> 8) & 255 : i === 31 ? n & 255 : 0));
const bytesOf = (x) => { const s = String(x).replace(/^0x/, ""); return Array.from({ length: s.length / 2 }, (_, i) => parseInt(s.slice(2 * i, 2 * i + 2), 16)); };
export function sharedAccountId(txId) {
  const tag = bytesOf(keccak256([..."6529.ObjectId.v1"].map((c) => c.charCodeAt(0))));
  return "0x" + keccak256([...tag, ...bytesOf(txId), ...word32(0), ...word32(0x0101)]);
}

// A record's detail lines, in plain words: who signed and which rule they
// met, then what changed. `kind`: the type's code; `ctx`: { names(address),
// accountKind ("identity" or "shared"), account (the account's rules as
// GET policy reads them now: whether these rules are in force or wait),
// timeMs (the block's time), policyDelayMs, recoveryDelayMs }.
export function ruleRecordLines(kind, t, ctx = {}) {
  const k = lc(kind);
  if (["0x0108", "0x0109", "0x010c"].includes(k)) return proposalRecordLines(k, t, ctx);
  const out = [];
  const all = ((t && t.signers) || []).filter(Boolean);
  const signers = all.filter((s) => s.address);
  // co-signers a read names by their role alone (the explorer's registry)
  const unnamed = all.filter((s) => !s.address && Number(s.role) === 2).length;
  const kindOf = ctx.accountKind || "shared";
  const named = (a) => (ctx.names && ctx.names(a)) || short(a);
  const ruleOf = { "0x0105": "policy", "0x010b": "policy", "0x0106": "recovery", "0x0901": "money", "0x010f": "policy", "0x0110": "policy", "0x0120": "money", "0x0121": "money" }[k];
  if (signers.length + unnamed > 1 && ruleOf) {
    const joiner = signers.find((s) => Number(s.role) === 4);
    const rest = signers.filter((s) => Number(s.role) !== 4).map((s) => named(s.address));
    if (unnamed) rest.push(unnamed === 1 ? "1 other member" : `${unnamed} other members`);
    out.push(tr`Signed by ${listWords(rest)}, meeting the rule for ${classWords(ruleOf, kindOf).toLowerCase()}${joiner ? `, and by the joining wallet ${named(joiner.address)}` : ""}.`);
  } else if (signers.length === 1) {
    out.push(tr`Signed by ${named(signers[0].address)}.`);
  }
  const b = (t && t.body) || {};
  if (k === "0x0105" || k === "0x0106" || k === "0x010a") {
    const P = policyFromBody(b);
    const person = recoveryPersonOf({ members: P.members, rules: P.rules });
    const count = person ? P.members.length - 1 : P.members.length;
    const who = `${count} ${count === 1 ? "member" : "members"}${person ? ` and a recovery person, ${named(person)}` : ""}.`;
    if (k === "0x010a" && t.id) out.push(tr`Its ID is ${short(sharedAccountId(t.id))}. ${who}`);
    else if (!Array.isArray(b.nodes)) out.push(upFirst(who));
    // the rules in words where the read gives their nodes
    if (Array.isArray(b.nodes)) {
      const names = (a) => (person && same(a, person) ? `${short(a)} (recovery person)` : ctx.names ? ctx.names(a) : null);
      for (const r of P.rules) out.push(`${classWords(r.class, kindOf)}: ${ruleWords(r.tree, P.members, names)}.`);
      if (!P.recovery) out.push(kindOf === "shared" ? tr("No recovery person.") : tr("No recovery rule."));
    }
    if (k === "0x0105" || k === "0x0106") out.push(whenRulesApply(k, b, ctx));
  }
  return out;
}
// Whether a record's rules are in force, wait, or no longer stand, from
// the account's rules as read now (`ctx.account`); without that read,
// when they would apply. `ctx.now`: the node's time in ms, else this
// computer's.
function whenRulesApply(k, body, ctx) {
  const same2 = (p) => !!(p && p.body) && JSON.stringify(canon(p.body)) === JSON.stringify(canon(body));
  const R = ctx.account;
  const recovery = k === "0x0106";
  if (R && Array.isArray(body.nodes)) {
    const due = !!R.pending && pastItsDate(R.pending, Number.isFinite(ctx.now) ? ctx.now : Date.now());
    if (R.pending && same2(R.pending.policy) && due) return recovery ? tr("The recovery waits until the network has checked the wallets that signed it, unless the current rules' signers cancel it.") : tr("These looser rules wait until the network has checked the wallets that signed them, unless the current rules' signers cancel them.");
    if (R.pending && same2(R.pending.policy)) return tr`${recovery ? "The recovery waits" : "These looser rules wait"} until ${whenHere(sec(R.pending.appliesAtMs))}, unless the current rules' signers cancel ${recovery ? "it" : "them"}.`;
    if (same2(R.policy)) return recovery ? tr("The recovery applied: these are the rules in force now.") : tr("These are the rules in force now.");
    return recovery ? tr("The recovery didn't apply, or later rules replaced it.") : tr("These aren't the rules in force now: later rules replaced them, or they were cancelled before they applied.");
  }
  const t = Number(ctx.timeMs);
  if (recovery) {
    const wait = msOf(ctx.recoveryDelayMs, RECOVERY_DELAY_MS);
    return t > 0 ? tr`They replace the rules ${whenHere(sec(t + wait))}, unless the current rules' signers cancel them.` : tr`They replace the rules ${waitText(wait)} after this block, unless the current rules' signers cancel them.`;
  }
  return tr`Stricter rules applied at once. Looser ones wait ${waitText(msOf(ctx.policyDelayMs, POLICY_DELAY_MS))} after this block.`;
}
// The same lines from the explorer's transaction (node-api TxView): its
// `kind` code, its `op` (the decoded fields: a policy's `members` and,
// where given, `nodes`) and its `signers` ({ role, wallet }).
const ROLE = { signer: 0, sponsor: 1, cosigner: 2, joiner: 4 };
export function recordDetails(t, ctx = {}) {
  if (!t) return [];
  const signers = (t.signers || []).map((x) => ({ role: ROLE[x.role] ?? -1, address: x.wallet || null }));
  const op = t.op || {};
  const body = { ...op, members: (op.members || []).map((m) => ({ kind: 1, id: m.id })) };
  return ruleRecordLines(t.kind, { id: t.id, body, signers }, ctx);
}

// ---------------------------------------------------------------- the identity's screens
function identityScreen(S, A, id, R) {
  const p = S.path;
  if (p === "/identity/rules") return identityRulesScreen(S, A, id, R);
  if (!R) return answer(tr("This identity has no signing rules."), byChain(S, "Each wallet signs on its own, but adding or removing another wallet needs your long-standing wallets.", "Any one of its wallets signs each change.", RULES_NONE_SUB_UNSURE), h("div.btns", btn(tr("Set signing rules"), { href: "/identity/rules" }), btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" })));
  if (p === "/identity/rules/cancel") return cancelScreen(S, A, id.principalId, R, "identity", "/identity");
  if (p === "/identity/recovery") return recoveryScreen(S, A, id.principalId, R, "identity", "/identity", id);
  if (p === "/identity/rules/add") return joinScreen(S, A, id, R);
  if (p === "/identity/rules/remove") return removeScreen(S, A, id, R);
  return answer(tr("No such page."), tr("Go back to Identity."));
}

// Set or change an identity's signing rules. Its members are its wallets
// that have signed on the chain; its first rules need every wallet to sign.
function identityRulesScreen(S, A, id, R) {
  const first = !R;
  // the first rules under the control rule: control_signers, each signer
  // long-standing (chain-tx envelope.rs:1624-1650, chain-exec
  // control.rs:10-12). The node's reading of the draft lists every wallet
  // (chain-api policy.rs:783-785), so each must be long-standing here.
  // Sign waits for the control read itself, whatever the rule version
  // says; the rule version words the screen only while the read is out
  const ctl = first ? controlOf(S, A, id.principalId) : undefined;
  const control = first ? controlDecides(S, ctl) : false;
  const held = first && controlHeld(ctl);
  return screen(S, A, {
    title: first ? tr("Set signing rules") : tr("Change the signing rules"),
    // 20 words, the lede's budget: with the auditor's note under it, the
    // phone's first screen was 92 of its 90 (0.31.1)
    lede: first ? (control ? tr("Choose which wallets must sign. Your long-standing wallets set these first rules, and signed by more than half of them they apply at once.") : control === false ? tr("Choose which wallets must sign. Every wallet signs these first rules, so one stolen wallet can't lock out the others.") : tr("Choose which wallets must sign.")) : tr`Stricter rules apply at once. Looser ones wait ${waitText(policyDelay(S))}, so the current signers can cancel them.`,
    note: coverNote(".mb16", S),
    back: "/identity",
    form: (C) => {
      const { f, acct, name } = C;
      const all = (id.wallets || []).map(lc);
      // the policy read of an identity carries its wallets, each with
      // whether it has signed on the chain (only such a wallet is a member)
      const ws = (S.rv && S.rv.id && S.rv.id.wallets) || [];
      const isProven = (a) => { const w = ws.find((x) => same(x.address, a)); return w ? !!w.proven : true; };
      if (!f.members) {
        f.members = R && R.policy ? R.policy.members.map((m) => lc(m.address)).filter((a) => all.includes(a)) : all.filter(isProven);
        const n = f.members.length;
        if (R && R.policy) for (const r of R.policy.rules || []) { const k = thresholdOf(r.tree, n); if (k != null) f[r.class] = k; }
        if (R && R.policy && R.policy.recovery) f.recoveryOn = true;
      }
      const unproven = all.filter((a) => !isProven(a));
      const chips = h("div.fld", h("span.fl", h("span.flname", tr("Members"))),
        h("div.idchips", all.map((a) => {
          const on = f.members.includes(a), okp = isProven(a);
          return h("button", { type: "button", class: `idchip mono${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: C.busy || !okp, onclick: () => { f.members = on ? f.members.filter((x) => x !== a) : all.filter((x) => x === a || f.members.includes(x)); C.A.rerender(); } }, short(a));
        })),
        unproven.length ? h("p.cap.m0.mt8", tr`${listWords(unproven.map(short))} ${unproven.length === 1 ? "hasn't" : "haven't"} signed anything on the 6529 chain yet, so ${unproven.length === 1 ? "it can't be a member. Sign any change with it" : "they can't be members. Sign any change with each"} first.`) : null);
      const members = all.filter((a) => f.members.includes(a) && isProven(a));
      const E = rulesEditor(C, f, members, "identity", { names: nameOf(S) });
      const body = members.length ? policyBody(members, E.r) : null;
      const notes = members.length ? ruleWarnings({ n: members.length, ...E.r, kind: "identity" }) : [];
      const who = first ? { ok: all.includes(acct), words: all.includes(acct) ? tr("A wallet of the identity. It signs first, then every other wallet.") : tr`It isn't in this identity. Switch in ${name} to one of its wallets.` }
        : memberWho(R.policy, "policy", acct, "identity", name);
      return {
        fields: h("div.card.sendcard", chips, E.fields, members.length ? null : h("p.fielderr", icon("alert", "g"), tr("Choose at least one wallet.")),
          first ? h("p.cap.m0.mt12", control ? FIRST_NEEDS_ALL_CONTROL : FIRST_NEEDS_ALL) : null,
          h("p.cap.m0.mt8", allowanceWords(S))),
        // the control read while asked, failed or empty: its line, and
        // nothing drafted, previewed or signed until it is in
        held: held ? h("p.cap.mt12", ctl === undefined ? CONTROL_READING : CONTROL_UNREAD) : null,
        ready: !!body && !held, who, notes, kindWords: "new signing rules",
        control: !!control,
        stops: control && !held ? (desc) => firstNotLongStanding(desc, ctl) : null,
        spec: () => ({ op: "POLICY_SET", principal: id.principalId, signer: acct, body, cosigners: first ? all.filter((a) => !same(a, acct)) : standIns(R.policy, "policy", acct) }),
      };
    },
  });
}

// The cancel form's line on when the waiting change applies: its date, or,
// past it while the network checks the wallets that signed it, none.
export function cancelWhenWords(w, now) {
  const what = w.kind === "recovery" ? tr("The recovery") : tr("The change");
  return pastItsDate(w, now) ? tr`${what} applies once the network has checked the wallets that signed it, unless someone cancels it.`
    : tr`${what} applies on ${whenHere(sec(w.appliesAtMs))} unless someone cancels it.`;
}
// Cancel a waiting change or recovery: under the rules' POLICY rule.
function cancelScreen(S, A, principal, R, kind, back) {
  const w = R && R.pending;
  if (!w) return answer(tr("Nothing is waiting."), tr("The rules in force stay as they are."), h("div.btns", btn(tr("Back"), { href: back, cls: "btn-ghost" })));
  const recovery = w.kind === "recovery";
  return screen(S, A, {
    title: recovery ? tr("Cancel the recovery") : tr("Cancel the waiting change"),
    lede: recovery ? tr("The recovery stops. The rules in force stay.") : tr("The looser rules never apply. The rules in force stay."),
    back,
    form: (C) => ({
      fields: h("div.card.sendcard", h("p.small.m0", h("b", cancelWhenWords(w, nodeNow(S)))), rulesCard(S, w.policy, kind)),
      ready: true, shared: kind === "shared", kindWords: "a cancel",
      who: memberWho(R.policy, "policy", C.acct, kind, C.name),
      blocked: feeShort(S, A, C, R.policy, "policy"),
      spec: () => ({ op: "POLICY_CANCEL", principal, signer: C.acct, body: { kind: recovery ? 2 : 1, proposalId: ZERO32 }, cosigners: standIns(R.policy, "policy", C.acct), nonceLane: STOP_LANE, walletRules: ownRulesOf(R.policy, C.acct) }),
    }),
  });
}
// Whether whoever pays the drafted fee holds it, before any wallet signs:
// the account's balance, or the signing wallet's own when the account
// can't pay. Short: what it needs and holds, how to get $fake6529, and
// the rule's other wallets with what each holds (any of them can sign
// first instead). Null while unknown or when it can pay.
function balanceAt(S, A, a) {
  return asked(S, A, `bal:${lc(a)}`, () => getJson(`/api/v1/chain/account/${lc(a)}`).then((v) => (v && digits(String(v.available)) ? String(v.available) : "0"), (e) => (e && e.status === 404 ? "0" : "?")), 15000);
}
export function feeShort(S, A, C, policy, cls) {
  const F = flowOf(S);
  const d = F.pre && F.pre.state === "ok" ? F.pre.draft : null;
  if (!d || !d.fee || !digits(String(d.fee.maxFee)) || !d.feePayer) return null;
  const p = d.feePayer, need = BigInt(d.fee.maxFee);
  const has = balanceAt(S, A, p.account);
  if (!digits(has) || BigInt(has) >= need) return null;
  const cur = curOf(S);
  const wallet = p.kind === "wallet";
  const who = wallet ? (same(p.account, C.acct) ? "This wallet" : `Wallet ${short(p.account)}`) : p.kind === "shared" ? "The shared wallet" : "The identity";
  // the rule's other wallets that hold the fee: any of them can sign first
  const r = ((policy && policy.rules) || []).find((x) => x.class === cls);
  const named = r ? treeMembers(r.tree) : new Set();
  const others = ((policy && policy.members) || []).filter((m) => named.has(Number(m.index)) && m.bound !== false && !same(m.address, C.acct))
    .map((m) => [m.address, balanceAt(S, A, m.address)]).filter(([, b]) => digits(b) && BigInt(b) >= need)
    .map(([x, b]) => `${short(x)} (holds ${coins(S, b)})`);
  return h("div.card.bad-card.mt12.feeshort", { role: "status" },
    h("p.statehead.bad", icon("alert", "g"), h("span", tr`${who} needs ${coins(S, need.toString())} to pay the fee, and it has ${coins(S, has)}.`)),
    wallet ? h("p.small", tr`Get ${cur} first: send some to `, h("span.mono.cosaddr", lc(p.account)), tr(" from any wallet."))
      : p.kind === "shared" ? h("p.small", tr`Get ${cur} first: add some to the shared wallet from any wallet.`) : h("p.small", tr`Get ${cur} first: send some to the signing wallet, `, h("span.mono.cosaddr", lc(C.acct)), ", from any wallet."),
    wallet && others.length ? h("p.small", tr`Other wallets that can sign this first instead: ${listWords(others)}.`) : null,
    h("div.btns.mt8", wallet ? btn(tr`Send ${cur}`, { href: "/transactions/send", cls: "btn-sm btn-ghost", icon: "out" })
      : p.kind === "shared" ? btn(tr`Add ${cur}`, { href: `/shared/${lc(p.account)}/fund`, cls: "btn-sm btn-ghost", icon: "in" }) : btn(tr`Send ${cur}`, { href: "/transactions/send", cls: "btn-sm btn-ghost", icon: "out" })));
}

// Start a recovery: new members and rules under the RECOVERY rule, which
// wait 30 days.
function recoveryScreen(S, A, principal, R, kind, back, id) {
  if (!R.policy.recovery) return answer(tr("There is no recovery rule."), tr("These signing rules have no recovery, so none can start."), h("div.btns", btn(tr("Back"), { href: back, cls: "btn-ghost" })));
  return screen(S, A, {
    title: tr("Start a recovery"),
    lede: tr`New members and rules. They apply after ${waitText(recoveryDelay(S))}, unless the current rules' signers cancel them.`,
    back,
    form: (C) => {
      const { f } = C;
      if (kind === "shared") prefillShared(f, R.policy, principal);
      const M = membersField(C, kind, id, kind === "shared" ? f.rows || [] : R.policy.members.map((m) => lc(m.address)));
      const E = rulesEditor(C, f, M.members, kind, { names: nameOf(S) });
      const body = M.ok && E.ok && M.members.length ? policyBody(M.members, E.r, E.person) : null;
      // a shared wallet's recovery sets a whole new policy: the same guard
      const fit = kind === "shared" ? sharedFit(S, body) : { ok: true, refusals: [], close: false };
      return {
        fields: h("div.card.sendcard", M.fields, E.fields), ready: !!body && fit.ok, shared: kind === "shared", kindWords: "a recovery", refused: fit.refusals,
        notes: [...(M.ok && M.members.length ? ruleWarnings({ n: M.members.length, ...E.r, person: E.person, kind }) : []), fit.close ? LATER_RULES : null,
          E.unkept ? unkeptWords(E.unkept, UNKEPT_RECOVERY) : null],
        who: memberWho(R.policy, "recovery", C.acct, kind, C.name),
        spec: () => ({ op: "RECOVERY_START", principal, signer: C.acct, body, cosigners: standIns(R.policy, "recovery", C.acct), nonceLane: RECOVERY_LANE, walletRules: ownRulesOf(R.policy, C.acct) }),
      };
    },
  });
}

// The members of a new policy: an identity's wallets as chips, a shared
// account's as addresses, each checked with the chain (proven, distinct).
export function membersField(C, kind, id, dflt) {
  const { S, A, f } = C;
  if (kind === "identity") {
    const all = (id.wallets || []).map(lc);
    if (!f.members) f.members = dflt.filter((a) => all.includes(a));
    const chips = h("div.fld", h("span.fl", h("span.flname", tr("Members"))),
      h("div.idchips", all.map((a) => {
        const on = f.members.includes(a);
        return h("button", { type: "button", class: `idchip mono${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: C.busy, onclick: () => { f.members = on ? f.members.filter((x) => x !== a) : all.filter((x) => x === a || f.members.includes(x)); A.rerender(); } }, short(a));
      })));
    const members = all.filter((a) => f.members.includes(a));
    return { fields: chips, members, ok: members.length > 0 };
  }
  if (!f.rows) f.rows = dflt.length ? [...dflt] : [lc(myWallet(S) || ""), "", ""];
  const rows = f.rows;
  const seen = new Set();
  let ok = true;
  const lines = rows.map((raw, i) => {
    const a = lc(String(raw || "").trim());
    let n = null;
    if (!a) n = null;
    else if (!isAddress(a)) n = ["bad", "An address is 0x and 40 letters or digits."];
    else if (!checksumOk(String(raw).trim())) n = ["bad", "One letter's case is wrong. Check the address where you copied it."];
    else if (/^0x0{40}$/.test(a)) n = ["bad", "That's the zero address."];
    else if (seen.has(a)) n = ["bad", "That wallet is listed already."];
    else n = sharedMemberNote(S, A, a, "a member");
    if (a) seen.add(a);
    if (n && n[0] !== "dim") ok = false;
    if (a && n && n[0] === "dim") ok = false;
    return h("div.rulerow", h("span", { class: `inp addr${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "0x…", value: raw || "", disabled: C.busy, "aria-label": tr`Member ${i + 1}`, oninput: (e) => { rows[i] = e.target.value.replace(/\s+/g, ""); A.rerender(); } })),
      rows.length > 1 ? h("button.idwact.quiet", { type: "button", disabled: C.busy, "aria-label": tr`Remove member ${i + 1}`, onclick: () => { rows.splice(i, 1); A.rerender(); } }, tr("Remove")) : null,
      n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1])) : null,
      !n && unseen(f, a) ? h("div.fnote.warn", icon("alert", "g"), h("span", UNSEEN_MEMBER)) : null);
  });
  const members = rows.map((r) => lc(String(r || "").trim())).filter((a) => a);
  const fields = h("div.fld", h("span.fl", h("span.flname", tr("Members")), h("span", tr`${members.length} of ${MAX_MEMBERS} at most`)), lines,
    rows.length < MAX_MEMBERS ? h("div.btns.mt8", btn(tr("Add a member"), { cls: "btn-sm btn-ghost", icon: "plus", on: () => { rows.push(""); A.rerender(); } })) : null);
  return { fields, members, ok: ok && members.length > 0 };
}

// Add a wallet under the rules: IDENTITY_JOIN with the POLICY rule's
// co-signers; the new wallet signs too.
function joinScreen(S, A, id, R) {
  return screen(S, A, {
    title: tr("Add a wallet"),
    lede: tr("Your signing rules decide which wallets approve it. The new wallet signs too, here or in its own app."),
    back: "/identity",
    form: (C) => {
      const { f, acct, name } = C;
      const w = lc(String(f.wallet || "").trim());
      let n = null;
      if (w) {
        if (!isAddress(w)) n = ["bad", "An address is 0x and 40 letters or digits."];
        else if ((id.wallets || []).some((x) => same(x, w))) n = ["bad", "That wallet is already in this identity."];
        // at the chain's most where the node gives it (lib.js walletCap), else
        // at 16 with no number said (lib.js walletStop)
        else if ((id.wallets || []).length >= walletStop(S)) n = ["bad", walletCap(S) != null ? `An identity holds at most ${walletCap(S)} wallets.` : "That's more wallets than an identity can hold."];
        else {
          const o = identityOfWallet(S, A, w);
          n = o === undefined ? ["dim", "Checking that wallet…"] : o && o !== "?" ? ["bad", "That wallet already belongs to an identity."] : ["ok", "That wallet can join."];
        }
      }
      const fields = h("div.card.sendcard", h("label.fld", h("span.fl", h("span.flname", tr("New wallet"))),
        h("span", { class: `inp addr${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "0x…", value: f.wallet || "", disabled: C.busy, "aria-label": tr("New wallet"), oninput: (e) => { f.wallet = e.target.value.replace(/\s+/g, ""); C.A.rerender(); } })),
        n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "ok" ? "checkc" : n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1])) : null),
        h("p.cap.m0", tr("The new wallet isn't a member of the rules until you change them.")));
      return {
        fields, ready: !!(w && n && n[0] === "ok"), walletWords: "the wallet joining", kindWords: "a wallet joining", notes: [aloneWords(R.policy, "identity")],
        who: memberWho(R.policy, "policy", acct, "identity", name),
        spec: () => ({ op: "IDENTITY_JOIN", principal: id.principalId, signer: acct, body: { wallet: w }, cosigners: standIns(R.policy, "policy", acct, [w]) }),
      };
    },
  });
}

// What Identity adds under the wallet chosen (identity.js sets it: the
// managers who can act for that wallet again once it leaves), as
// { node, pending }; Sign waits while pending.
// Set by identity.js at its load, which an import cycle (rules.js -> send.js
// -> identity.js) can run before this module's body: a hoisted function and a
// `var` with no initializer, so an early set holds and nothing resets it.
var removalExtra;
export function setRemovalExtra(fn) { removalExtra = fn; }
// Remove another wallet under the rules: IDENTITY_REMOVE with the POLICY
// rule's co-signers. A wallet leaving itself still signs alone (Identity's
// Leave).
function removeScreen(S, A, id, R) {
  return screen(S, A, {
    title: tr("Remove a wallet"),
    lede: tr("Your signing rules decide which wallets must sign. It is out as soon as the change is in a block."),
    back: "/identity",
    form: (C) => {
      const { f, acct, name } = C;
      const others = (id.wallets || []).map(lc).filter((x) => !same(x, acct));
      const w = others.includes(lc(f.wallet || "")) ? lc(f.wallet) : null;
      // the wallet that pressed Leave, still connected, when it can't leave
      // by itself (leavesOnlyByOthers): why, and that another removes it
      const byLeave = acct && same(f.wallet, acct) && leavesOnlyByOthers(S, acct) ? h("p.small.m0", leavingWords(S, acct)) : null;
      const M = managersNote(S, A, C.F, id, w, "then the removal goes to the other signers");
      // the leaving wallet's own managers; the identity's and the other
      // wallets' are in M's list
      const ex = w && removalExtra ? removalExtra(S, A, w, C.busy, { ownOnly: true }) : null;
      const fields = h("div.card.sendcard", byLeave,
        h("div.fld", h("span.fl", h("span.flname", tr("Wallet to remove"))),
          others.length ? h("div.idchips", others.map((a) => h("button", { type: "button", class: `idchip mono${same(a, w) ? " on" : ""}`, "aria-pressed": same(a, w) ? "true" : "false", disabled: C.busy, onclick: () => { f.wallet = a; C.A.rerender(); } }, short(a))))
            : h("p.cap.m0", tr("No other wallet is in this identity."))),
        w ? h("div.idwarn", h("p.statehead", icon("alert", "g"), h("span", tr`${short(w)} can't join or create another identity for ${waitText(rejoinWait(S))}.`)),
          h("p.small", tr("Its own balance stays with it.")),
          // what its going does to the rules (rulesAfterGoing)
          rulesAfterGoing(R, w, "Removing it") ? h("p.small", rulesAfterGoing(R, w, "Removing it")) : null) : null,
        M.node, ex ? ex.node : null);
      return {
        fields, ready: !!w && M.ready && !(ex && ex.pending), walletWords: "the wallet removed", kindWords: "a wallet removed", notes: [aloneWords(R.policy, "identity")],
        before: () => (M.rows.length ? revokeManagers(S, A, C.F, id.principalId, acct, M.rows) : true),
        who: memberWho(R.policy, "policy", acct, "identity", name),
        spec: () => ({ op: "IDENTITY_REMOVE", principal: id.principalId, signer: acct, body: { wallet: w }, cosigners: standIns(R.policy, "policy", acct, [w]) }),
      };
    },
  });
}

// ---------------------------------------------------------------- shared accounts
function sharedList(S, A) {
  const V = rv(S), F = flowOf(S);
  const mine = V.mine;
  const seen = seenShared();
  const rows = [];
  const listed = new Set();
  for (const a of (mine && mine.accounts) || []) {
    if (a.kind !== "shared") continue;
    listed.add(lc(a.account));
    rows.push(h("li", h("a.txp-row", { href: `/shared/${lc(a.account)}`, "data-nav": "" }, h("span.txp-i", icon("person", "")),
      h("span.txp-m", h("b", tr`Shared wallet ${short(a.account)}`), h("span.sub", !a.member ? tr("A waiting change adds this validator's wallet.") : (a.classes || []).length === 1 && a.classes[0] === "recovery" ? tr("This validator's wallet is its recovery person.") : tr("This validator's wallet is a member."))), icon("arrow", "g chev"))));
  }
  for (const a of seen) {
    if (listed.has(a)) continue;
    rows.push(h("li", h("a.txp-row", { href: `/shared/${a}`, "data-nav": "" }, h("span.txp-i", icon("person", "")),
      h("span.txp-m", h("b", tr`Shared wallet ${short(a)}`), h("span.sub", tr("Opened in this browser."))), icon("arrow", "g chev"))));
  }
  const f = F.form || (F.form = {});
  const open = String(f.open || "").trim();
  const okId = /^0x[0-9a-fA-F]{64}$/.test(open);
  return [
    h("div.txp-head", { "data-answer": "" }, h("h1.display", tr("Shared wallets")),
      h("p.lede", tr("Wallets that several people control together. Money leaves one only when enough of its members sign."))),
    rows.length ? h("ul.card.txp-list", rows) : null,
    !(mine && (mine.accounts || []).length) ? h("div.card", h("p.small.m0", V.mineErr ? tr("This validator couldn't read which shared wallets its wallet is in. It asks again in a minute.") : mine === undefined ? tr("Reading which shared wallets this validator's wallet is in…") : tr("This validator's wallet isn't in any shared wallet yet."))) : null,
    h("div.btns.mt20", btn(tr("Create a shared wallet"), { href: "/shared/create", icon: "plus" }), btn(tr("Sign a request"), { href: SIGN_PATH, cls: "btn-ghost" })),
    h("div.card.mt24", h("label.fld", h("span.fl", h("span.flname", tr("Open one by its ID"))),
      h("span.inp.addr", h("input.v.mono", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: tr("0x… (64 digits)"), value: f.open || "", "aria-label": tr("Shared wallet ID"), oninput: (e) => { f.open = e.target.value.replace(/\s+/g, ""); A.rerender(); } })),
      open && !okId ? h("p.fielderr", icon("alert", "g"), tr("A shared wallet's ID is 0x and 64 letters or digits.")) : null),
    h("div.btns.mt12", btn(tr("Open"), { cls: "btn-sm btn-ghost", disabled: !okId, on: () => { const x = lc(open); f.open = ""; A.go(`/shared/${x}`); } }))),
  ];
}

// Whether a shared wallet's rules can be met in one transaction
// (fit.js), with this validator's figures where it gives them. Each
// member signs with one Ethereum key: a wallet with rules of its own is
// refused as a member before (sharedMemberNote). No body, nothing to
// refuse yet.
export function sharedFit(S, body) {
  if (!body) return { ok: true, refusals: [], close: false };
  return policyFit(body, [], opsOf(S).fit);
}

// Create a shared account: its members, its rules, and recovery only when
// asked. Any identity's wallet signs it and pays.
function createScreen(S, A) {
  return screen(S, A, {
    title: tr("Create a shared wallet"),
    lede: tr("Choose its members and how many must sign. Each member's wallet must have signed on the chain before."),
    back: "/shared",
    form: (C) => {
      const { f, acct, name } = C;
      // three members by default, 2 of 3 suggested
      const M = membersField(C, "shared", null, [lc(myWallet(S) || ""), "", ""]);
      const E = rulesEditor(C, f, M.members, "shared", { names: nameOf(S) });
      const body = M.ok && E.ok && M.members.length ? policyBody(M.members, E.r, E.person) : null;
      const fit = sharedFit(S, body);
      const idn = identityOfWallet(S, A, acct);
      const who = idn === undefined ? { ok: false, words: tr("Checking this wallet's identity…") }
        : idn && idn !== "?" ? { ok: true, words: tr`A wallet of ${idn.handle ? displayHandle(idn.handle) : "an identity"}, so it can create the shared wallet. It needn't be a member.` }
          : { ok: false, words: tr`Only a wallet in an identity can create a shared wallet. Switch in ${name} to one.` };
      return {
        fields: h("div.card.sendcard", M.fields, E.fields), ready: !!body && fit.ok, kindWords: "a new shared wallet", refused: fit.refusals,
        notes: [...(M.ok && M.members.length ? ruleWarnings({ n: M.members.length, ...E.r, person: E.person, kind: "shared" }) : []), fit.close ? LATER_RULES : null],
        who, payerWords: ", from your identity's balance",
        spec: () => ({ op: "SHARED_CREATE", principal: idn && idn.principalId, signer: acct, body, cosigners: [] }),
      };
    },
  });
}

// A shared account: its balance, members and rules, a waiting change,
// and its changes.
function sharedView(S, A, acct) {
  const cur = curOf(S);
  const id = lc(acct.account);
  const P = acct.policy;
  const names = nameOf(S);
  const can = mayChange(S);
  const changes = ruleChangesRun(opsOf(S));
  const person = recoveryPersonOf(P);
  const tagsOf = (a) => [names(a) ? h("span.tag.you", /validator/.test(names(a)) ? tr("This validator") : tr("Connected")) : null, same(a, person) ? h("span.tag", tr("Recovery person")) : null].filter(Boolean);
  const members = P ? P.members.map((m) => h("li.idwrow", h("span.idwaddr", h("span.mono.full", m.address), h("span.mono.part", short(m.address))),
    h("button.idcopy", { type: "button", "aria-label": tr`Copy ${m.address}`, title: tr("Copy the address"), onclick: () => copyText(m.address).then((ok) => A.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok)) }, icon("copy", "")),
    tagsOf(m.address).length ? h("span.idwtags", tagsOf(m.address)) : null)) : [];
  const bal = acct.balance && digits(String(acct.balance.available)) ? acct.balance.available : "0";
  return [
    h("div.idhead.shhead", { "data-answer": "" }, h("h1.h1", tr`Shared wallet ${short(id)}`),
      h("p.idsub", h("button.linkbtn", { type: "button", onclick: () => copyText(id).then((ok) => A.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok)) }, tr("Copy its ID")))),
    h("div.card.idcard.mt16", h("dl.shfacts", h("div", h("dt", tr("Balance")), h("dd", amount(bal), h("small", ` ${cur}`))),
      h("div", h("dt", tr("Members who sign")), h("dd", String(P ? P.members.filter((m) => !same(m.address, person)).length : 0))))),
    can && byProposal(P) ? h("div.btns.mt20", btn(tr("Propose a payment"), { href: `/shared/${id}/propose`, icon: "out" }), btn(tr("Proposals"), { href: `/shared/${id}/proposals`, cls: "btn-ghost" }), btn(tr`Add ${cur}`, { href: `/shared/${id}/fund`, cls: "btn-quiet", icon: "in" })) : null,
    can && !byProposal(P) ? h("div.btns.mt20", btn(tr`Send ${cur}`, { href: `/shared/${id}/send`, icon: "out" }), btn(tr`Add ${cur}`, { href: `/shared/${id}/fund`, cls: "btn-ghost", icon: "in" }), btn(tr("Sign a request"), { href: SIGN_PATH, cls: "btn-quiet" })) : null,
    byProposal(P) ? h("p.small.dim.mt12", tr("Its spending rule needs approvals over time, so it pays by proposal: a member proposes a payment, the members approve it, and anyone of them sends it once the rule is met.")) : null,
    requestsHere(S, id),
    h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Signing rules")), can ? btn(tr("Change"), { href: `/shared/${id}/rules`, cls: "btn-sm btn-ghost" }) : null),
      h("div.card.idcard", P ? rulesCard(S, P, "shared") : h("p.small.m0", tr("None.")),
        // new rules by proposal (ruleproposal.js), and the proposals of a
        // wallet that pays by co-signing
        (can && P && P.recovery) || (P && changes) ? h("div.btns.mt12",
          can && P && changes ? btn(tr("Propose new rules"), { href: `/shared/${id}/propose-rules`, cls: "btn-sm btn-quiet" }) : null,
          P && changes && !byProposal(P) ? btn(tr("Proposals"), { href: `/shared/${id}/proposals`, cls: "btn-sm btn-quiet" }) : null,
          can && P && P.recovery ? btn(tr("Start a recovery"), { href: `/shared/${id}/recovery`, cls: "btn-sm btn-quiet" }) : null,
          can && P && P.recovery && proposesPair(S, RECOVERY_OP) ? btn(tr("Propose a recovery"), { href: `/shared/${id}/propose-recovery`, cls: "btn-sm btn-quiet" }) : null) : null),
      waitingCard(S, A, acct, "shared", `/shared/${id}/cancel`, proposesPair(S, CANCEL_OP) ? `/shared/${id}/propose-stop` : null)),
    h("section.section.idsec.shmembers", h("div.idsechead", h("h2.sechead", tr("Members")), h("span.cap", tr`${P ? P.members.length : 0} of ${MAX_MEMBERS}`)),
      h("div.card.idcard", h("ul.idwlist", members))),
  ];
}

// A shared wallet's form, filled once from its rules: the members who
// sign (the recovery person apart), each rule's k, the recovery person;
// with which of them the node's read put there (`prefilled`) and which
// this browser knows for shared wallet `id` (`known`).
export function prefillShared(f, policy, id) {
  if (f.filled || !policy) return;
  f.filled = true;
  const person = recoveryPersonOf(policy);
  const signers = (policy.members || []).filter((m) => !same(m.address, person));
  f.rows = signers.map((m) => lc(m.address));
  f.prefilled = (policy.members || []).map((m) => lc(m.address));
  f.known = id ? knownSharedMembers(id) : [];
  for (const r of policy.rules || []) {
    if (r.class === "recovery") continue;
    // a proposal's spending rule: its approvals, then its wait
    const wait = r.class === "money" && r.tree && r.tree.op === "all" ? (r.tree.of || []).filter((x) => x && x.op === "delay") : [];
    const rest = wait.length === 1 && r.tree.of.length === 2 ? r.tree.of.find((x) => x && x.op !== "delay") : null;
    // its approvals and one wait: the wait is kept as it is (rulesEditor),
    // shown in days where it is whole days
    if (rest && thresholdOf(rest, signers.length) != null) {
      const hours = Number(wait[0].hours);
      Object.assign(f, { overTime: true, waitHours: hours, waitDays: hours % 24 === 0 ? hours / 24 : null });
    } else if (r.class === "money" && timed(r.tree)) {
      // any other time or weight condition: the form can't keep it
      f.moneyOdd = true;
    }
    const k = thresholdOf(rest || r.tree, signers.length);
    if (k != null) f[r.class] = k;
  }
  if (person) { f.recoveryOn = true; f.person = person; } else if (policy.recovery) f.recoveryOther = true;
}
const OTHER_RECOVERY = "Its recovery rule isn't one person. Rules set here have a recovery person or none.";
// Whether a rule's tree holds a time or weight condition (1.12).
const timed = (t) => !!t && (t.op === "delay" || t.op === "after" || t.op === "weight" || (t.of || []).some(timed));

function sharedScreen(S, A, acct, what) {
  const id = lc(acct.account);
  const back = `/shared/${id}`;
  if (what === "cancel") return cancelScreen(S, A, id, acct, "shared", back);
  if (what === "recovery") return recoveryScreen(S, A, id, acct, "shared", back, null);
  if (what === "rules") return sharedRulesScreen(S, A, acct, back);
  if (what === "propose-rules") return sharedRulesScreen(S, A, acct, back, true);
  if (what === "send") return sendScreen(S, A, acct, back);
  if (what === "propose") return proposeScreen(S, A, acct, back);
  if (what === "proposals") return proposalsList(S, A, acct, back);
  if (what === "propose-stop") return proposeStopScreen(S, A, acct, back);
  if (what === "propose-recovery") return proposeRecoveryScreen(S, A, acct, back);
  return fundScreen(S, A, acct, back);
}

// `proposing`: the screen opens on a proposal of the new rules, where the
// chain takes one (ruleproposal.js).
function sharedRulesScreen(S, A, acct, back, proposing = false) {
  const id = lc(acct.account);
  return screen(S, A, {
    title: tr("Change the signing rules"),
    lede: tr`Stricter rules apply at once. Looser ones wait ${waitText(policyDelay(S))}, so the current signers can cancel them.`,
    back,
    form: (C) => {
      const { f } = C;
      const cur = acct.policy;
      prefillShared(f, cur, id);
      const over = ruleChangesRun(opsOf(S));
      if (over && f.byProposal === undefined) f.byProposal = proposing;
      const M = membersField(C, "shared", null, f.rows || []);
      const E = rulesEditor(C, f, M.members, "shared", { names: nameOf(S) });
      const body = M.ok && E.ok && M.members.length ? policyBody(M.members, E.r, E.person) : null;
      const fit = sharedFit(S, body);
      const notes = [f.recoveryOther ? OTHER_RECOVERY : null, ...(M.ok && M.members.length ? ruleWarnings({ n: M.members.length, ...E.r, person: E.person, kind: "shared" }) : []), fit.close ? LATER_RULES : null];
      const how = over ? howField(C, f) : null;
      const unkept = E.unkept ? unkeptWords(E.unkept, UNKEPT_CHANGE) : null;
      const rule = cur && (cur.rules || []).find((r) => r.class === "policy");
      if (over && f.byProposal) return proposalForm(C, { acct, M, E, body, fit, notes, how, unkept, ruleWords: rule ? ruleWords(rule.tree, cur.members, nameOf(S)) : null, ident: identityOfWallet(S, A, C.acct) });
      return {
        fields: h("div.card.sendcard", how, M.fields, E.fields), ready: !!body && fit.ok && !E.unkept, shared: true, kindWords: "new signing rules",
        refused: [...fit.refusals, unkept],
        notes,
        who: memberWho(cur, "policy", C.acct, "shared", C.name),
        spec: () => ({ op: "POLICY_SET", principal: id, signer: C.acct, body, cosigners: standIns(cur, "policy", C.acct) }),
      };
    },
  });
}

// A transfer from the shared account, under its spending rule.
function sendScreen(S, A, acct, back) {
  const id = lc(acct.account);
  const cur = curOf(S);
  return screen(S, A, {
    title: tr("Send from the shared wallet"),
    lede: tr("You sign first, then enough members. It can't be undone."),
    back,
    form: (C) => {
      const { f } = C;
      const to = lc(String(f.to || "").trim());
      const asset = S.idv && S.idv.ops && S.idv.ops.currencyAsset;
      const bal = acct.balance && digits(String(acct.balance.available)) ? BigInt(acct.balance.available) : 0n;
      const parsed = String(f.amt || "").trim() ? parseAmount(f.amt) : null;
      const units = parsed && !parsed.problem ? parsed.units : null;
      let tn = null, kind = null;
      if (to) {
        if (isAddress(to)) { kind = 2; if (!checksumOk(String(f.to).trim())) tn = ["bad", "One letter's case is wrong. Check the address where you copied it."]; else if (/^0x0{40}$/.test(to)) tn = ["bad", "That's the zero address."]; }
        else if (/^0x[0-9a-f]{64}$/.test(to)) {
          kind = 1;
          // only a shared account takes money by its ID (an identity's is
          // refused, 0x100F): asked of the node
          const other = same(to, id) ? null : asked(C.S, C.A, `s:${to}`, () => getJson(`${ID_API}/shared/${to}${HEAD}`).then(() => true, (e) => (e && e.status === 404 ? false : "?")));
          if (same(to, id)) tn = ["bad", "That's this shared wallet."];
          else if (other === undefined) tn = ["dim", "Checking that ID…"];
          else if (other === false) tn = ["bad", "No shared wallet has that ID. Money goes to a wallet's address or a shared wallet, never to an identity."];
          else if (other === "?") tn = ["dim", "This validator didn't say whether that is a shared wallet."];
        }
        else tn = ["bad", "An address is 0x and 40 letters or digits; a shared wallet's ID 0x and 64."];
      }
      const an = parsed && parsed.problem ? ["bad", parsed.problem] : units != null && units > bal ? ["bad", `The shared wallet holds ${amount(bal.toString())} ${cur}.`] : null;
      const fields = h("div.card.sendcard",
        h("label.fld", h("span.fl", h("span.flname", "To")), h("span", { class: `inp addr${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "0x…", value: f.to || "", disabled: C.busy, "aria-label": "To", oninput: (e) => { f.to = e.target.value.replace(/\s+/g, ""); C.A.rerender(); } })),
          tn ? h("div", { class: `fnote ${tn[0]}` }, icon(tn[0] === "bad" ? "alert" : "info", "g"), h("span", tn[1])) : kind === 1 ? h("div.fnote.ok", icon("checkc", "g"), h("span", tr("A shared wallet."))) : null),
        h("label.fld", h("span.fl", h("span.flname", tr("Amount")), h("span", tr`It holds ${amount(bal.toString())}`)),
          h("span", { class: `inp${C.busy ? " locked" : ""}` }, h("input.v.big", { type: "text", inputmode: "decimal", autocomplete: "off", placeholder: "0", value: f.amt || "", disabled: C.busy, "aria-label": tr("Amount"), oninput: (e) => { f.amt = e.target.value; C.A.rerender(); } }), h("span.unit", cur)),
          an ? h("div.fnote.bad", icon("alert", "g"), h("span", an[1])) : null),
        h("p.cap.m0", tr("A transfer can't be undone.")));
      const body = units && kind ? { assetId: lc(asset || ZERO32), amount: units.toString(), recipientKind: kind, recipient: kind === 2 ? addressWord(to) : to, memo: ZERO32 } : null;
      return {
        fields, ready: !!(body && asset && !tn && !an && units > 0n), shared: true, kindWords: "a transfer",
        who: memberWho(acct.policy, "money", C.acct, "shared", C.name),
        spec: () => ({ op: "BALANCE_TRANSFER", principal: id, signer: C.acct, body, cosigners: standIns(acct.policy, "money", C.acct) }),
      };
    },
  });
}

// Money into the shared account from the connected wallet, which pays the
// fee. One signature.
function fundScreen(S, A, acct, back) {
  const id = lc(acct.account);
  const cur = curOf(S);
  return screen(S, A, {
    title: tr`Add ${cur} to the shared wallet`,
    lede: tr("From your wallet, which also pays the fee. It can't be undone."),
    back,
    form: (C) => {
      const { f } = C;
      const asset = S.idv && S.idv.ops && S.idv.ops.currencyAsset;
      const parsed = String(f.amt || "").trim() ? parseAmount(f.amt) : null;
      const units = parsed && !parsed.problem ? parsed.units : null;
      const fields = h("div.card.sendcard",
        h("label.fld", h("span.fl", h("span.flname", tr("Amount"))),
          h("span", { class: `inp${C.busy ? " locked" : ""}` }, h("input.v.big", { type: "text", inputmode: "decimal", autocomplete: "off", placeholder: "0", value: f.amt || "", disabled: C.busy, "aria-label": tr("Amount"), oninput: (e) => { f.amt = e.target.value; C.A.rerender(); } }), h("span.unit", cur)),
          parsed && parsed.problem ? h("div.fnote.bad", icon("alert", "g"), h("span", parsed.problem)) : null),
        h("p.cap.m0", tr("A transfer can't be undone.")));
      const body = units ? { assetId: lc(asset || ZERO32), amount: units.toString(), recipientKind: 1, recipient: id, memo: ZERO32 } : null;
      return {
        fields, ready: !!(body && asset && units > 0n), kindWords: "a transfer",
        who: { ok: true, words: tr("This wallet pays the amount and the fee.") },
        spec: () => ({ op: "BALANCE_TRANSFER", principal: null, signer: C.acct, body, cosigners: [], validMs: 3_600_000 }),
      };
    },
  });
}
