import { tr } from "./language.js";
// Rule version 15's proposals of a shared wallet's rules (P61 N3.9, as
// amended), the steps a member takes with a 6529 wallet this computer keeps
// (the Wallet tab's): proposing a stop of the shared wallet's waiting change
// or recovery, and proposing a recovery, by PROPOSAL_CREATE at opVersion 2;
// sending one whose rule is met, by PROPOSAL_EXECUTE at opVersion 3; and
// closing one's own proposal while no other member has approved it, by
// PROPOSAL_APPROVE at opVersion 3 with act CLOSE.
//
// Each is a transaction of the wallet itself, at principal zero, or of an
// active identity the wallet is in (principal p, which the chain takes for
// all three: chain-tx envelope.rs step 2, chain-exec proposal_actions.rs
// `signing_wallet`): a proposal always as that identity, as a payment's
// proposal is, a send or a close as the holder picks. It is signed with this
// computer's passkey, or MetaMask where that is the wallet's everyday
// signer, and the recovery code, the fewest of them its own rules need at
// either principal: a proposal by its rule for changing its rules
// (POLICY), a send by its everyday rule, a close by the rule its approval
// meets. At principal zero the wallet pays the fee from its own balance;
// at p what is left in the identity itself, apart from its wallets (its
// leftover, identity.js LEFTOVER_LINE), pays when it covers the fee's
// reservation, else the wallet (chain-exec fees.rs `wallet_payer`). The
// fee is drafted and shown before anything is signed, the draft is checked
// whole against the page's own template (wallet-api.js) and the node reads
// it (POST /describe) before any key signs.
//
// A wallet that a wallet app in the browser holds, such as MetaMask, with
// no signing rules of its own, takes the same steps through the browser's
// signing path (rules.js signFirst), signed as the same identity or
// wallet, with the same fee line and the same checks first; it stops
// before the wallet signs when the node reads rules of the wallet's own,
// or when the identity's rules need more than its one signature.
//
// What the chain would refuse and still charge for, the page checks first
// from its reads: a second open proposal of the same member (0x2207), a stop
// with nothing of its kind waiting (0x1002), a recovery while looser rules
// wait (0x2211), a recovery of a shared wallet with no recovery rule
// (0x220D). The node's reading of a proposal or a send says no more than
// whether the chain admits it and which of the wallet's rules it meets.

import { h, icon, btn, getJson, postJson, whenHere, appTalks } from "./lib.js";
import { discover, sessionLink } from "./grant.js";
import { chooseWallet, connectWallet, listen, doesFailWords } from "./cosign.js";
import { nodeNow } from "./send.js";
import { displayHandle, objectId, feeAmount, ACT } from "./chain.js";
import * as API from "./wallet-api.js";
import * as R from "./wallet-rules.js";
import * as PK from "./passkey.js";
import * as W from "./wallet-words.js";
import { walletMemory, draftFor } from "./wallet.js";
import { kindOf, approveBody, signersFor, stopWaits, rulesOf, FEE_MS } from "./memberapprove.js";
import { waitText, policyDelay, recoveryDelay, nameOf, policyBody, sharedFit, ruleWarnings, rulesEditor, membersField, prefillShared, unkeptWords, UNKEPT_RECOVERY, identityOfWallet,
  flowOf as appFlow, signFirst, signsWithPasskey, draftReq, checkRulesDraft, waitChoices } from "./rules.js";
import { proposalRuleWords } from "./proposals.js";
import { LATER_RULES } from "./fit.js";
import { IDENTITY_PAYS, MORE_SIGNERS_PROPOSE, NOT_IN_RULE_PROPOSE } from "./ruleproposal.js";

const lc = (x) => String(x || "").toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const short = (a) => `${String(a).slice(0, 6)}…${String(a).slice(-4)}`.toLowerCase();
const digits = (x) => /^\d+$/.test(String(x));
const sec = (ms) => Math.floor(Number(ms) / 1000);
const ZERO32 = "0x" + "0".repeat(64);
const DAY_MS = 86_400_000;
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const mayChange = (S) => !(S.session && S.session.admin === false);
// The node's time, as the other pages read it, never this computer's clock.
const nodeMs = (S) => Math.round((S && typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000);

// The operations, and the pairs a rule-change proposal carries (chain-tx
// proposal_actions.rs PAIRS): changing the rules, a recovery, a stop.
const CREATE_OP = 0x0108, EXECUTE_OP = 0x010c, APPROVE_OP = 0x0109;
export const POLICY_SET_OP = 0x0105, RECOVERY_OP = 0x0106, CANCEL_OP = 0x010b;
const RULE_PAIRS = [POLICY_SET_OP, RECOVERY_OP, CANCEL_OP];
// A proposal's ID: ObjectId(txId, 0, PROPOSAL) of its PROPOSAL_CREATE
// (chain-tx ids.rs proposal_id).
const PROPOSAL_KIND = 0x010b;
export const proposalIdOf = (txId) => objectId(txId, 0, PROPOSAL_KIND);

// Whether a proposal, or a row of the list, is a rule change at opVersion
// 2's pairs: changing the rules, a recovery or a stop.
export const isRuleChange = (p) => !!p && Number(p.schemaVersion) === 2 && !!p.pair && Number(p.pair.opVersion) === 1 && RULE_PAIRS.includes(Number(p.pair.opType));

// ---------------------------------------------------------------- what the chain runs
const opsList = (S) => (S && S.idv && S.idv.ops && Array.isArray(S.idv.ops.ops) ? S.idv.ops.ops : []);
// Whether the chain takes a proposal of pair (op, 1): PROPOSAL_CREATE at
// opVersion 2 with that pair among its cases (GET ops).
export function proposesPair(S, op) {
  return opsList(S).some((o) => o && o.name === "PROPOSAL_CREATE" && Number(o.opVersion) === 2 && o.variant && Array.isArray(o.variant.cases)
    && o.variant.cases.some((c) => c && Number(c.opType) === op && Number(c.opVersion) === 1));
}
// Whether the chain takes PROPOSAL_EXECUTE at opVersion 3.
export const sendsRuleChanges = (S) => opsList(S).some((o) => o && o.name === "PROPOSAL_EXECUTE" && Number(o.opVersion) === 3);

// ---------------------------------------------------------------- the reads
function st(S) { if (!S.pa) S.pa = { flows: {}, fees: {}, forms: {}, reads: {} }; return S.pa; }
// A read kept a while: its value, null for the node's 404, "?" when it
// didn't say; undefined while asked.
const READ_MS = 15_000;
function readOf(S, A, key, path, pick) {
  const all = st(S).reads;
  const x = all[key];
  if (!x || (!x.asking && Date.now() - x.at > READ_MS)) {
    all[key] = { v: x ? x.v : undefined, at: x ? x.at : 0, asking: true };
    const set = (v) => { all[key] = { v, at: Date.now(), asking: false }; A.rerender(); };
    getJson(path).then((r) => set(pick(r && r.data)), (e) => set(e && e.status === 404 ? null : "?"));
  }
  return all[key].v;
}
// A shared wallet's proposals, open ones first (GET shared/{id}/proposals).
export const proposalsOf = (S, A, id) => readOf(S, A, `list:${lc(id)}`, `${API.ID_API}/shared/${lc(id)}/proposals?at=head`, (d) => (Array.isArray(d) ? d : "?"));
// One proposal (GET proposal/{id}).
const proposalOf = (S, A, id) => readOf(S, A, `prop:${lc(id)}`, `${API.ID_API}/proposal/${lc(id)}?at=head`, (d) => (d && typeof d === "object" ? d : "?"));
// Marks a shared wallet's list old, so the next draw asks again; the
// screen keeps the one it has until the answer comes.
const listAgain = (S, id) => { const x = st(S).reads[`list:${lc(id)}`]; if (x && !x.asking) x.at = 0; };

// The wallet's own rule-change proposal of the shared wallet that is still
// open under the rules in force: a member has one at a time (0x2207). A
// proposal closed by a change of the rules counted under the old ones.
export function ownOpen(rows, w) {
  return (Array.isArray(rows) ? rows : []).find((r) => isRuleChange(r) && r.creator && same(r.creator.address, w) && r.status === "open" && r.closedWhy !== "rulesChanged") || null;
}

// ---------------------------------------------------------------- this computer's wallets
// The wallets this computer keeps (the Wallet tab's own record) with
// signers it holds; the shared wallet's members among them first.
function keptWallets(S, members = []) {
  const all = (walletMemory(S).wallets || []).filter((w) => w && w.address && API.knownSigners(w).length > 0);
  const isMember = (w) => members.some((m) => same(m.address || m, w.address));
  return [...all.filter(isMember), ...all.filter((w) => !isMember(w))];
}
const walletName = (w) => (w.handle ? `@${displayHandle(w.handle)}` : short(w.address));
// What a step needs, in words.
const needWords = (plan, d) => (plan.passkey && plan.code ? tr`${d.Dev} and your recovery code are needed.` : plan.code ? tr("Your recovery code is needed.") : tr`${d.Dev} is needed.`);
// The rules a step is signed under, as wallet rules' classes: a proposal
// by the wallet's rule for changing its rules, a send by its everyday rule
// (P61 N3.9's class table, as amended).
const PROPOSE = { cls: () => R.POLICY, safety: false, words: "proposing" };
const SEND = { cls: () => R.EVERYDAY, safety: false, words: "sending" };

// ---------------------------------------------------------------- the flow
const flowOf = (S, key) => { const f = st(S).flows; return f[key] || (f[key] = { phase: "idle", msg: null }); };
const busy = (F) => F.phase !== "idle";
const DESCRIBE = `${API.ID_API}/describe`;
const FEE_UP = "its fee limit is higher than this page showed";
const CANCELLED = "Cancelled. Nothing was sent and nothing was charged.";

// A step's draft request: its operation, at principal zero or the
// identity's (`x.principal`), on its lane, signed by the plan's signers.
// `code`: the recovery code's signer, or before it is typed a stand-in of
// its kind and address, which drafts the same size.
function requestOf(x, code) {
  const signer = x.plan.passkey ? x.plan.P : code;
  const cos = x.plan.passkey && x.plan.code ? [code] : [];
  return { signer, cos, req: API.draftRequest({ op: x.op, opVersion: x.opVersion, wallet: x.w.address, principal: x.principal || null, signer, cosigners: cos, lane: x.lane, body: x.body }) };
}
// A fee's place among those drafted: the request with the proposal's own
// end (body.expiresAt) left out. A recovery's moves on with the node's
// time each minute (formOf), and the fee doesn't depend on it, so the fee
// shown stays while it does. The press drafts the real body and holds it
// to the fee shown.
const feeKey = (req) => JSON.stringify(req && req.body && typeof req.body === "object" && req.body.expiresAt != null ? { ...req, body: { ...req.body, expiresAt: null } } : req);
// The most a step can cost, as this validator drafts it now: a draft of
// it, checked whole, in the background, before anything is signed; the
// press is held to it. Stands a minute (memberapprove.js FEE_MS). { state:
// "wait" | "ok" | "fail", maxFee }.
function feeOf(S, A, x) {
  const all = st(S).fees;
  const stand = x.plan.code ? { keyType: 5, keyAddress: x.plan.codeAddress } : null;
  let req;
  try { req = requestOf(x, stand).req; } catch (_) { return { state: "fail" }; }
  const key = feeKey(req);
  const q = all[key];
  if (!q || (q.state !== "wait" && !q.asking && Date.now() - q.at > FEE_MS)) {
    all[key] = q && q.state === "ok" ? { ...q, asking: true } : { state: "wait" };
    const set = (v) => { all[key] = { ...v, at: Date.now() }; A.rerender(); };
    draftFor(S, req).then((d) => set({ state: "ok", maxFee: API.maxFeeOf(d).toString() }), () => set({ state: "fail" }));
  }
  return all[key];
}
const feesAgain = (S) => { st(S).fees = {}; };

// What the chain would refuse a proposal or a send for, as the node's
// reading carries it (effect.fails), in the page's own words, never a
// code's name; cosign.js's words for these codes speak of a payment's
// approvals. A send refused because the proposal takes nothing now
// (PROPOSAL_EXECUTE 3, 0x2208 PROPOSAL_CLOSED) has its own line: for
// example, another member sent it after the page read it, or its time ran
// out. A send whose change the chain would refuse (`does`, cosign.js
// doesFailWords) says why, in that change's words. Any other refusal has
// one plain line.
const SEND_CLOSED = "This proposal can't be sent now: it was sent already, or closed, or its time ran out.";
const REFUSED_NOW = "The chain would refuse this change now";
const isSendClosed = (e) => !!e && e.kind === "proposal_execute3" && !!e.fails && (lc(e.fails.code) === "0x2208" || e.fails.name === "PROPOSAL_CLOSED");
// The stop in words (a wallet app's, which signFirst ends with what
// reached the wallet), or null.
const effectStop = (r) => { const e = r && r.effect; if (!e || !e.fails) return null; return isSendClosed(e) ? SEND_CLOSED : doesFailWords(e) || `${REFUSED_NOW}.`; };
// The node's reading of a proposal or a send before any key signs: steps 1
// to 6 admit it, the chain's own checks of it find nothing (effect.fails),
// and it is read under the wallet's own rules for the class the page signs
// it for. The stop in words, or null. This and the other exports of a send
// and a close are for a wallet app's section too.
export const readingOf = (cls) => (r) => {
  if (!r || typeof r !== "object") return "This validator couldn't read it before signing, so nothing was signed.";
  if (r.admission) return "The chain would refuse this, so nothing was signed.";
  const e = r.effect;
  if (e && e.fails) {
    if (isSendClosed(e)) return `${SEND_CLOSED} Nothing was signed.`;
    const why = doesFailWords(e);
    return why ? `${why} Nothing was signed.` : `${REFUSED_NOW}, so nothing was signed.`;
  }
  if (!r.rule || r.rule.kind !== "wallet" || r.rule.class !== cls) return "This validator reads this under other rules of this wallet than this page does, so nothing was signed.";
  return null;
};
// The node's reading of a close (effect `proposal_approve3`).
const CLOSE_FAILS = {
  "0x2208": "It takes no approvals now, so there's nothing to close.",
  "0x220c": "Another member has approved it, or this wallet didn't propose it, so it can't be closed.",
};
const isClose = (e) => !!e && e.kind === "proposal_approve3" && e.act === "close";
export function closeReading(r) {
  if (r && r.admission) return "The chain would refuse this, so nothing was signed.";
  const e = r && r.effect;
  if (!isClose(e)) return "This validator couldn't read it before signing, so nothing was signed.";
  if (!e.fails) return null;
  const words = CLOSE_FAILS[lc(e.fails.code || "")];
  return words ? `${words} Nothing was signed.` : "The chain would refuse this, so nothing was signed.";
}
// A refusal in words: the chain's own for keys a rule doesn't take, else
// the Wallet tab's.
function refusalOf(e, d) {
  const msg = String((e && e.data && e.data.error && e.data.error.message) || (e && e.message) || "");
  const code = (/^(0x[0-9a-fA-F]{4})/.exec(msg) || [])[1];
  if (code && lc(code) === "0x0205") return tr("This wallet's rules don't take these keys for this, so nothing was sent.");
  return API.refusalWords(e, d.dev);
}

// Drafts, holds to the fee the card showed (`shown`), checks, has the node
// read it, signs with the plan's signers and sends step `x`. The code typed
// is read once and forgotten. Once sent the card holds (F.sent) until the
// reads show it or the transaction's time runs out.
async function run(S, A, x, codeText, shown) {
  const F = flowOf(S, x.key);
  if (busy(F) || F.sent) return;
  const d = W.devOf(x.mem);
  const stop = (words, detail = null) => { F.phase = "idle"; F.msg = [true, words, detail]; A.rerender(); };
  if (!digits(shown)) return stop(tr("This page hasn't shown the fee yet, so nothing was signed. Try again in a moment."));
  let code = null;
  if (x.plan.code) {
    try { code = API.codeSigner(PK.parseRecoveryCode(codeText)); } catch (_) { return stop(W.SIGNUP.typedWrong); }
    if (!same(code.keyAddress, x.plan.codeAddress)) { code.code.forget(); return stop(tr("That recovery code isn't this wallet's, so nothing was signed.")); }
  }
  const forget = () => { if (code) code.code.forget(); };
  const { signer, cos, req } = requestOf(x, code);
  Object.assign(F, { phase: "drafting", msg: null });
  A.rerender();
  try {
    const dr = await draftFor(S, req, { mostFee: shown });
    let reading;
    try { reading = await postJson(DESCRIBE, { unsigned: dr.unsigned, signatures: [], entry0Key: lc(signer.keyAddress) }); } catch (_) { reading = null; }
    const no = x.check(reading && reading.data);
    if (no) { forget(); return stop(no); }
    F.phase = "signing";
    A.rerender();
    const [sigs] = await API.approveDrafts([dr], [{ signer, cosigners: cos }]);
    forget();
    F.phase = "sending";
    A.rerender();
    const [out] = await API.submitAll([dr], [sigs]);
    if (!out.ok && !out.lost) throw out.error;
    // sent, or lost on the way and maybe sent: held until the reads show it
    // or the transaction's time runs out, so a second press can't send
    // another
    F.sent = { txId: lc(dr.txId), until: Number(dr.typedData.message.header.expiresAt) };
    F.phase = "idle";
    F.msg = [false, x.sentWords, null];
    if (x.after) x.after(F.sent);
    A.rerender();
  } catch (e) {
    forget();
    if (e && Array.isArray(e.problems) && e.problems.includes(FEE_UP)) { feesAgain(S); return stop(tr("Fees went up since this page showed the fee, so nothing was signed. Check the new fee, then try again.")); }
    stop(e && e.kind === "cancelled" ? CANCELLED : refusalOf(e, d), API.refusalDetail(e));
  }
}

// Who signs a step. A proposal (`proposes`) is made as the active
// identity its wallet is in, as a payment's proposal is, else as the
// wallet itself at principal zero, with no choice, and nothing is offered
// while the identity isn't read. A send or a close is the wallet's own
// (principal zero, the default) or, for a wallet in an active identity,
// that identity's (principal p), as the holder picks on the step's flow
// `F`.
// { principal (null for zero), as (the choice, or the line naming the
// identity a proposal is made as; none for a wallet in no active
// identity), wait (shown in place of the step while the identity isn't
// read) }.
function signsAs(S, A, F, wallet, label, proposes) {
  const ident = label || proposes ? identityOfWallet(S, A, wallet) : null;
  const inIdentity = !!ident && typeof ident === "object" && ident.status === "active" && /^0x[0-9a-fA-F]{64}$/.test(String(ident.principalId || ""));
  if (proposes) {
    if (ident === undefined) return { wait: "Checking which identity this wallet is in…" };
    if (ident === "?") return { wait: "This validator didn't say which identity this wallet is in, so nothing is offered to sign. It asks again in a moment." };
    return inIdentity ? { principal: lc(ident.principalId), as: h("p.small.m0", tr`It proposes as your identity${ident.handle ? ` @${displayHandle(ident.handle)}` : ""}.`) } : { principal: null, as: null };
  }
  const principal = inIdentity && F.as === "identity" ? lc(ident.principalId) : null;
  const pick = (k, t) => h("button", { type: "button", class: `idchip${(principal ? "identity" : "wallet") === k ? " on" : ""}`, "aria-pressed": (principal ? "identity" : "wallet") === k ? "true" : "false", onclick: () => { F.as = k; F.msg = null; A.rerender(); } }, t);
  const as = inIdentity ? h("div.fld.mt8", h("span.fl", h("span.flname", label)),
    h("div.idchips", pick("wallet", "This wallet"), pick("identity", `Your identity${ident.handle ? ` @${displayHandle(ident.handle)}` : ""}`))) : null;
  return { principal, as };
}
// The fee line of a step's fee read `q`, and who pays, in the chain's order
// (fees.rs `wallet_payer`): at the identity's principal its leftover when
// that covers the reservation, else the wallet, in the new-rules page's
// words (ruleproposal.js IDENTITY_PAYS).
function feeLine(S, q, principal) {
  const payer = principal ? IDENTITY_PAYS : "from this wallet's own balance";
  return h("p.cap.m0", q.state === "ok" ? tr`Fee: up to ${feeAmount(q.maxFee, true)} ${curOf(S)}, ${payer}.` : q.state === "fail" ? tr("This validator couldn't work out the fee, so nothing is offered to sign. It asks again in a minute.") : tr("Fee: working it out…"));
}

// One wallet's card for a step. `o`: { key, w, kind (the wallet rule's
// class it is signed under, for signersFor), op, opVersion, lane, body
// (null: nothing offered), lede (what pressing does), label (the button),
// check (the node's reading), sentWords, sentLabel (what was sent, for its
// time running out), done(sent) (the reads show it), sentNote (a node shown
// once sent), held (words shown in place of the step), cantWords (the
// wallet's rules need keys this computer doesn't keep), after(sent), asLabel
// (the words before the choice of who signs it: the wallet itself or the
// identity it is in), proposes (a proposal, made as the identity with no
// choice: signsAs) }.
function card(S, A, o) {
  const F = flowOf(S, o.key);
  const mem = API.walletOf(walletMemory(S), o.w.address) || o.w;
  const d = W.devOf(mem);
  const head = h("p.statehead", icon("wallet", "g"), h("span", tr`Your wallet ${walletName(o.w)}`));
  const box = (...kids) => h("div.card.idcard.mt12", head, ...kids);
  // sent: held until the reads show it, or its time runs out; let go before
  // the note is drawn, so it shows on this draw
  if (F.sent && o.done && o.done(F.sent)) F.sent = null;
  else if (F.sent && nodeMs(S) > F.sent.until) {
    F.msg = [true, tr`${o.sentLabel} This page didn't see it recorded before its time ran out.`, null];
    F.sent = null;
  }
  const msg = F.msg ? h(F.msg[0] ? "div.fnote.bad.mt12" : "div.fnote.ok.mt12", icon(F.msg[0] ? "alert" : "checkc", "g"), h("span", F.msg[1])) : null;
  if (busy(F)) {
    const words = F.phase === "signing" ? (d.metamask ? "Waiting for MetaMask…" : tr("Waiting for your approval on this computer…")) : F.phase === "drafting" ? tr("Getting it ready…") : tr("Sending…");
    return box(h("div.card.tight.row.waitcard.mt8", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words))));
  }
  if (F.sent) return box(msg, o.sentNote ? o.sentNote(F.sent) : null, h("p.small.dim", tr("This shows the change once a block has it.")));
  if (o.held) return box(h("p.small", o.held), msg);
  const pol = rulesOf(S, A, o.w.address);
  if (pol === undefined) return box(h("p.small.dim", tr("Checking this wallet's rules…")));
  if (pol === "?") return box(h("p.small.dim", tr("This validator didn't say what this wallet's rules are, so nothing is offered to sign. It asks again in a minute.")));
  if (pol === null) return box(h("p.small.dim", tr("This wallet has no rules of its own, so it can't do this here.")));
  const plan = signersFor(pol, mem, o.kind);
  if (plan.no) return box(h("p.small", o.cantWords || tr("This wallet's rules need keys this computer doesn't keep for this, so it can't do it here. Use the computer that keeps them.")), msg);
  if (!o.body) return box(h("p.small", tr("This validator's reading doesn't hold together, so nothing is offered to sign.")), msg);
  const who = signsAs(S, A, F, o.w.address, o.asLabel, o.proposes);
  if (who.wait) return box(h("p.small", `${o.lede} ${needWords(plan, d)}`), msg, h("p.small.dim", who.wait));
  const { principal, as } = who;
  const x = { key: o.key, w: o.w, mem, plan, op: o.op, opVersion: o.opVersion, lane: o.lane, body: o.body, check: o.check, sentWords: o.sentWords, after: o.after, principal };
  const q = feeOf(S, A, x);
  const shown = q.state === "ok" ? q.maxFee : null;
  const fee = feeLine(S, q, principal);
  const code = plan.code ? h("input.input.wlcodein", { type: "text", autocomplete: "off", spellcheck: "false", "aria-label": tr("Your recovery code") }) : null;
  const ask = code ? [h("p.small.mt8", tr("Type your recovery code.")), code] : [];
  return box(h("p.small", `${o.lede} ${needWords(plan, d)}`), msg, as, ...ask, fee,
    shown ? h("div.btns.mt12", btn(o.label, { on: () => run(S, A, x, code ? code.value : "", shown) })) : null);
}

// ---------------------------------------------------------------- a wallet app in the browser
// The same steps for a wallet that a wallet app in the browser holds, such
// as MetaMask, with no signing rules of its own: the browser's own signing
// path (rules.js signFirst). It drafts the step, holds it to the fee the
// card showed, checks it whole against the page's template (wallet-api.js
// checkedDraft), has the node read it (POST /describe), and only then asks
// the wallet to sign; once signed it goes out. The fee is drafted and shown
// before anything is offered to sign. The wallet is the one the page's
// other browser steps connected (rules.js flowOf); each step keeps its own
// state, per wallet.
const connected = (G) => !!(G.wallet && G.account && G.phase !== "connecting");
const appName = (G) => (G.wallet && G.wallet.info && G.wallet.info.name) || "your wallet";
// A step's flow for signFirst ({ wallet, account, phase, msg, req }).
const appFlowOf = (S, key) => { const F = flowOf(S, `app:${key}`); if (F.req == null) F.req = 0; return F; };
export const OWN_RULES_APP = "This wallet has signing rules of its own, so it signs this with its own keys, on the computer that keeps them.";
const MORE_SIGNERS = "Your identity's rules need more than this wallet's signature for this, and a proposal's step can't be signed by others afterwards. Choose “This wallet” above instead.";
// The wallet isn't in its identity's rule for the step: the chain refuses
// it as the first signer, whatever else signs. A proposal says it in the
// new-rules page's words (ruleproposal.js NOT_IN_RULE_PROPOSE).
const NOT_IN_RULE = "This wallet isn't in your identity's rule for this, so it can't sign it for the identity. Choose “This wallet” above instead.";
// The node's reading before the wallet signs (signFirst's `check`, which
// says itself that nothing reached the wallet): the wallet has no rules of
// its own (walletPolicy), and this one signature is all the step needs
// (fewestMore counts entry 0 while it is unsigned, so 1 is this one; any
// more stops it, whether or not the reading says entry 0 is a member),
// since no one can add a signature to a proposal's step afterwards
// (chain.js SIGN_FIRST_ONLY: never on Sign a request); and the wallet is
// in its identity's rule for the step (entry0Member, which the node reads
// for entry 0). Entry 0 is the draft's keyId, which checkRulesDraft holds
// to the connected wallet `acct` (rules.js "its first signer isn't the
// connected wallet"); a reading of any other first signer isn't this
// draft's, so the stop is taken only when entry0 is `acct`. A reading that
// leaves entry0Member out doesn't stop it. `more`: the step's own reading
// after that; `proposes`: a proposal's step, which has no choice of who
// signs. The chain's refusals are signFirst's (signWords).
const appReading = (more, proposes) => (r, acct) => {
  if (!r || typeof r !== "object") return "This validator couldn't read it before signing.";
  if (r.walletPolicy === true) return OWN_RULES_APP;
  if (r.walletPolicy !== false) return "This validator didn't say whether this wallet has signing rules of its own.";
  const rule = r.rule || {};
  if (rule.kind === "every" || (rule.kind === "rule" && Number(rule.fewestMore) > 1)) return proposes ? MORE_SIGNERS_PROPOSE : MORE_SIGNERS;
  if (rule.kind === "rule" && rule.entry0Member === false && same(r.entry0, acct)) return proposes ? NOT_IN_RULE_PROPOSE : NOT_IN_RULE;
  return more ? more(r) : null;
};
// A close's own reading for the browser path.
const closeStop = (r) => (!isClose(r && r.effect) ? tr("This validator couldn't read the close before signing.") : r.effect.fails ? CLOSE_FAILS[lc(r.effect.fails.code || "")] || tr("The chain would refuse this now.") : null);
// The fee a browser step would cost: a draft of it in the background,
// checked against the page's template (rules.js checkRulesDraft), its
// maxFee the limit the signature holds. Stands a minute (FEE_MS). { key,
// state: "wait" | "ok" | "fail", maxFee }.
function appFeeOf(S, A, spec) {
  const all = st(S).fees;
  let key;
  try { key = `app:${feeKey(draftReq(spec))}`; } catch (_) { return { state: "fail" }; }
  const q = all[key];
  if (!q || (q.state !== "wait" && !q.asking && Date.now() - q.at > FEE_MS)) {
    all[key] = q && q.state === "ok" ? { ...q, asking: true } : { key, state: "wait" };
    const set = (v) => { all[key] = { key, ...v, at: Date.now() }; A.rerender(); };
    postJson(`${API.ID_API}/draft`, draftReq(spec)).then((r) => {
      const d = r && r.data;
      const fee = d && d.fee && digits(String(d.fee.maxFee)) ? String(d.fee.maxFee) : null;
      const bad = fee === null || checkRulesDraft(d, spec, { networkId: S.chain && S.chain.network_id, mainnet: !!(S.session && S.session.network === "mainnet"), now: nodeNow(S), maxFee: fee }).length > 0;
      set(bad ? { state: "fail" } : { state: "ok", maxFee: fee });
    }, () => set({ state: "fail" }));
  }
  return all[key];
}
// Signs and sends a browser step at the fee shown; after a stop its fee is
// drafted again. Its number is signFirst's: chosen after its draft,
// stacked after this browser's own changes on their way (pending.js).
async function appRun(S, A, F, spec, q, o) {
  if (busy(F) || F.sent || q.state !== "ok") return;
  F.msg = null;
  const out = await signFirst(S, A, F, { ...spec, shown: q.maxFee, check: appReading(o.check, o.proposes), then: S.path });
  if (out && out.sent) {
    F.sent = { txId: lc(out.txId), until: Number(out.until) };
    if (o.after) o.after(F.sent);
  } else if (F.msg) delete st(S).fees[q.key];
  A.rerender();
}
// A step's card for the connected wallet. `o`: { key, op, opVersion, body
// (null: nothing offered), lede, label (the button, which names the
// wallet app), asLabel, proposes, can(me) (why this wallet can't take the
// step, or null), held(me) (shown in place of the step, or null), check (the
// step's own reading), sentWords, sentLabel, sentNote, done(sent) (the
// reads show it), after(sent) }.
function appCard(S, A, o) {
  const G = appFlow(S);
  const me = lc(G.account), name = appName(G);
  const F = appFlowOf(S, `${o.key}:${me}`);
  if (!busy(F)) Object.assign(F, { wallet: G.wallet, account: me });
  const box = (...kids) => h("div.card.idcard.mt12", ...kids);
  if (F.sent && o.done && o.done(F.sent)) F.sent = null;
  else if (F.sent && nodeMs(S) > F.sent.until) {
    F.msg = tr`${o.sentLabel} This page didn't see it recorded before its time ran out.`;
    F.sent = null;
  }
  const msg = F.msg ? [h("div.fnote.bad.mt12", icon("alert", "g"), h("span", F.msg)), waitChoices(A, F)] : null;
  if (busy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : tr("Sending…");
    return box(h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words),
      F.phase === "signing" ? h("p.small.dim.m0", tr`Check what ${name} shows before you sign.`) : null)));
  }
  if (F.sent) return box(h("div.fnote.ok", icon("checkc", "g"), h("span", o.sentWords)), o.sentNote ? o.sentNote(F.sent) : null, h("p.small.dim", tr("This shows the change once a block has it.")));
  const cant = o.can ? o.can(me) : null;
  if (cant) return box(h("p.small", cant), msg);
  const held = o.held ? o.held(me) : null;
  if (held) return box(h("p.small", held), msg);
  const pk = signsWithPasskey(S, A, me);
  if (pk === undefined) return box(h("p.small.dim", tr("Checking whether this wallet has signing rules of its own…")));
  if (pk === "?") return box(h("p.small.dim", tr("This validator didn't say whether this wallet has signing rules of its own, so nothing is offered to sign. It asks again in a moment.")));
  if (pk === true) return box(h("p.small", OWN_RULES_APP), msg);
  if (!o.body) return box(h("p.small", tr("This validator's reading doesn't hold together, so nothing is offered to sign.")), msg);
  const who = signsAs(S, A, F, me, o.asLabel, o.proposes);
  if (who.wait) return box(h("p.small", o.lede), msg, h("p.small.dim", who.wait));
  const { principal, as } = who;
  const spec = { op: o.op, opVersion: o.opVersion, principal, signer: me, body: o.body };
  const q = appFeeOf(S, A, spec);
  return box(h("p.small", o.lede), msg, as, feeLine(S, q, principal),
    q.state === "ok" ? h("div.btns.mt12", btn(tr`${o.label} with ${name}`, { on: () => appRun(S, A, F, spec, q, o) })) : null);
}
// A screen's section for a wallet app in the browser: in the app, a link
// that opens the page in the browser; there, the wallets it finds until one
// is connected, then the connected wallet and `cards()`. `o.connect`
// false: another section of the page connects the wallet and shows it, so
// this one draws its cards alone, and nothing until one is connected.
function appSection(S, A, title, connectWords, cards, o = {}) {
  if (!mayChange(S)) return null;
  const own = o.connect !== false;
  const head = h("div.idsechead", h("h2.sechead", title));
  if (appTalks(S)) {
    if (!own) return null;
    const url = sessionLink(S, A, S.path);
    return h("section.section.idsec", head, h("div.btns", h("a", { class: "btn btn-ghost", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer" }, icon("globe", ""), h("span", tr("Open it in your browser")))),
      h("p.cap.mt12", "This opens this page in your default browser, signed in. A wallet app there, such as MetaMask, signs it."));
  }
  const G = appFlow(S);
  discover(() => A.rerender());
  if (!connected(G)) return own ? h("section.section.idsec", head, h("p.small", connectWords), chooseWallet(S, A, G, null)) : null;
  listen(S, A, G);
  const name = appName(G);
  const wallet = own ? h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", name.slice(0, 1)), name), h("div.waddr", short(G.account)),
    h("div.btns.mt12", btn(tr("Connect another"), { cls: "btn-sm btn-quiet", on: () => connectWallet(S, A, G, G.wallet) }))) : null;
  const items = cards();
  if (!own && Array.isArray(items) && !items.length) return null;
  return h("section.section.idsec", own ? head : null, wallet, items);
}
// Whether a browser step of `key` is under way or sent for the connected
// wallet: its form stays as it is meanwhile.
const appBusy = (S, key) => { const G = appFlow(S); if (!connected(G)) return false; const F = appFlowOf(S, `${key}:${lc(G.account)}`); return busy(F) || !!F.sent; };

// ---------------------------------------------------------------- propose
// The shared wallet's members who can propose: a member of the rules in
// force proposes a change of them (0x220B). This computer's kept wallets
// among them, or the words for why none can.
function proposers(S, P) {
  const members = (P && P.members) || [];
  const kept = keptWallets(S, members).filter((w) => members.some((m) => same(m.address, w.address)));
  return kept;
}
const PROPOSE_CONNECT = "Connect a member's wallet from a wallet app in your browser, such as MetaMask. A wallet with signing rules of its own proposes with its own keys, on the computer that keeps them.";
// The list the screens need before anything is offered: the shared
// wallet's proposals, or the words for why nothing is offered.
function listOrWords(S, A, id) {
  const rows = proposalsOf(S, A, id);
  if (rows === undefined) return { words: h("p.loading", tr("Reading this shared wallet's proposals…")) };
  if (!Array.isArray(rows)) return { words: h("p", tr("This validator couldn't read this shared wallet's proposals, so nothing is offered to sign. It asks again in a moment.")) };
  return { rows };
}
// What a wallet with a proposal of the shared wallet open sees in place of
// proposing another (0x2207), or null.
function openHeld(rows, w) {
  const mine = ownOpen(rows, w);
  return mine ? h("span", tr("This wallet already has an open proposal for this shared wallet, and a member can have one open at a time. "),
    h("a", { href: `/proposal/${lc(mine.proposalId)}` }, tr("Open it")), ". Close it, or wait until it ends, then propose again.") : null;
}
// A proposal once sent: its words, and the list asked again until it shows
// it (the card then says the wallet has one open).
const proposeSent = (S, A, id) => ({
  sentWords: "Your proposal was sent. Members can approve it once a block on the 6529 network has it.",
  sentLabel: tr("Your proposal was sent."),
  sentNote: (s) => h("p.small", h("a", { href: `/proposal/${proposalIdOf(s.txId)}` }, tr("Open the proposal"))),
  done: (s) => Array.isArray(proposalsOf(S, A, id)) && proposalsOf(S, A, id).some((r) => same(r.proposalId, proposalIdOf(s.txId))),
  after: () => listAgain(S, id),
});
// A wallet's card in a propose screen: held while it has a proposal open.
function proposeCard(S, A, id, rows, w, o) {
  return card(S, A, {
    ...o, w, held: openHeld(rows, w.address),
    op: CREATE_OP, opVersion: 2, lane: API.LANE.EVERYDAY, kind: PROPOSE, proposes: true,
    check: readingOf("policy"),
    cantWords: "This wallet's rule for changing its rules needs keys this computer doesn't keep, so it can't propose here. Propose on the computer that keeps them.",
    ...proposeSent(S, A, id),
  });
}
// The connected wallet's card in a propose screen: a member of the rules in
// force only (0x220B), held while it has a proposal open.
function proposeApp(S, A, id, P, rows, o) {
  return appCard(S, A, {
    ...o, op: "PROPOSAL_CREATE", opVersion: 2, proposes: true, check: effectStop,
    can: (me) => (((P && P.members) || []).some((m) => same(m.address, me)) ? null : "This wallet isn't a member of this shared wallet, so it can't propose. Connect a member's wallet."),
    held: (me) => openHeld(rows, me),
    ...proposeSent(S, A, id),
  });
}
// The shared wallet's rule in words, for the class a pair is counted by:
// its rule for changing its rules for a stop or a change, its recovery
// rule for a recovery.
function ruleSaid(S, P, cls) {
  const r = ((P && P.rules) || []).find((x) => x.class === cls);
  return r ? proposalRuleWords(r.tree, P.members, nameOf(S)) : null;
}
const closesAt = (S) => Number((S.idv && S.idv.ops && S.idv.ops.maxProposalMs) || 30 * DAY_MS);
const leftWords = (ms) => (ms < DAY_MS ? "less than a day left" : Math.floor(ms / DAY_MS) === 1 ? "1 day left" : tr`${Math.floor(ms / DAY_MS)} days left`);
// A form's state, one per path: its fields and the time its approvals'
// window counts from, the node's time to the minute as the page is drawn.
// It stays put within the minute, so a draft keeps its terms; a page left
// open counts from the time it is drawn again, never from when it opened.
// A step pressed keeps the terms it was drawn with.
const formOf = (S) => {
  const f = st(S).forms; const k = S.path; const t0 = Math.floor(nodeMs(S) / 60000) * 60000;
  if (!f[k]) f[k] = { t0 };
  else if (t0 > f[k].t0) f[k].t0 = t0;
  return f[k];
};
const answer = (title, lede, back) => [h("h1.h1", title), h("p.lede", lede), h("div.btns.mt24", btn(tr("Back"), { href: back, cls: "btn-ghost" }))];

// The stop screen's opening words for a change or recovery past its date
// while the network checks the wallets that signed it: no date.
export const stopDueWords = (recovery) => (recovery
  ? tr("A recovery of this shared wallet waits. Its members and rules replace the current ones once the network has checked the wallets that signed it, unless the members stop it first.")
  : tr("Looser rules wait on this shared wallet. They apply once the network has checked the wallets that signed them, unless the members stop them first."));
// Propose stopping the shared wallet's waiting change or recovery: a stop
// of its kind (POLICY_CANCEL kind 1 for looser rules, 2 for a recovery,
// proposalId zero), whose approvals stay open until the change would
// apply. Open stops of the same kind come first: approvals don't add up
// across two proposals.
export function proposeStopScreen(S, A, acct, back) {
  const id = lc(acct.account);
  const P = acct.policy;
  const w = acct.pending;
  const now = nodeMs(S);
  if (!w || !digits(w.appliesAtMs) || !R.waitsAt(w, now) || !["recovery", "weakening"].includes(w.kind)) return answer(tr("Nothing is waiting."), tr("No change to this shared wallet's rules is waiting, so there's nothing to stop."), back);
  const recovery = w.kind === "recovery";
  const kind = recovery ? 2 : 1;
  const title = recovery ? tr("Stop this recovery") : tr("Stop this change");
  if (!proposesPair(S, CANCEL_OP)) return answer(title, tr("This validator's chain doesn't take a stop by proposal yet."), back);
  if (!mayChange(S)) return answer(title, tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to propose."), back);
  const at = Number(w.appliesAtMs);
  const f = formOf(S);
  // Past its date while the network checks the wallets that signed it, it
  // names no date, and the stop's approvals stay open as the form says.
  const due = R.pastItsDate(w, now);
  const exp = due ? f.t0 + closesAt(S) : Math.min(at, f.t0 + closesAt(S));
  const lede = due ? stopDueWords(recovery)
    : recovery ? tr`A recovery of this shared wallet waits. Its members and rules replace the current ones on ${whenHere(sec(at))} (${leftWords(at - now)}) unless the members stop it first.`
    : tr`Looser rules wait on this shared wallet. They apply on ${whenHere(sec(at))} (${leftWords(at - now)}) unless the members stop them first.`;
  const rule = ruleSaid(S, P, "policy");
  const how = h("p.small", `${rule ? tr`Stopping it needs ${rule}. ` : ""}Members approve one at a time, each with their own wallet. Once enough have approved, anyone sends it and the ${recovery ? "recovery" : "change"} stops.`);
  const head = [h("h1.h1", title), h("p.lede", lede), how];
  const L = listOrWords(S, A, id);
  if (!L.rows) return [...head, L.words, h("div.btns.mt24", btn(tr("Back"), { href: back, cls: "btn-quiet" }))];
  // the open stops of this kind, the one open longest first
  const open = L.rows.filter((r) => isRuleChange(r) && Number(r.pair.opType) === CANCEL_OP && r.takesApprovals && r.action && Number(r.action.kind) === kind && lc(r.action.proposalId) === ZERO32)
    .sort((a, b) => Number(b.expiresMs) - Number(a.expiresMs));
  const already = open.length ? h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Already proposed"))),
    h("div.card.idcard", h("p.small", tr("Approve one of these rather than proposing another: approvals on two proposals don't add up. The one open longest is first.")),
      h("ul.idwlist", open.map((r) => h("li.idwrow", h("a", { href: `/proposal/${lc(r.proposalId)}` }, tr`Proposed ${whenHere(sec(r.createdMs))}`),
        h("span.small.dim", tr` ${Number(r.memberApprovals)} ${Number(r.memberApprovals) === 1 ? "member" : "members"} approved; open until ${whenHere(sec(r.expiresMs))}.`)))))) : null;
  const kept = proposers(S, P);
  const body = { account: id, expiresAt: String(exp), opType: CANCEL_OP, opVersion: 1, action: { kind, proposalId: ZERO32 }, creatorIndices: [] };
  const until = h("p.small", tr`Approvals stay open until ${whenHere(sec(exp))}${exp === at ? `, when the ${recovery ? "recovery" : "change"} would apply` : ""}.`);
  const step = { body, lede: tr`Propose stopping the waiting ${recovery ? "recovery" : "change"}?`, label: tr("Propose stopping it") };
  const cards = kept.length ? h("section.section.idsec", h("div.idsechead", h("h2.sechead", open.length ? tr("Or propose a new one") : tr("Propose with your 6529 wallet"))), until,
    kept.map((wl) => proposeCard(S, A, id, L.rows, wl, { ...step, key: `stop:${id}:${kind}:${lc(wl.address)}` })))
    : null;
  const app = appSection(S, A, kept.length ? tr("Or with a wallet app in your browser") : open.length ? tr("Or propose a new one with a wallet app in your browser") : tr("Propose with a wallet app in your browser"), PROPOSE_CONNECT,
    () => [kept.length ? null : until, proposeApp(S, A, id, P, L.rows, { ...step, key: `stop:${id}:${kind}` })]);
  return [...head, already, cards, app, h("div.btns.mt24", btn(tr("Back"), { href: back, cls: "btn-quiet" }))];
}

// Propose a recovery of the shared wallet: new members and rules under its
// recovery rule, from the shared wallet's own form (rules.js). Once
// approved and sent the recovery starts, and its rules apply after the
// chain's wait unless the members stop it.
const APPROVE_DAYS = [1, 3, 7, 14, 30];
export function proposeRecoveryScreen(S, A, acct, back) {
  const id = lc(acct.account);
  const P = acct.policy;
  const title = tr("Propose a recovery");
  if (!P || !P.recovery) return answer(tr("There is no recovery rule."), tr("This shared wallet's rules have no recovery, so no recovery can be proposed."), back);
  if (!proposesPair(S, RECOVERY_OP)) return answer(title, tr("This validator's chain doesn't take a recovery by proposal yet."), back);
  if (!mayChange(S)) return answer(title, tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to propose."), back);
  const f = formOf(S);
  const most = closesAt(S);
  const choices = APPROVE_DAYS.filter((d) => d * DAY_MS <= most);
  const days = choices.includes(Number(f.days)) ? Number(f.days) : choices.includes(7) ? 7 : choices[choices.length - 1] || 1;
  const exp = f.t0 + days * DAY_MS;
  const rule = ruleSaid(S, P, "recovery");
  const head = [h("h1.h1", title),
    h("p.lede", tr`New members and rules for this shared wallet. Once enough members approve it and someone sends it, the recovery starts. The new rules apply ${waitText(recoveryDelay(S))} after that, unless the members stop it.`),
    h("p.small", `${rule ? tr`It needs ${rule}. ` : ""}Members approve one at a time, each with their own wallet.`)];
  // the form: the shared wallet's own (rules.js), filled from its rules
  const kept = proposers(S, P);
  // the form stays as it is while a proposal of it is drafted, signed or sent
  const C = { S, A, f, busy: appBusy(S, `rec:${id}`) || kept.some((wl) => { const F = flowOf(S, `rec:${id}:${lc(wl.address)}`); return busy(F) || !!F.sent; }) };
  prefillShared(f, P, id);
  const M = membersField(C, "shared", null, f.rows || []);
  const E = rulesEditor(C, f, M.members, "shared", { names: nameOf(S) });
  const policy = M.ok && E.ok && M.members.length ? policyBody(M.members, E.r, E.person) : null;
  const fit = sharedFit(S, policy);
  const open = h("div.fld", h("span.fl", h("span.flname", tr("Approvals stay open for"))),
    h("div.idchips", choices.map((dd) => h("button", { type: "button", class: `idchip${dd === days ? " on" : ""}`, "aria-pressed": dd === days ? "true" : "false", disabled: C.busy, onclick: () => { f.days = dd; A.rerender(); } }, dd === 1 ? tr("1 day") : tr`${dd} days`))),
    h("p.cap.m0", tr`Until ${whenHere(sec(exp))}. If it isn't approved and sent by then, it ends and changes nothing.`));
  const notes = [...(M.ok && M.members.length ? ruleWarnings({ n: M.members.length, ...E.r, person: E.person, kind: "shared" }) : []), E.unkept ? unkeptWords(E.unkept, UNKEPT_RECOVERY) : null,
    // near a limit: a member's own rules, added later, can push it over
    fit.close ? LATER_RULES : null].filter(Boolean);
  const pend = acct.pending && acct.pending.kind === "weakening" && R.waitsAt(acct.pending, nodeMs(S))
    ? h("div.fnote.warn.mt12", icon("alert", "g"), h("span", tr("Looser rules wait on this shared wallet. The chain doesn't start a recovery while they wait, so this one can be sent only once that change is stopped."))) : null;
  const fields = h("div.card.sendcard", M.fields, E.fields, open);
  const ready = !!policy && fit.ok;
  const refused = fit.refusals.filter(Boolean);
  // as the shared wallet's other forms show them (rules.js screen)
  const say = [refused.length ? h("div.rulenotes", refused.map((x) => h("div.fnote.bad", icon("alert", "g"), h("span", x)))) : null,
    notes.length ? h("div.rulenotes", notes.map((x) => h("div.fnote.warn", icon("alert", "g"), h("span", x)))) : null];
  const L = listOrWords(S, A, id);
  const body = ready ? { account: id, expiresAt: String(exp), opType: RECOVERY_OP, opVersion: 1, action: policy, creatorIndices: [] } : null;
  const step = { body, lede: tr("Propose this recovery?"), label: tr("Propose this recovery") };
  const cards = !L.rows ? L.words : !ready ? h("p.small.dim.mt16", tr("Fill in the new members and rules to propose them."))
    : [kept.length ? h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Propose with your 6529 wallet"))),
      kept.map((wl) => proposeCard(S, A, id, L.rows, wl, { ...step, key: `rec:${id}:${lc(wl.address)}` }))) : null,
    appSection(S, A, kept.length ? tr("Or with a wallet app in your browser") : tr("Propose with a wallet app in your browser"), PROPOSE_CONNECT,
      () => proposeApp(S, A, id, P, L.rows, { ...step, key: `rec:${id}` }))];
  return [...head, fields, ...say, pend, cards, h("div.btns.mt24", btn(tr("Back"), { href: back, cls: "btn-quiet" }))];
}

// ---------------------------------------------------------------- send
// What sending a rule change whose rule is met does, in words: a stop ends
// the waiting change at once; a recovery starts, and its rules apply after
// the chain's recovery wait; new rules apply at once if stricter, closing
// the shared wallet's other open proposals, and after the chain's wait if
// looser (P61 N3.9, as amended: the effect is the direct operation's).
export function sendWords(S, p) {
  const op = Number(p.pair.opType);
  if (op === CANCEL_OP) return Number(p.action && p.action.kind) === 2 ? tr("Sending it stops the waiting recovery at once. The shared wallet keeps the rules it has.") : tr("Sending it stops the waiting change at once. The shared wallet keeps the rules it has.");
  if (op === RECOVERY_OP) return tr`Sending it starts the recovery. The new members and rules apply ${waitText(recoveryDelay(S))} later, unless the members stop it before then.`;
  return tr`Sending it changes the shared wallet's rules. Stricter rules apply at once and close its other open proposals. Looser rules apply ${waitText(policyDelay(S))} later, and the members can stop them before then.`;
}
function sentWords(S, p) {
  const op = Number(p.pair.opType);
  if (op === CANCEL_OP) return tr`Sent. The waiting ${Number(p.action && p.action.kind) === 2 ? "recovery" : "change"} stops once a block on the 6529 network has it.`;
  if (op === RECOVERY_OP) return tr`Sent. The recovery starts once a block on the 6529 network has it, and its new rules apply ${waitText(recoveryDelay(S))} after that unless the members stop it.`;
  return tr`Sent. Once a block on the 6529 network has it, stricter rules apply at once and looser ones ${waitText(policyDelay(S))} later.`;
}
// A sent rule change in words (its status carriedOut), for its page.
export function doneWords(p) {
  const op = Number(p && p.pair && p.pair.opType);
  if (op === CANCEL_OP) return tr`It was sent: the waiting ${Number(p.action && p.action.kind) === 2 ? "recovery" : "change"} stopped.`;
  if (op === RECOVERY_OP) return tr("It was sent: the recovery started.");
  return tr("It was sent: the shared wallet's new rules apply now, or after the wait if they are looser.");
}
// Why a rule change whose rule is met can't be sent now, from the reads:
// the chain would refuse it and still charge the fee. null when it can;
// undefined while a read is out.
export function sendHeld(S, A, p, acct) {
  const op = Number(p.pair.opType);
  if (op === CANCEL_OP) {
    const waits = stopWaits(S, p);
    if (waits === undefined) return undefined;
    return waits ? null : `No ${Number(p.action && p.action.kind) === 2 ? "recovery" : "change"} of this shared wallet is waiting now, so sending this stop would do nothing and the chain would still charge its fee. It isn't offered.`;
  }
  if (!acct) return undefined;
  const w = acct.pending;
  const waiting = (k) => !!w && w.kind === k && digits(w.appliesAtMs) && R.waitsAt(w, nodeMs(S));
  if (op === RECOVERY_OP) {
    return waiting("weakening") ? "Looser rules wait on this shared wallet. The chain doesn't start a recovery while they wait, and would still charge the fee, so it isn't offered. Stop that change first." : null;
  }
  // a change of the rules: an approved stop of the waiting change first,
  // since stricter rules sent before it would close it
  if (!w || !waiting(w.kind)) return null;
  const rows = proposalsOf(S, A, acct.account);
  if (rows === undefined) return undefined;
  if (!Array.isArray(rows)) return "This validator couldn't read this shared wallet's proposals, so this page can't tell whether a stop should go first. It asks again in a moment.";
  const kind = w.kind === "recovery" ? 2 : 1;
  const stops = rows.filter((r) => isRuleChange(r) && Number(r.pair.opType) === CANCEL_OP && r.takesApprovals && r.action && Number(r.action.kind) === kind);
  for (const r of stops) {
    const q = proposalOf(S, A, r.proposalId);
    if (q === undefined) return undefined;
    if (q && q !== "?" && q.execute === "carriesOut") {
      return h("span", tr`A stop of the waiting ${kind === 2 ? "recovery" : "change"} has its approvals. Send it first: stricter rules sent before it would close it. `, h("a", { href: `/proposal/${lc(r.proposalId)}` }, tr("Open the stop")), ".");
    }
  }
  return null;
}
// New rules sent while a recovery waits: stricter ones go, the chain
// refuses looser ones and still charges the fee.
const sendWarn = (S, p, acct) => (Number(p.pair.opType) === POLICY_SET_OP && acct && acct.pending && acct.pending.kind === "recovery" && R.waitsAt(acct.pending, nodeMs(S))
  ? h("div.fnote.warn.mt12", icon("alert", "g"), h("span", tr("A recovery waits on this shared wallet. Stricter rules can still be sent. The chain refuses looser ones while it waits, and still charges the fee."))) : null);
// A send's body: the proposal and its pair.
export const sendBody = (id, p) => ({ proposalId: lc(id), opType: Number(p.pair.opType), opVersion: Number(p.pair.opVersion) });
// The proposal page's section to send a rule change whose rule is met
// (the read's `execute`), from any wallet this computer keeps: PROPOSAL_
// EXECUTE at opVersion 3 under the wallet's everyday rule, on its everyday
// lane. Exported for the rule-change pages.
export function sendSection(S, A, id, p) {
  if (!isRuleChange(p) || !p.takesApprovals || p.execute !== "carriesOut" || !sendsRuleChanges(S) || !mayChange(S)) return null;
  const acct = S.rv && S.rv.shared ? S.rv.shared[lc(p.account)] : undefined;
  const kept = keptWallets(S, (p.members || []).map((m) => m.address));
  if (!kept.length) return null;
  const held = sendHeld(S, A, p, acct);
  const body = sendBody(id, p);
  return h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Send it with your 6529 wallet"))),
    h("p.small", sendWords(S, p)), sendWarn(S, p, acct),
    held === undefined ? h("p.small.dim", tr("Checking the shared wallet…"))
      : kept.map((w) => card(S, A, {
        key: `send:${lc(id)}:${lc(w.address)}`, w, held,
        op: EXECUTE_OP, opVersion: 3, lane: API.LANE.EVERYDAY, kind: SEND, body, asLabel: tr("Send it as"),
        check: readingOf("everyday"),
        lede: tr("Send it now?"), label: tr("Send it"),
        cantWords: "This wallet's everyday rule needs keys this computer doesn't keep, so it can't send this here.",
        sentWords: sentWords(S, p), sentLabel: tr("It was sent."),
        done: () => false,
      })));
}

// ---------------------------------------------------------------- close
// Whether another member than the creator has approved: its bit is set,
// whether or not the approval still counts, which blocks a close until it
// is withdrawn.
export const othersApproved = (p) => (p.members || []).some((m) => m.approved && !(p.creator && same(m.address, p.creator.address)));
// A close's body: the creator's approval of the proposal with act CLOSE.
export const closeBody = (id, p) => approveBody(id, p, ACT.CLOSE);
// The proposal page's section for a rule change this computer's kept
// wallet proposed: Close while no other member has approved it (PROPOSAL_
// APPROVE at opVersion 3, act CLOSE, under the rule its approval meets and
// on its lane), else why it stays open. Exported for the rule-change pages.
export function closeSection(S, A, id, p) {
  if (!isRuleChange(p) || !p.takesApprovals || !p.creator || !mayChange(S)) return null;
  const kind = kindOf(p);
  const w = kind ? API.walletOf(walletMemory(S), p.creator.address) : null;
  if (!w || !API.knownSigners(w).length) return null;
  const head = h("div.idsechead", h("h2.sechead", tr("Your proposal")));
  if (othersApproved(p)) {
    return h("section.section.idsec", head, h("div.card.idcard", h("p.statehead", icon("wallet", "g"), h("span", tr`Your wallet ${walletName(w)}`)),
      h("p.small", tr`Your wallet proposed this. Another member has approved it, so it can't be closed. It stays open until ${whenHere(sec(p.expiresMs))}, and until then your wallet can't propose another change to this shared wallet.`)));
  }
  return h("section.section.idsec", head, card(S, A, {
    key: `close:${lc(id)}:${lc(w.address)}`, w,
    op: APPROVE_OP, opVersion: 3, lane: kind.safety ? API.LANE.SAFETY : API.LANE.EVERYDAY, kind, body: closeBody(id, p), asLabel: tr("Close it as"),
    check: closeReading,
    lede: tr("Your wallet proposed this, and no other member has approved it, so you can close it. Closing cancels it, and your wallet can then propose again. Close it?"),
    label: tr("Close it"),
    cantWords: "This wallet's rules for closing it need keys this computer doesn't keep, so it can't close it here.",
    sentWords: "Closing it was sent. It closes once a block on the 6529 network has it.",
    sentLabel: tr("Closing it was sent."),
    done: () => false,
  }));
}

// ---------------------------------------------------------------- send and close with a wallet app
// The proposal page's section for a wallet app in the browser: the
// connected wallet sends a rule change whose rule is met (PROPOSAL_EXECUTE
// at opVersion 3), and closes one it proposed while no other member has
// approved it (PROPOSAL_APPROVE at opVersion 3, act CLOSE). Both go on line
// 0: a wallet without rules of its own keeps no line for safety. `o.connect`
// false: another section of the page connects the wallet and shows it
// (appSection). Exported for the rule-change pages.
export const APP_CONNECT = "Connect a wallet from a wallet app in your browser, such as MetaMask, to send this once its rule is met, or to close it if that wallet proposed it.";
export function appSteps(S, A, id, p, o = {}) {
  if (!isRuleChange(p) || !p.takesApprovals || !mayChange(S)) return null;
  return appSection(S, A, tr("With a wallet app in your browser"), APP_CONNECT, () => {
    const me = lc(appFlow(S).account);
    const steps = [sendApp(S, A, id, p), closeAppCard(S, A, id, p, me)].filter(Boolean);
    if (steps.length || o.connect === false) return steps;
    return h("p.small", tr("This wallet didn't propose this, so it can't close it. Once its rule is met, any wallet can send it."));
  }, o);
}
// The connected wallet's send, under the same checks as a kept wallet's
// (sendHeld). What sending does is said here when no kept wallet's section
// says it.
function sendApp(S, A, id, p) {
  if (p.execute !== "carriesOut" || !sendsRuleChanges(S)) return null;
  const acct = S.rv && S.rv.shared ? S.rv.shared[lc(p.account)] : undefined;
  const held = sendHeld(S, A, p, acct);
  if (held === undefined) return h("p.small.dim", tr("Checking the shared wallet…"));
  const alone = !keptWallets(S, (p.members || []).map((m) => m.address)).length;
  return [alone ? h("p.small", sendWords(S, p)) : null, alone ? sendWarn(S, p, acct) : null, appCard(S, A, {
    key: `send:${lc(id)}`, op: "PROPOSAL_EXECUTE", opVersion: 3, body: sendBody(id, p), asLabel: tr("Send it as"), held: () => held, check: effectStop,
    lede: tr("Send it now?"), label: tr("Send it"),
    sentWords: sentWords(S, p), sentLabel: tr("It was sent."), done: () => false,
  })];
}
// The connected wallet's close of a proposal it made: while no other member
// has approved it, else why it stays open.
function closeAppCard(S, A, id, p, me) {
  if (!p.creator || !same(p.creator.address, me)) return null;
  if (othersApproved(p)) return h("div.card.idcard.mt12", h("p.small", tr`This wallet proposed this. Another member has approved it, so it can't be closed. It stays open until ${whenHere(sec(p.expiresMs))}, and until then this wallet can't propose another change to this shared wallet.`));
  return appCard(S, A, {
    key: `close:${lc(id)}`, op: "PROPOSAL_APPROVE", opVersion: 3, body: closeBody(id, p), asLabel: tr("Close it as"), check: closeStop,
    lede: tr("This wallet proposed this, and no other member has approved it, so you can close it. Closing cancels it, and this wallet can then propose again. Close it?"),
    label: tr("Close it"),
    sentWords: "Closing it was sent. It closes once a block on the 6529 network has it.", sentLabel: tr("Closing it was sent."), done: () => false,
  });
}
