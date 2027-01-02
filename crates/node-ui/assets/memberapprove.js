import { tr } from "./language.js";
// Rule version 15's member approvals (P61 N3.9, as amended): a member of
// a shared wallet approves one of its
// proposals with its own signature, PROPOSAL_APPROVE at opVersion 3, under
// its own wallet's rules, and can withdraw that approval. The approval
// carries the proposal's terms and its whole action, which this page takes
// from the proposal's read and checks against the proposal's actionHash
// before anything is drafted; the chain checks them against the record.
//
// Here a 6529 wallet this computer keeps (the Wallet tab's) approves with
// this computer's passkey, or MetaMask where that is the wallet's everyday
// signer, and the recovery code, the fewest of them its own rules need
// for the kind of proposal (P61 N3.9, as amended): a payment by its rule
// for money, on its everyday lane; a stop of a waiting change, or a
// recovery, of the shared wallet by its rule for a stop or a recovery, on
// a safety lane (8 to 15), where the recovery code alone meets it when the
// wallet's rules let it, so a stolen phone can't keep a member from
// stopping a recovery. New rules for the shared wallet go by its rule for
// changing its own rules, on the same nonces as a payment. The wallet pays
// the fee from its own balance, at
// principal zero; a stop's or a recovery's approval is outside the
// wallet's daily fee allowance (P61 1.29's safety transactions). Nothing is
// drafted until the holder presses, and the draft is checked whole against
// the page's own template (wallet-api.js) before any key signs.

import { h, icon, btn, postJson } from "./lib.js";
import { displayHandle, APPROVE3, ACT, structHashOf, feeAmount } from "./chain.js";
import * as API from "./wallet-api.js";
import * as R from "./wallet-rules.js";
import * as PK from "./passkey.js";
import * as W from "./wallet-words.js";
import { walletMemory, everydaySigner, draftFor } from "./wallet.js";

const lc = (x) => String(x || "").toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const short = (a) => `${String(a).slice(0, 6)}…${String(a).slice(-4)}`.toLowerCase();
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const digits = (x) => /^\d+$/.test(String(x));
const ZERO32 = "0x" + "0".repeat(64);
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const int = (x) => (x !== null && x !== undefined && String(x).trim() !== "" && Number.isInteger(Number(x)) ? Number(x) : NaN);

// Whether the proposal takes member approvals: a schemaVersion 2 record
// whose node gives the member approval's opVersion as 3.
export const takesMemberApprovals = (p) => !!p && Number(p.schemaVersion) === 2 && !!p.approve && Number(p.approve.memberApprovalOpVersion) === 3;
// The kinds a member approves here, by the proposal's pair: the approval's
// type, the class of the member wallet's rules it must meet (the design
// note's 4.2: a stop is the wallet's STOP rule, or POLICY when it has
// none), whether it is a safety approval, what it is in words, and its
// action as the approval carries it, from the read (null when a field
// isn't one).
const KINDS = [
  { spec: APPROVE3.payment, cls: () => R.MONEY, safety: false, words: "paying",
    action: (a) => {
      const x = { assetId: lc(a.assetId), amount: String(a.amount), recipientKind: int(a.recipientKind), recipient: lc(a.recipient), memo: lc(a.memo || ZERO32) };
      return HEX32.test(x.assetId) && digits(x.amount) && HEX32.test(x.recipient) && HEX32.test(x.memo) && Number.isInteger(x.recipientKind) ? x : null;
    } },
  { spec: APPROVE3.stopChange, cls: (pol) => (R.runOf(pol, R.STOP).length ? R.STOP : R.POLICY), safety: true, words: "a stop",
    // a proposal's stop is of a waiting change (kind 1) or a waiting
    // recovery (kind 2), with a zero proposalId: the only ones a proposal
    // takes (chain-tx proposal_actions.rs Action::check)
    action: (a) => {
      const x = { kind: int(a.kind), proposalId: lc(a.proposalId) };
      return (x.kind === 1 || x.kind === 2) && x.proposalId === ZERO32 ? x : null;
    } },
  { spec: APPROVE3.recovery, cls: () => R.RECOVERY, safety: true, words: "a recovery", action: (a) => bodyRules(a.body) },
  // new rules for the shared wallet: its rule for POLICY, on its everyday
  // line (P61 rule version 15's class table: POLICY, not a safety approval)
  { spec: APPROVE3.policySet, cls: () => R.POLICY, safety: false, words: "changing rules", action: (a) => bodyRules(a.body) },
];
// A recovery's or a rule change's rules, as the approval carries them
// (the read's `body`): null when a field isn't one.
function bodyRules(b) {
  if (!b || !Array.isArray(b.members) || !Array.isArray(b.nodes)) return null;
  const x = { version: int(b.version), members: b.members.map((m) => ({ kind: int(m.kind), id: lc(m.id) })), nodes: b.nodes.map((n) => ({ class: int(n.class), op: int(n.op), inputs: Array.isArray(n.inputs) ? n.inputs.map(int) : [NaN], arg: lc(n.arg) })) };
  const ok = Number.isInteger(x.version) && x.members.every((m) => Number.isInteger(m.kind) && HEX32.test(m.id)) && x.nodes.every((n) => Number.isInteger(n.class) && Number.isInteger(n.op) && n.inputs.every(Number.isInteger) && /^0x([0-9a-f]{2})*$/.test(n.arg));
  return ok ? x : null;
}
// The node's time, as the other pages read it (send.js nodeNow), never this
// computer's clock.
const nodeMs = (S) => Math.round((S && typeof S.now === "function" ? S.now() : Date.now() / 1000) * 1000);
// Whether a stop's change waits: the shared wallet's waiting change, as its
// read gives it, is of the kind the stop stops (a recovery for kind 2, a
// weakening for kind 1) and isn't due by the node's time. true, false, or
// undefined while the shared wallet isn't read.
export function stopWaits(S, p) {
  const acct = S && S.rv && S.rv.shared ? S.rv.shared[lc(p && p.account)] : undefined;
  if (!acct) return undefined;
  const w = acct.pending;
  const kind = Number(p.action && p.action.kind);
  return !!w && w.kind === (kind === 2 ? "recovery" : kind === 1 ? "weakening" : "") && digits(w.appliesAtMs) && R.waitsAt(w, nodeMs(S));
}
// Whether approving `p` is a safety approval, outside the wallet's daily
// fee allowance (P61 1.29; N3.9 as amended): a recovery's always, a stop's
// only while what it stops waits (1.29's "A cancel with nothing to cancel"
// gets no exemption). An approval again of one that no longer counts is
// one too; a withdrawal never is.
export const feeExempt = (S, p) => {
  const k = kindOf(p);
  if (!k || !k.safety) return false;
  return k.spec === APPROVE3.stopChange ? stopWaits(S, p) === true : true;
};

// The kind of `p`, by its pair; null for a pair not approved here.
export const kindOf = (p) => (p && p.pair ? KINDS.find((k) => k.spec.pair[0] === Number(p.pair.opType) && k.spec.pair[1] === Number(p.pair.opVersion)) || null : null);

// The approval's body for `act`, from the proposal's read: its ID, the
// shared wallet, the pair, the action as the record holds it and when
// approvals close. null when the read doesn't hold together: a pair not
// approved here, a field that isn't one, the node's approval terms naming
// other ones, or an action whose hashStruct isn't the record's actionHash.
export function approveBody(id, p, act) {
  const k = kindOf(p);
  if (!k || !p.action || !HEX32.test(String(id)) || !HEX32.test(String(p.account)) || !digits(p.expiresMs)) return null;
  const action = k.action(p.action);
  if (!action) return null;
  const ap = p.approve || {};
  if (!same(String(ap.proposalId), String(id)) || !same(String(ap.account), String(p.account)) || String(ap.expiresAt) !== String(p.expiresMs) || Number(ap.opType) !== Number(p.pair.opType) || Number(ap.opVersion) !== Number(p.pair.opVersion) || !same(String(ap.actionHash), String(p.actionHash))) return null;
  if (!same(structHashOf(k.spec.action, action, k.spec.structs), String(p.actionHash))) return null;
  return { proposalId: lc(id), account: lc(p.account), opType: Number(p.pair.opType), opVersion: Number(p.pair.opVersion), action, expiresAt: String(p.expiresMs), act };
}

// The wallets this computer keeps (the Wallet tab's own record) that are
// members of the shared wallet's rules the proposal is read under: [{ m
// (the member's row), w (the kept wallet) }].
export function keptMembers(S, p) {
  const mem = walletMemory(S);
  return (p.members || []).map((m) => ({ m, w: API.walletOf(mem, m.address) })).filter((x) => x.w && API.knownSigners(x.w).length > 0);
}

// The signers this computer approves `kind` with, by the wallet's rule for
// it: the fewest of its everyday signer (this computer's passkey, or
// MetaMask) and its recovery code that meet the rule, as the chain's
// minimal-set rule takes them. A payment asks the everyday signer first; a
// stop or a recovery the recovery code alone first. { P (the everyday
// signer, or null), passkey, code, codeAddress } or { no: words }.
export function signersFor(pol, mem, kind = KINDS[0]) {
  if (!pol || !Array.isArray(pol.members) || !Array.isArray(pol.nodes)) return { no: "This validator didn't say what this wallet's rules are, so it can't approve here." };
  const at = (a) => (a ? pol.members.findIndex((m) => !R.isHelper(m.kind) && same(R.wordAddress(m.id), a)) : -1);
  const P = everydaySigner(mem);
  const pi = P ? at(P.keyAddress) : -1;
  let roles;
  try { roles = R.rolesOf(pol); } catch (_) { roles = { backup: [] }; }
  const b = roles.backup[0] || null;
  const bi = b ? b.index : -1;
  const cls = kind.cls(pol);
  for (const set of kind.safety ? [[bi], [pi], [pi, bi]] : [[pi], [pi, bi], [bi]]) {
    if (set.some((i) => i < 0)) continue;
    if (R.meets(pol, cls, new Set(set))) return { P: set.includes(pi) ? P : null, passkey: set.includes(pi), code: set.includes(bi), codeAddress: b ? lc(b.address) : null };
  }
  return { no: `This wallet's rules for ${kind.words} need keys this computer doesn't keep, so it can't approve here. Approve on the computer that keeps them.` };
}

// What the approval needs, in words.
const needWords = (plan, d) => (plan.passkey && plan.code ? tr`${d.Dev} and your recovery code are needed.` : plan.code ? tr("Your recovery code is needed.") : tr`${d.Dev} is needed.`);

// Another member already counting with a key this approval would sign
// with (the read's `keys`, which a member's approval holds while it
// counts): the chain refuses it (0x2217 KEY_IN_USE), so it says whose.
// null when none does, or the read doesn't say.
export function heldWords(p, me, plan, nameOf = () => null) {
  const mine = [plan.passkey && plan.P ? [lc(plan.P.keyAddress), "this key"] : null, plan.code && plan.codeAddress ? [plan.codeAddress, "this backup key"] : null].filter(Boolean);
  for (const m of p.members || []) {
    if (same(m.address, me) || !m.approved || m.counts === false || !Array.isArray(m.keys)) continue;
    const hit = mine.find(([k]) => m.keys.some((x) => same(String(x), k)));
    if (hit) {
      const who = nameOf(m.address) || short(m.address);
      return `${who}'s approval already used ${hit[1]}. Approve with your other keys, or ask ${who} to withdraw their approval.`;
    }
  }
  return null;
}

// ---------------------------------------------------------------- the reads
// A kept wallet's rules as the chain holds them at the head: its policy,
// null with none, "?" when the validator didn't say; undefined while
// asked. Asked again after a minute.
const RULES_MS = 60_000;
export function rulesOf(S, A, a) {
  const all = st(S).rules;
  const k = lc(a);
  const x = all[k];
  if (!x || (!x.asking && Date.now() - x.at > RULES_MS)) {
    all[k] = { v: x ? x.v : undefined, at: x ? x.at : 0, asking: true };
    const set = (v) => { all[k] = { v, at: Date.now(), asking: false }; A.rerender(); };
    // only the route's own "no rules" answer says none (rules.js
    // signsWithPasskey): any other answer didn't say
    (async () => {
      const r = await fetch(`${API.ID_API}/wallets/${k}?at=head`, { credentials: "same-origin", cache: "no-store" });
      let body = null;
      try { body = await r.json(); } catch (_) { body = null; }
      if (r.ok) return body && body.data && body.data.policy && Array.isArray(body.data.policy.members) && body.data.policy.members.length ? body.data.policy : null;
      return r.status === 404 && body && body.error && body.error.code === "no_rules" ? null : "?";
    })().then(set, () => set("?"));
  }
  return all[k].v;
}

// ---------------------------------------------------------------- the flow
function st(S) { if (!S.ma) S.ma = { rules: {}, flows: {}, fees: {} }; return S.ma; }
const flowOf = (S, id, a) => { const f = st(S).flows; const k = `${lc(id)}:${lc(a)}`; return f[k] || (f[k] = { phase: "idle", msg: null }); };
const busy = (F) => F.phase !== "idle";
const DESCRIBE = `${API.ID_API}/describe`;
// The node's reading of the drafted approval (POST /describe, effect
// `proposal_approve3`): the handler's refusals it can read, and the
// signer's standing. The stop in words, or null when it would go through.
export function readingStop(e, act) {
  if (!e || e.kind !== "proposal_approve3") return tr("This validator couldn't read the approval, so nothing was signed.");
  const f = e.fails;
  if (f) {
    const code = lc(f.code || String(f.name || ""));
    if (code === "0x2208" || f.name === "PROPOSAL_CLOSED") return tr("It takes no approvals now, so nothing was signed.");
    if (code === "0x2215" || f.name === "APPROVAL_FORM") return tr("It was proposed in the chain's older form, which takes no approval of this kind, so nothing was signed.");
    if (code === "0x1002" || f.name === "NOT_FOUND") return tr("This validator has no such proposal, so nothing was signed.");
    if (code === "0x220c" || f.name === "PROPOSAL_APPROVAL_INVALID") return tr("The proposal's terms on the chain aren't the ones this page read, or this wallet can't approve it, so nothing was signed. Check the proposal again.");
    return tr("The chain would refuse this approval, so nothing was signed.");
  }
  if (act === ACT.WITHDRAW && !e.approved) return tr("This validator reads no approval of this wallet to withdraw, so nothing was signed.");
  if (act === ACT.APPROVE && e.member === null) return tr("This validator doesn't read this wallet as a member of the shared wallet's rules, so nothing was signed.");
  return null;
}
const KEY_IN_USE = "0x2217";
// A refusal in words: the chain's own for the key another member holds,
// for terms that aren't the record's, and for a proposal that takes no
// approvals; else the Wallet tab's.
function refusalOf(e, d, rows) {
  const msg = String((e && e.data && e.data.error && e.data.error.message) || (e && e.message) || "");
  const code = (/^(0x[0-9a-fA-F]{4})/.exec(msg) || [])[1];
  if (code && lc(code) === KEY_IN_USE) {
    const row = API.refusedRow(msg, rows);
    const what = row && row.keyType === 5 ? "this backup key" : "this key";
    return tr`Another member's approval already used ${what}. Approve with your other keys, or ask that member to withdraw their approval.`;
  }
  if (code && lc(code) === "0x220c") return tr("The proposal's terms on the chain aren't the ones this page read, so nothing was approved. Check the proposal again.");
  if (code && lc(code) === "0x2208") return tr("It takes no approvals now, so nothing was approved.");
  if (code && lc(code) === "0x0205") return tr("This wallet's rules don't take these keys for this approval, so nothing was approved.");
  return API.refusalWords(e, d.dev);
}
// The draft request of kept wallet `w`'s approval: its kind's type, at
// principal zero, a stop's or a recovery's on a safety lane so a thief with
// the phone can't take its number (P61 1.29's safety lanes), the plan's
// signers. `code`: the recovery code's signer, or before it is typed a
// stand-in of its kind and address, which drafts the same size.
function requestOf(w, kind, plan, code, body) {
  const signer = plan.passkey ? plan.P : code;
  const cos = plan.passkey && plan.code ? [code] : [];
  return { signer, cos, req: API.draftRequest({ op: kind.spec.op, opVersion: kind.spec.version, wallet: w.address, principal: null, signer, cosigners: cos, lane: kind.safety ? API.LANE.SAFETY : API.LANE.EVERYDAY, body }) };
}
// How long a fee limit stands before it is asked again.
export const FEE_MS = 60_000;
// The most this approval can cost, as this validator drafts it now: a
// draft of it, checked whole (wallet-api.js draft), in the background,
// before anything is signed; the press is held to it (`mostFee`). The
// figure stands a minute, then is asked again, the one before shown until
// the answer. { state: "wait" | "ok" | "fail", maxFee }.
function feeOf(S, A, w, kind, plan, body) {
  const all = st(S).fees;
  const stand = plan.code ? { keyType: 5, keyAddress: plan.codeAddress } : null;
  let req;
  try { req = requestOf(w, kind, plan, stand, body).req; } catch (_) { return { state: "fail" }; }
  const key = JSON.stringify(req);
  const q = all[key];
  if (!q || (q.state !== "wait" && !q.asking && Date.now() - q.at > FEE_MS)) {
    all[key] = q && q.state === "ok" ? { ...q, asking: true } : { state: "wait" };
    const set = (v) => { all[key] = { ...v, at: Date.now() }; A.rerender(); };
    draftFor(S, req).then((d) => set({ state: "ok", maxFee: API.maxFeeOf(d).toString() }), () => set({ state: "fail" }));
  }
  return all[key];
}
// Forgets the fee limits shown, so the card asks again.
const feesAgain = (S) => { st(S).fees = {}; };
const FEE_UP = "its fee limit is higher than this page showed";

// Approves (ACT.APPROVE) or withdraws (ACT.WITHDRAW) for kept wallet `w`:
// drafted, held to the fee limit the card showed (`shown`), checked,
// signed by the plan's signers, sent. The code typed is read once and
// forgotten. Once sent, the card holds (F.sent) until the read shows it.
async function sign(S, A, id, p, w, act, codeText, nameOf, shown) {
  const F = flowOf(S, id, w.address);
  if (busy(F) || F.sent) return;
  const mem = API.walletOf(walletMemory(S), w.address) || w;
  const d = W.devOf(mem);
  const stop = (words, detail = null) => { F.phase = "idle"; F.msg = [true, words, detail]; A.rerender(); };
  const kind = kindOf(p);
  const body = approveBody(id, p, act);
  if (!kind || !body) return stop("This validator's reading of the proposal doesn't hold together, so nothing was signed.");
  const pol = rulesOf(S, A, w.address);
  if (!pol || pol === "?") return stop("This validator didn't say what this wallet's rules are, so nothing was signed. Try again in a moment.");
  const plan = signersFor(pol, mem, kind);
  if (plan.no) return stop(plan.no);
  const held = act === ACT.APPROVE ? heldWords(p, w.address, plan, nameOf) : null;
  if (held) return stop(held);
  if (!digits(shown)) return stop("This page hasn't shown the fee yet, so nothing was signed. Try again in a moment.");
  let code = null;
  if (plan.code) {
    try { code = API.codeSigner(PK.parseRecoveryCode(codeText)); } catch (_) { return stop(W.SIGNUP.typedWrong); }
    if (!same(code.keyAddress, plan.codeAddress)) { code.code.forget(); return stop("That recovery code isn't this wallet's, so nothing was signed."); }
  }
  const { signer, cos, req } = requestOf(w, kind, plan, code, body);
  const rows = [signer, ...[...cos].sort((x, y) => (lc(x.keyAddress) < lc(y.keyAddress) ? -1 : 1))].map((s) => ({ keyType: s.keyType, signer: lc(s.keyAddress) }));
  Object.assign(F, { phase: "drafting", msg: null });
  A.rerender();
  try {
    const dr = await draftFor(S, req, { mostFee: shown });
    // the node's reading before any key signs: a proposal that closed,
    // terms the record doesn't hold, a withdrawal of nothing
    let reading;
    try { reading = await postJson(DESCRIBE, { unsigned: dr.unsigned, signatures: [], entry0Key: lc(signer.keyAddress) }); } catch (_) { reading = null; }
    const no = readingStop(reading && reading.data && reading.data.effect, act);
    if (no) { if (code) code.code.forget(); return stop(no); }
    F.phase = "signing";
    A.rerender();
    const [sigs] = await API.approveDrafts([dr], [{ signer, cosigners: cos }]);
    if (code) code.code.forget();
    F.phase = "sending";
    A.rerender();
    const [out] = await API.submitAll([dr], [sigs]);
    if (!out.ok && !out.lost) throw out.error;
    // sent, or lost on the way and maybe sent: held until the read shows it
    // or the transaction's time runs out, so a second press can't draft
    // another
    F.sent = { act, until: Number(dr.typedData.message.header.expiresAt) };
    F.phase = "idle";
    F.msg = [false, act === ACT.APPROVE ? "Your approval was sent. It counts once a block on the 6529 network has it." : "Withdrawing your approval was sent. It's withdrawn once a block on the 6529 network has it.", null];
    A.rerender();
  } catch (e) {
    if (code) code.code.forget();
    // the fee went up past the one shown: asked again, and nothing signed
    if (e && Array.isArray(e.problems) && e.problems.includes(FEE_UP)) { feesAgain(S); return stop("Fees went up since this page showed the fee, so nothing was signed. Check the new fee, then try again."); }
    stop(e && e.kind === "cancelled" ? W.SIGNUP.cancelledApprove : refusalOf(e, d, rows), API.refusalDetail(e));
  }
}
// Whether the read shows what was sent: the approval counting, or none.
const shows = (m, act) => (act === ACT.APPROVE ? !!m.approved && m.counts !== false : !m.approved);

// ---------------------------------------------------------------- the page
// The proposal page's section for this computer's kept wallets that are
// members: for each, Approve, or Approve again when its approval no longer
// counts, and Withdraw once it approved. `what`: the proposal in words,
// from its signed fields ("paying 25 $fake6529 to 0x… from shared wallet
// 0x5e5e…", "stopping the waiting recovery of shared wallet 0x5e5e…");
// `nameOf(address)`: a member's name, or null.
export function memberSection(S, A, id, p, what, nameOf = () => null) {
  if (!takesMemberApprovals(p) || !kindOf(p) || !p.takesApprovals) return null;
  const kept = keptMembers(S, p);
  if (!kept.length) return null;
  return h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Approve with your 6529 wallet"))),
    kept.map(({ m, w }) => card(S, A, id, p, m, w, what, nameOf)));
}
// A safety approval (feeExempt): outside the wallet's daily fee allowance.
export const SAFETY_FEE = "It doesn't use your wallet's daily fee allowance, so you can approve it even when that is used up.";
function card(S, A, id, p, m, w, what, nameOf) {
  const F = flowOf(S, id, w.address);
  const mem = API.walletOf(walletMemory(S), w.address) || w;
  const d = W.devOf(mem);
  const name = w.handle ? `@${displayHandle(w.handle)}` : short(w.address);
  const pol = rulesOf(S, A, w.address);
  const head = h("p.statehead", icon("wallet", "g"), h("span", tr`Your wallet ${name}`));
  // sent: held until the read shows it, or its time runs out; released
  // before the note is drawn, so it shows on this draw
  if (F.sent && shows(m, F.sent.act)) F.sent = null;
  else if (F.sent && nodeMs(S) > F.sent.until) {
    F.msg = [true, tr`${F.sent.act === ACT.APPROVE ? "Your approval was sent." : "Withdrawing your approval was sent."} This page didn't see it recorded before its time ran out.`, null];
    F.sent = null;
  }
  const msg = F.msg ? h(F.msg[0] ? "div.fnote.bad.mt12" : "div.fnote.ok.mt12", icon(F.msg[0] ? "alert" : "checkc", "g"), h("span", F.msg[1])) : null;
  if (busy(F)) {
    const words = F.phase === "signing" ? (d.metamask ? "Waiting for MetaMask…" : tr("Waiting for your approval on this computer…")) : F.phase === "drafting" ? tr("Getting it ready…") : tr("Sending…");
    return h("div.card.idcard.mt12", head, h("div.card.tight.row.waitcard.mt8", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words))));
  }
  if (pol === undefined) return h("div.card.idcard.mt12", head, h("p.small.dim", tr("Checking this wallet's rules…")));
  if (pol === "?") return h("div.card.idcard.mt12", head, h("p.small.dim", tr("This validator didn't say what this wallet's rules are, so Approve stays off. It asks again in a minute.")));
  const kind = kindOf(p);
  // a wallet with no rules of its own approves with its own key in the
  // section below (proposals.js): a payment, a stop, a recovery or a
  // change of rules
  if (pol === null) return h("div.card.idcard.mt12", head, h("p.small.dim", tr("This wallet has no rules of its own, so it approves with its own key in the section below, connected from a wallet app in your browser.")));
  if (F.sent) return h("div.card.idcard.mt12", head, msg, h("p.small.dim", tr("This shows the change once a block has it.")));
  const plan = signersFor(pol, mem, kind);
  if (plan.no) return h("div.card.idcard.mt12", head, h("p.small", plan.no), msg);
  const box = plan.code ? h("input.input.wlcodein", { type: "text", autocomplete: "off", spellcheck: "false", "aria-label": tr("Your recovery code") }) : null;
  const codeText = () => (box ? box.value : "");
  // another member holds a key it would sign with: no approval is offered,
  // and for a wallet that hasn't approved nothing is drafted
  const held = m.approved && m.counts !== false ? null : heldWords(p, w.address, plan, nameOf);
  // the fee limit, drafted before anything is signed, for the card's own
  // step: an approval, or a withdrawal (the same size)
  const act0 = m.approved && m.counts !== false ? ACT.WITHDRAW : ACT.APPROVE;
  const body0 = held && !m.approved ? null : approveBody(id, p, act0);
  if (!body0 && !(held && !m.approved)) return h("div.card.idcard.mt12", head, h("p.small", tr("This validator's reading of the proposal doesn't hold together, so nothing is offered to sign.")), msg);
  const q = held && !m.approved ? { state: "held" } : feeOf(S, A, w, kind, plan, body0);
  const shown = q.state === "ok" ? q.maxFee : null;
  const fee = q.state === "held" ? null : h("p.cap.m0", shown ? tr`Fee: up to ${feeAmount(shown, true)} ${curOf(S)}, from this wallet's own balance.` : q.state === "fail" ? tr("This validator couldn't work out the fee, so nothing is offered to sign. It asks again in a minute.") : tr("Fee: working it out…"));
  const safe = feeExempt(S, p) ? h("p.cap.m0", SAFETY_FEE) : null;
  const go = (act) => () => sign(S, A, id, p, w, act, codeText(), nameOf, shown);
  const withdraw = shown ? btn(tr("Withdraw your approval"), { cls: "btn-ghost", on: go(ACT.WITHDRAW) }) : null;
  const ask = plan.code ? [h("p.small.mt8", tr("Type your recovery code.")), box] : [];
  if (m.approved && m.counts !== false) {
    return h("div.card.idcard.mt12", head, h("p.small", tr("This wallet's approval counts.")), msg,
      h("p.small.dim", tr`Withdrawing takes it back. ${needWords(plan, d)}`), ...ask, fee, h("div.btns.mt12", withdraw));
  }
  if (m.approved) {
    return h("div.card.idcard.mt12", head, h("p.small", tr("Your approval no longer counts: your wallet's rules changed after you approved. Approve again?")), msg,
      held ? h("div.fnote.bad.mt12", icon("alert", "g"), h("span", held)) : h("p.small.dim", needWords(plan, d)), ...ask, fee, safe,
      h("div.btns.mt12", held || !shown ? null : btn(tr("Approve again"), { on: go(ACT.APPROVE) }), withdraw));
  }
  return h("div.card.idcard.mt12", head, h("p.small", tr`Approve ${what}? ${needWords(plan, d)}`), msg,
    held ? h("div.fnote.bad.mt12", icon("alert", "g"), h("span", held)) : null, ...(held ? [] : ask), fee, safe,
    held || !shown ? null : h("div.btns.mt12", btn(tr("Approve"), { on: go(ACT.APPROVE) })));
}
