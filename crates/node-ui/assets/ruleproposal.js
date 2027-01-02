import { tr } from "./language.js";
// New signing rules by proposal (rule version 15; P61 "Shared account rule
// changes by proposal, and member approvals"). A member of a shared wallet
// proposes new rules: PROPOSAL_CREATE at opVersion 2 with the POLICY_SET
// pair (ProposalCreate2PolicySet). The members then approve it one at a
// time, each when they can, under the shared wallet's rule for changing
// its rules, and once that rule is met anyone sends the change. So a
// shared wallet whose members can't all sign at once can still change its
// rules.
//
// The form is the change-rules screen's own (rules.js sharedRulesScreen):
// the same members and rules, a choice of how the members approve, and
// for a proposal how long approvals stay open. The connected wallet signs
// it as the active identity it is in, as a payment's proposal is, or with
// none at principal zero, paying the fee from its own balance; the chain
// takes either from a member of the shared wallet's rules. An identity
// whose rules need more than the wallet's signature can't propose this
// way, since no one can add a signature to a proposal afterwards, nor
// can a wallet its rule for this leaves out: the screen says so and
// nothing is signed. Before
// anything is drafted, the new rules pass the chain's limits for a
// shared wallet's rules (1.9, as PROPOSAL_CREATE's step 6 reads them:
// 0x010D naming field 5), can be met in one transaction
// (fit.js), and the proposal and a member's approval of it each fit one
// transaction. The draft then goes through the screen's whole check
// (rules.js signFirst) like every other change.
//
// Its page (proposals.js) shows the new rules from the body the proposal
// signs, never the node's reading of them, who approved and whether each
// approval still counts. A member approves it from a 6529 wallet this
// computer keeps (memberapprove.js), by that wallet's rule for POLICY.

import { h, icon, whenHere } from "./lib.js";
import { displayHandle, POLICY_SET_PAIR, createVersion } from "./chain.js";
import { figures, HEADER_BYTES, ENTRY_BYTES } from "./fit.js";
import { ID_API, lc, same, short, listWords, newRules, aloneWords } from "./cosign.js";
import { nodeNow } from "./send.js";

const DAY_MS = 86_400_000;
const HEAD = "?at=head";
const sec = (ms) => Math.floor(Number(ms) / 1000);
const opsOf = (S) => (S && S.idv && S.idv.ops) || {};

// ---------------------------------------------------------------- when it runs
// Whether the chain takes new rules by proposal: GET ops lists
// PROPOSAL_CREATE at opVersion 2 with the POLICY_SET pair among its cases.
export function ruleChangesRun(ops) {
  if (createVersion(ops) !== 2) return false;
  const row = ops.ops.find((o) => o && o.name === "PROPOSAL_CREATE" && Number(o.opVersion) === 2);
  const cases = row && row.variant && Array.isArray(row.variant.cases) ? row.variant.cases : [];
  return cases.some((c) => c && Number(c.opType) === POLICY_SET_PAIR[0] && Number(c.opVersion) === POLICY_SET_PAIR[1]);
}

// ---------------------------------------------------------------- the chain's limits
// A shared wallet's rules as the chain takes them (1.9's limits for
// version 1: chain-tx shared.rs Policy::check), and as this app builds
// them: MEMBER, ALL, ANY and AT_LEAST, and in the spending rule one wait
// (DELAY) of at most 336 hours. The page refuses anything else, so the
// members are never asked to approve rules the chain would refuse.
export const LIMITS = Object.freeze({ members: 16, bytes: 2_000, steps: 32, depth: 4, waitHours: 336 });
const MEMBER = 1, ALL = 2, ANY = 3, AT_LEAST = 4, DELAY = 6;
const MONEY = 1, POLICY = 2, RECOVERY = 3;
const ARG_BYTES = { [MEMBER]: 1, [ALL]: 0, [ANY]: 0, [AT_LEAST]: 1, [DELAY]: 4 };
const HEX = /^0x(?:[0-9a-f]{2})*$/;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const ADDRESS_WORD = /^0x0{24}[0-9a-f]{40}$/;
// The rules' CE bytes (P28): the version, the members (a count, then a kind
// and an ID each) and the steps (a count, then each one's class, op,
// inputs and argument, the lists with a uint32 length).
export function policyBytes(b) {
  const node = (n) => 1 + 1 + 4 + n.inputs.length + 4 + (lc(n.arg).length - 2) / 2;
  return 1 + 4 + b.members.length * 33 + 4 + b.nodes.reduce((s, n) => s + node(n), 0);
}
// The first limit the rules `b` pass, in words; null when the chain takes
// them.
export function limitFault(b) {
  if (!b || Number(b.version) !== 1 || !Array.isArray(b.members) || !Array.isArray(b.nodes)) return "they aren't written as a shared wallet's rules";
  const n = b.members.length;
  if (n < 1 || n > LIMITS.members) return tr`a shared wallet has 1 to ${LIMITS.members} members`;
  const ids = b.members.map((m) => lc(m && m.id));
  if (b.members.some((m, i) => Number(m.kind) !== 1 || !ADDRESS_WORD.test(ids[i]) || /^0x0+$/.test(ids[i]))) return "each member has to be a wallet address";
  if (ids.some((x, i) => ids.indexOf(x) !== i)) return "a wallet appears twice";
  if (b.nodes.some((x) => !x || !Array.isArray(x.inputs) || typeof x.arg !== "string")) return "a rule has a step this app doesn't set";
  // each class's steps together, in class order
  const runs = [];
  for (const x of b.nodes) {
    const c = Number(x.class);
    if (!runs.length || runs[runs.length - 1].c !== c) runs.push({ c, steps: [] });
    runs[runs.length - 1].steps.push(x);
  }
  const classes = runs.map((r) => r.c);
  if (classes.some((c, i) => ![MONEY, POLICY, RECOVERY].includes(c) || (i > 0 && classes[i - 1] >= c)) || !classes.includes(MONEY) || !classes.includes(POLICY)) return "they need a spending rule and a rule for changing them, and at most one recovery rule";
  for (const r of runs) {
    const why = ruleFault(r.steps, r.c, n);
    if (why) return why;
  }
  if (policyBytes(b) > LIMITS.bytes) return "they are too long for it to hold";
  return null;
}
// One rule's steps: each one's inputs come before it, leaves have none,
// every step leads to the last, at most LIMITS.steps of them and
// LIMITS.depth deep, no member twice, at most one wait and only in the
// spending rule, and never met with no approval at all.
function ruleFault(steps, cls, n) {
  if (steps.length > LIMITS.steps) return tr`a rule has more than ${LIMITS.steps} steps`;
  const depth = [], holds = [];
  const named = new Set();
  let waits = 0;
  for (const [i, x] of steps.entries()) {
    const op = Number(x.op), arg = lc(x.arg);
    const ins = x.inputs.map(Number);
    if (!Object.prototype.hasOwnProperty.call(ARG_BYTES, op) || !HEX.test(arg) || (arg.length - 2) / 2 !== ARG_BYTES[op]) return "a rule has a step this app doesn't set";
    if (op === DELAY && cls !== MONEY) return "only the spending rule can wait";
    if (ins.some((j) => !Number.isInteger(j) || j < 0 || j >= i) || new Set(ins).size !== ins.length) return "a rule's steps are out of order";
    if ((op === MEMBER || op === DELAY) !== (ins.length === 0)) return "a rule's steps are out of order";
    const v = arg.length > 2 ? parseInt(arg.slice(2), 16) : 0;
    if (op === MEMBER && (v >= n || named.has(v))) return v >= n ? "a rule names a member the rules don't have" : "a rule names a member twice";
    if (op === MEMBER) named.add(v);
    if (op === AT_LEAST && (v < 1 || v > ins.length)) return "a rule asks for more approvals than it has members";
    if (op === DELAY && (++waits > 1 || v > LIMITS.waitHours)) return waits > 1 ? "a rule has more than one wait" : tr`a wait is longer than ${LIMITS.waitHours / 24} days`;
    depth[i] = 1 + Math.max(0, ...ins.map((j) => depth[j]));
    // with no approval: a member never, a wait always (its time passes)
    const kids = ins.map((j) => holds[j]);
    holds[i] = op === MEMBER ? false : op === DELAY ? true : op === ALL ? kids.every(Boolean) : op === ANY ? kids.some(Boolean) : kids.filter(Boolean).length >= v;
  }
  const root = steps.length - 1;
  if (depth[root] > LIMITS.depth) return "a rule has too many groups inside groups";
  const reached = new Set();
  const queue = [root];
  while (queue.length) {
    const i = queue.pop();
    if (reached.has(i)) continue;
    reached.add(i);
    queue.push(...steps[i].inputs.map(Number));
  }
  if (reached.size !== steps.length) return "a rule has a part that counts for nothing";
  if (holds[root]) return "a rule needs no approval at all";
  return null;
}
export const limitWords = (fault) => tr`The chain doesn't take these rules: ${fault}.`;

// ---------------------------------------------------------------- one transaction
// The most bytes the proposal and a member's approval of it take: the
// unsigned transaction (the schema and its version, the network, the
// header, the operation and its version; fit.js unsignedBytes), its body,
// the signature count, and its signatures. A proposal carries one wallet
// signature; a member's approval at most a passkey's and a recovery
// code's (memberapprove.js signs with those two at most).
const FRAME = 2 + 2 + 32 + HEADER_BYTES + 2 + 2;
export const createBytes = (b) => FRAME + 32 + 8 + 2 + 2 + policyBytes(b) + 4 + 4 + ENTRY_BYTES[1];
export const approveBytes = (b) => FRAME + 32 + 32 + 2 + 2 + policyBytes(b) + 8 + 1 + 4 + ENTRY_BYTES[6] + ENTRY_BYTES[5];
// The words when either is larger than one transaction carries (the
// stricter of this app's figure and the node's, fit.js figures); null
// when both fit.
export function sizeWords(b, node) {
  const most = figures(node).maxTxBytes;
  if (createBytes(b) > most) return tr("These rules are too large to propose in one transaction.");
  if (approveBytes(b) > most) return tr("These rules are too large for a member to approve in one transaction.");
  return null;
}

// ---------------------------------------------------------------- the proposal
// The proposal's body (ProposalCreate2PolicySetBody): the shared wallet,
// when approvals close, the pair, the new rules, and no creators (the
// chain takes creatorIndices only empty for a shared wallet).
export const createBody = (account, expiresAt, rules) => ({ account: lc(account), expiresAt: String(expiresAt), opType: POLICY_SET_PAIR[0], opVersion: POLICY_SET_PAIR[1], action: rules, creatorIndices: [] });

// The shared wallet's proposals as its list reads them (proposals.js),
// asked here on the change-rules screens too: the chain takes one open
// rule change, recovery or stop from each member at a time (0x2207).
const RULES_RE = /^\/shared\/(0x[0-9a-fA-F]{64})\/(?:rules|propose-rules)$/;
export function ruleProposalReads(S, get, put, changed) {
  const m = RULES_RE.exec(S.path || "");
  if (!m || !ruleChangesRun(opsOf(S))) return;
  const id = lc(m[1]);
  const R = S.rv || (S.rv = { shared: {}, wallets: {} });
  R.plist = R.plist || {};
  const set = (x) => { const was = JSON.stringify(R.plist[id]); R.plist[id] = x; if (JSON.stringify(x) !== was) changed(); };
  get(`plist:${id}`, `${ID_API}/shared/${id}/proposals${HEAD}`, 15000, (v) => { put("plistErr", null); set(v.data); }, (e) => { if (e && e.status === 404) set(null); else put("plistErr", id); });
}
// Whether `wallet` has a rule change, a recovery or a stop of shared
// wallet `id` open: true or false; undefined while its list is read; null
// when it couldn't be read (the chain still refuses a second one).
export function ownOpen(S, id, wallet) {
  const R = S.rv || {};
  const rows = R.plist ? R.plist[lc(id)] : undefined;
  if (rows === undefined) return R.plistErr === lc(id) ? null : undefined;
  return (rows || []).some((p) => p && p.takesApprovals && p.pair && ["changeRules", "recovery", "stopChange"].includes(p.pair.kind) && p.creator && same(p.creator.address, wallet));
}
export const OWN_OPEN = "This wallet already has an open proposal for this shared wallet: new rules, a recovery or a stop. Each member can have one open at a time.";

// How the members approve a change of rules, where the chain takes one by
// proposal: all of them sign one transaction together (POLICY_SET), or
// they approve a proposal one at a time.
export function howField(C, f) {
  const chip = (on, words, v) => h("button", { type: "button", class: `idchip${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: C.busy, onclick: () => { f.byProposal = v; C.A.rerender(); } }, words);
  return h("div.fld", h("span.fl", h("span.flname", tr("How the members approve it"))),
    h("div.idchips", chip(!f.byProposal, tr("All sign together"), false), chip(!!f.byProposal, tr("One at a time, over days"), true)),
    f.byProposal ? h("p.cap.m0", tr("The members approve your proposal one by one, when they can. Once enough have approved under the rule for changing the rules, any of them can send the change.")) : null);
}

// How long approvals stay open: the choices within the chain's longest
// (GET ops maxProposalMs).
const OPEN_DAYS = [1, 3, 7, 14, 30];
export function openChoices(S) {
  const most = Number(opsOf(S).maxProposalMs);
  return OPEN_DAYS.filter((d) => d * DAY_MS <= (Number.isFinite(most) && most > 0 ? most : 30 * DAY_MS));
}

// When the identity's rules need more than this wallet's signature to
// propose (the node's reading of the draft: every wallet of the identity,
// or a rule that needs more than one signature, whether this wallet is in
// it or not), no one can add a signature to a proposal afterwards
// (chain.js SIGN_FIRST_ONLY), so the wallet can't propose. The words and
// the test are those of the other proposals a wallet app makes
// (proposalactions.js), so the screens read the same.
export const MORE_SIGNERS_PROPOSE = "Your identity's rules need more than this wallet's signature to propose this, and no one can add a signature to a proposal afterwards, so this wallet can't propose it.";
export function moreSignersWords(r) {
  const rule = (r && typeof r === "object" && r.rule) || {};
  return rule.kind === "every" || (rule.kind === "rule" && Number(rule.fewestMore) > 1) ? MORE_SIGNERS_PROPOSE : null;
}
// Who pays the fee of a proposal made as an identity, in the chain's
// order (chain-exec fees.rs `wallet_payer`): what's left in the identity,
// in identity.js's words for it, when that covers the fee, else the wallet
// that signs it. A stop's and a recovery's proposals (proposalactions.js)
// say it in these words too.
export const IDENTITY_PAYS = "from what's left in your identity if that covers it, else from this wallet's own balance";
// When the node's reading of the draft says this wallet isn't in the
// identity's rule for it (entry0Member false), the chain refuses it as
// the first signer whatever else signs, so it can't propose. Taken only
// from a reading whose first signer (entry0, the draft's keyId) is this
// wallet `acct`: both of the screen's readings are, the draft being asked
// with the wallet as its signer, while a reading without one says false
// for every wallet. A reading that leaves it out is taken as
// moreSignersWords takes it.
export const NOT_IN_RULE_PROPOSE = "This wallet isn't in your identity's rule for proposing this, so it can't propose it. Connect one of your identity's wallets that is in that rule.";
export function notInRuleWords(r, acct) {
  const rule = (r && typeof r === "object" && r.rule) || {};
  return rule.kind === "rule" && rule.entry0Member === false && same(r.entry0, acct) ? NOT_IN_RULE_PROPOSE : null;
}

// The change-rules screen's form for a proposal. `o`: { acct (the shared
// wallet's read), M and E (the screen's members and rules fields), body
// (the new rules, or null), fit (sharedFit's), notes, how (howField),
// unkept (the words for a spending rule the screen can't keep), ruleWords
// (the current rule for changing the rules, in words), ident (the
// connected wallet's identity, rules.js identityOfWallet: the read, false
// for none, "?" when the node didn't say, undefined while asked) }.
export function proposalForm(C, o) {
  const { S, f } = C;
  const id = lc(o.acct.account);
  const P = o.acct.policy || {};
  const choices = openChoices(S);
  // the closing time, fixed once per form so the draft keeps its terms
  if (!f.t0) f.t0 = Math.floor(nodeNow(S) / 60000) * 60000;
  const days = choices.includes(Number(f.days)) ? Number(f.days) : choices.includes(7) ? 7 : choices[choices.length - 1];
  const exp = days ? f.t0 + days * DAY_MS : null;
  const fault = o.body ? limitFault(o.body) : null;
  const size = o.body && !fault ? sizeWords(o.body, opsOf(S).fit) : null;
  const open = h("div.fld", h("span.fl", h("span.flname", tr("Approvals stay open for"))),
    h("div.idchips", choices.map((d) => h("button", { type: "button", class: `idchip${d === days ? " on" : ""}`, "aria-pressed": d === days ? "true" : "false", disabled: C.busy, onclick: () => { f.days = d; C.A.rerender(); } }, d === 1 ? tr("1 day") : tr`${d} days`))),
    exp ? h("p.cap.m0", tr`Until ${whenHere(sec(exp))}. If the rule for changing the rules isn't met by then, the proposal ends and nothing changes.`) : null);
  // who proposes: a member of the shared wallet's rules (the chain's
  // check), with no other rule change, recovery or stop of it open; as the
  // active identity its wallet is in, as a payment's proposal is, else as
  // the wallet itself at principal zero (the chain takes either)
  const member = (P.members || []).some((m) => same(m.address, C.acct));
  const mine = member ? ownOpen(S, id, C.acct) : false;
  const ident = o.ident;
  const inIdentity = !!ident && typeof ident === "object" && ident.status === "active" && HEX32.test(String(ident.principalId || ""));
  const principal = inIdentity ? lc(ident.principalId) : null;
  const who = !member ? { ok: false, words: tr`Only a member of this shared wallet can propose new rules. Switch in ${C.name} to a member.` }
    : ident === undefined ? { ok: false, words: tr("Checking which identity this wallet is in…") }
      : ident === "?" ? { ok: false, words: tr("This validator didn't say which identity this wallet is in. It asks again in a moment.") }
        : mine === undefined ? { ok: false, words: tr("Checking this wallet's open proposals…") }
          : mine === true ? { ok: false, words: OWN_OPEN }
            : inIdentity ? { ok: true, words: tr`A member of this shared wallet, so it can propose new rules. It proposes as your identity${ident.handle ? ` @${displayHandle(ident.handle)}` : ""}.` }
              : { ok: true, words: tr("A member of this shared wallet, so it can propose new rules. It pays the fee from its own balance.") };
  const body = o.body && exp ? createBody(id, exp, o.body) : null;
  // why the node's reading stops it before any wallet signs; the
  // connected wallet's, or the one signFirst checks
  const stops = (r, acct = C.acct) => moreSignersWords(r) || notInRuleWords(r, acct);
  return {
    fields: h("div.card.sendcard", o.how, o.M.fields, o.E.fields, open),
    ready: !!body && o.fit.ok && !o.unkept && !fault && !size,
    kindWords: "a proposal of new signing rules",
    refused: [...o.fit.refusals, o.unkept, fault ? limitWords(fault) : null, size],
    notes: [o.ruleWords ? `The members approve it under the rule for changing the rules: ${o.ruleWords}.` : null, ...o.notes],
    who,
    // the identity pays first, from what is left in it when that covers
    // the fee (IDENTITY_PAYS), as the node's draft says
    payerWords: `, ${IDENTITY_PAYS}`,
    checkLines,
    // the node's reading of the fee's draft, then of the draft to sign,
    // stops it before the wallet signs (rules.js preview and signFirst)
    stops,
    spec: () => ({ op: "PROPOSAL_CREATE", opVersion: 2, principal, signer: C.acct, body, check: stops, then: `/shared/${id}/proposals` }),
  };
}

// What the wallet shows for the proposal, field by field, and what each
// means (rules.js checkCard): the shared wallet, what it proposes, each
// new member, the new rules' steps, when approvals close and the empty
// creators.
export function checkLines(m) {
  const b = (m && m.body) || {};
  const a = b.action || {};
  const tail = (x) => `…${String(x || "").slice(-4).toLowerCase()}`;
  const lines = [
    [tr("account"), tail(b.account), tr`the shared wallet whose rules change: ${lc(b.account)}`],
    ["opType", String(b.opType), "what it proposes: new signing rules"],
    ["opVersion", String(b.opVersion), "the version of that change"],
  ];
  (Array.isArray(a.members) ? a.members : []).forEach((x, i) => lines.push([`action.members[${i}].id`, tail(x.id), tr`Member ${i + 1}: 0x${String(x.id).slice(-40).toLowerCase()}`]));
  if (Array.isArray(a.nodes)) lines.push(["action.nodes", tr`${a.nodes.length} entries`, "the new rules above, step by step"]);
  lines.push(["expiresAt", String(b.expiresAt), tr`approvals close ${whenHere(sec(b.expiresAt))}`]);
  if (Array.isArray(b.creatorIndices)) lines.push(["creatorIndices", b.creatorIndices.length ? tr`${b.creatorIndices.length} entries` : "empty", "empty for a shared wallet's proposal"]);
  return lines;
}

// ---------------------------------------------------------------- its page
// The words for a proposal of new rules (proposals.js ruleChangePage and
// its list): its title, its line, what a member approves, and its row (the
// list's words for its kind, and the member who proposed it).
export const CHANGE_TITLE = "Proposed new rules";
export const changeLede = (p) => tr`New signing rules for shared wallet ${short(p.account)}, as the proposal signs them. Once the members approve and someone sends the change, these rules replace the ones it has now.`;
export const changeWhat = (p) => `the new signing rules above for shared wallet ${short(p.account)}`;
export function changeRow(p, words, names = () => null) {
  const a = p && p.creator && p.creator.address;
  return a ? `${words}, proposed by ${names(a) || short(a)}` : words;
}
// The new rules as the proposal's signed body sets them (cosign.js
// newRules, signedPolicy), never the node's reading of them: each member
// written out whole, with whether it is new, each rule in words, the
// recovery person or that there is none, and the members it takes out.
// `P`: the shared wallet's rules now; `label(address)`: a member's tag, or
// null.
export function newRulesSection(p, P, label) {
  const body = p && p.action && p.action.body;
  const now = P && Array.isArray(P.members) ? { kind: "rule", members: P.members } : {};
  const N = newRules({ effect: { kind: "policy_set" }, typedData: { message: { body } }, rule: now }, "shared", label);
  if (!N) return null;
  const alone = aloneWords(N.policy, "shared");
  return h("section.section.idsec", h("div.idsechead", h("h2.sechead", N.head)),
    h("div.card.idcard",
      alone ? h("div.fnote.warn", icon("alert", "g"), h("span", alone)) : null,
      h("ul.cosmembers", N.members.map((m) => h("li", h("span.cap", tr`Member ${m.n}`), h("span.mono.cosaddr", m.address), m.tags.length ? h("span.costags", m.tags.map((t) => h("span.tag", t))) : null))),
      h("dl.kv.words.rulekv", N.rules.map(([k, v]) => [h("dt", k), h("dd", `${v.charAt(0).toUpperCase()}${v.slice(1)}.`)]), N.recovery ? [h("dt", tr("Recovery")), h("dd", N.recovery)] : null),
      N.out.length ? h("p.small.m0", `${N.out.length === 1 ? tr("This member leaves") : tr("These members leave")}: ${listWords(N.out.map(short))}.`) : null));
}
