import { tr } from "./language.js";
// Identity extras (P61 "Identity extras"): five changes on identities and
// delegations. The screens show only while the node's GET ops lists the
// changes, whichever rule version opens them.
// - Release the handle (HANDLE_RELEASE): the identity gives up its
//   handle; for the cooldown (30 days) it can take the handle back, unless
//   it can still take back an older one (one take-back at a time).
// - Take the handle back (HANDLE_CLAIM of the name the node names in the
//   identity's takeBack), after a release or a rename, whoever signed it.
// - Leave this identity (IDENTITY_EXIT): a wallet takes itself out and
//   pays its own fee; no other wallet of the identity signs.
// - Delegation managers: the holder names one wallet that may set
//   delegations of use cases 2 to 16 for it, until an end date at most
//   366 days ahead (DELEGATION_SET of use case 998), and cancels it with
//   one revoke; the manager's own screens set and remove the holder's
//   records (DELEGATION_MANAGER_SET and _REVOKE).
// - Refuse a delegation that names you (DELEGATION_RENOUNCE): the
//   delegate's wallet deletes a record that names it.
// Each screen is a form for identity.js's change flow (KINDS and
// formFor), and Identity shows what goes with them: the managers with
// Cancel, the holders this identity's wallets manage, the delegations
// that name its wallets, and a handle to take back. Every figure comes
// from this validator's node.

import { h, icon, btn, dayDate, opsOpen } from "./lib.js";
import { displayHandle, addressWord, isAddress } from "./chain.js";

// ---------------------------------------------------------------- paths
export const RELEASE_PATH = "/identity/handle/release";
export const HANDLE_BACK_PATH = "/identity/handle/back";
export const EXIT_PATH = "/identity/wallets/exit";
export const MANAGER_PATH = "/identity/managers/add";
export const MANAGED_SET_PATH = "/identity/managed/add";
export const MANAGED_REVOKE_PATH = "/identity/managed/remove";
export const REFUSE_PATH = "/identity/delegations/refuse";
export const EXTRAS_PATHS = [RELEASE_PATH, HANDLE_BACK_PATH, EXIT_PATH, MANAGER_PATH, MANAGED_SET_PATH, MANAGED_REVOKE_PATH, REFUSE_PATH];

// ---------------------------------------------------------------- the chain's numbers
// A delegation's longest term with the identity extras (A2, A4): 366 days in
// seconds (chain-tx identity_extras::MAX_TERM_S).
export const MAX_TERM_S = 31_622_400;
// The page keeps an hour under it, so the minutes a change waits for its
// block never take it past the term.
export const TERM_MARGIN_S = 3_600;
// An end the holder doesn't pick: a month for a delegation or a manager.
export const TERM_DEFAULT_DAYS = 30;
export const TERM_QUICK_DAYS = [7, 30, 90, 365];
// handleCooldownMs, row 6's, until GET ops gives it: 30 days.
export const HANDLE_COOLDOWN_MS = 30 * 86_400_000;
// The use cases: a manager writes 2 to 16 and removes 1 to 996; a manager
// is a 998 record for all tokens; a primary address a 997.
export const PRIMARY = 997;
export const MANAGER = 998;
export const managerWrites = (u) => Number.isInteger(Number(u)) && Number(u) >= 2 && Number(u) <= 16;
export const managerRemoves = (u) => Number.isInteger(Number(u)) && Number(u) >= 1 && Number(u) <= 996;

// The operation whose listing in GET ops says the chain's rules run the
// identity extras: lib.js opsOpen(S, EXTRAS_OP).
export const EXTRAS_OP = "HANDLE_RELEASE";

// ---------------------------------------------------------------- what the wallet signs
// Each change's EIP-712 primary type and body, as chain-tx's schema has
// them (P61's five bodies); identity.js checks each draft against them.
const RECORD = [["scope", "uint8"], ["holder", "bytes32"], ["collection", "address"], ["delegate", "address"], ["useCase", "uint16"], ["allTokens", "uint8"], ["tokenId", "bytes32"]];
export const EXTRAS_OPS = {
  HANDLE_RELEASE: { primary: "HandleRelease", body: [["expectedCurrent", "string"]] },
  IDENTITY_EXIT: { primary: "IdentityExit", body: [["from", "bytes32"]] },
  DELEGATION_MANAGER_SET: { primary: "DelegationManagerSet", body: [...RECORD, ["expiry", "uint64"]] },
  DELEGATION_MANAGER_REVOKE: { primary: "DelegationManagerRevoke", body: RECORD },
  DELEGATION_RENOUNCE: { primary: "DelegationRenounce", body: RECORD },
};

// ---------------------------------------------------------------- small helpers
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const big = (x) => { try { return x == null || x === "" ? null : BigInt(String(x)); } catch (_) { return null; } };
const ZERO32 = "0x" + "0".repeat(64);
const shortOf = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || ""));
const DAY_S = 86_400;
const sec = (ms) => Math.floor(Number(ms) / 1000);
// A day's 00:00 UTC in Unix seconds, from yyyy-mm-dd; null for anything else.
export function midnightOf(date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(date))) return null;
  const ms = Date.parse(`${date}T00:00:00Z`);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}
export const dateOfSec = (s) => new Date(Number(s) * 1000).toISOString().slice(0, 10);
export const daySecText = (s) => dayDate(Math.floor(Number(s) / DAY_S), true);

// ---------------------------------------------------------------- the term (A2, A4)
// The end a record may have at the node's time `nowMs`: { least, most }
// in Unix seconds, each a day's 00:00 UTC: from tomorrow to the last day
// within 366 days, an hour kept back; `cap` (seconds) lowers the most,
// as a manager's appointment caps what it writes.
export function termRange(nowMs, cap = null) {
  const now = sec(nowMs);
  const least = (Math.floor(now / DAY_S) + 1) * DAY_S;
  let most = Math.floor((now + MAX_TERM_S - TERM_MARGIN_S) / DAY_S) * DAY_S;
  if (cap != null && Number(cap) < most) most = Math.floor(Number(cap) / DAY_S) * DAY_S;
  return { least, most };
}
// Until, as chosen: { days } from today, or { date } yyyy-mm-dd. { expiry }
// (Unix seconds) or { problem }; null for nothing chosen.
export function termOf(choice, nowMs, cap = null) {
  const r = termRange(nowMs, cap);
  if (r.most < r.least) return { problem: tr("Your appointment ends too soon to pick a date.") };
  let expiry;
  if (choice && choice.days) expiry = (Math.floor(sec(nowMs) / DAY_S) + Number(choice.days)) * DAY_S;
  else if (choice && choice.date) { expiry = midnightOf(choice.date); if (expiry === null) return { problem: tr("Pick a date.") }; }
  else return null;
  if (expiry < r.least) return { problem: tr`Pick ${daySecText(r.least)} or later.` };
  if (expiry > r.most) return { problem: cap != null && Number(cap) < sec(nowMs) + MAX_TERM_S ? tr`Pick ${daySecText(r.most)} or earlier, before the manager's own end.` : tr`Pick ${daySecText(r.most)} or earlier. A delegation lasts at most a year.` };
  return { expiry };
}
// Whether a record's end is a term the identity extras allow at `nowMs`: not
// 0, after now, at most 366 days ahead (chain-tx identity_extras::term_ok).
export function inTerm(expiry, nowMs) {
  const e = big(expiry), now = BigInt(sec(nowMs));
  return e !== null && e !== 0n && e > now && e - now <= BigInt(MAX_TERM_S);
}

// ---------------------------------------------------------------- managers
// A manager appointment (a 998 record for all tokens) counts while its end
// is within the term (A4): one past the term appoints nobody until the
// holder sets it again. One imported from NFTDelegation never acts.
export const isManagerRecord = (r) => !!r && Number(r.useCase) === MANAGER && (r.allTokens === true || r.allTokens === 1);
export const isImported = (r) => !!r && r.source === "imported";
export const appointmentCounts = (r, nowMs) => isManagerRecord(r) && !isImported(r) && !r.expired && inTerm(r.expiry, nowMs);
// Nor does a manager act for a holder that has signing rules: an identity
// with rules in force or a change waiting, a wallet with its own wallet
// rules, or a wallet in an identity that has rules (the chain refuses it,
// 0x2122 field 2, the holder). A read of the holder's rules (GET policy/{p}
// for an identity, GET wallets/{w} for a wallet; null for a 404) says:
// "ruled", "none", "reading" (undefined), "failed" ("?"); identity.js
// holderRules says "identity" for a wallet whose identity has them.
export function rulesState(v) {
  if (v === undefined) return "reading";
  if (v === "?") return "failed";
  return v && (v.policy || v.pending) ? "ruled" : "none";
}
// A wallet holder's address, from its address or its address word.
export const holderAddress = (r) => { const s = lc(r.holder); return s.length === 66 ? "0x" + s.slice(-40) : s; };
export const isWalletHolder = (r) => r.scope === "wallet" || Number(r.scope) === 2;
// Why a manager can't write for a holder now, from its rules: null when it can.
export function holderStop(ap, state) {
  if (!ap || state === "none") return null;
  if (state === "reading") return ["dim", tr("Checking their signing rules…")];
  if (state === "failed") return ["bad", tr("This validator didn't say whether they have signing rules, so this can't be signed now. Try again in a moment.")];
  if (state === "identity") return ["bad", tr("This wallet's identity has signing rules, so a manager can't act for it.")];
  return ["bad", tr`This ${isWalletHolder(ap) ? "wallet" : "identity"}'s signing rules stop managers from acting for it.`];
}
// The holder's managers, from its records as Identity lists them: each
// with whether it counts now, those that count first.
export function managersOf(rows, nowMs) {
  return (rows || []).filter(isManagerRecord).map((r) => ({ ...r, counts: appointmentCounts(r, nowMs) }))
    .sort((a, b) => (a.counts === b.counts ? Number(b.setHeight || 0) - Number(a.setHeight || 0) : a.counts ? -1 : 1));
}
// The holders a wallet manages, from the records that name it as delegate
// (GET delegations/by-delegate/{wallet}): one entry per holder and
// collection whose appointment counts now.
export function managedBy(rows, nowMs) {
  const seen = new Set();
  return (rows || []).filter((r) => appointmentCounts(r, nowMs)).filter((r) => {
    const k = [r.scope, lc(r.holder), lc(r.collection), lc(r.delegate)].join("|");
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
// The appointment that lets `m` write for a holder in `collection`: the
// one for that collection, else the one for every collection (the
// chain's manager test, in its order). `all`: ALL_COLLECTIONS.
export function appointmentFor(appointments, m, collection, all) {
  const mine = (appointments || []).filter((r) => same(r.delegate, m));
  return mine.find((r) => same(r.collection, collection)) || mine.find((r) => same(r.collection, all)) || null;
}
// Whether a signing rule (the node's tree: member, all, any, atLeast, and
// conditions that aren't signatures) can be met with every listed member
// signing but the one at index `i`. A condition that isn't a signature
// counts as met: it never needs that wallet.
export function metWithout(t, i) {
  if (!t) return false;
  const kids = (t.of || []).map((x) => metWithout(x, i));
  switch (t.op) {
    case "member": return Number(t.member) !== Number(i);
    case "all": return kids.every(Boolean);
    case "any": return kids.some(Boolean);
    case "atLeast": return kids.filter(Boolean).length >= Number(t.k);
    default: return true;
  }
}
// Where a wallet stands in an identity's signing rules for leaving, from
// the rules as the node reads them (`R`: the policy in force and its
// waiting change, rules.js identityRules; undefined while read, null for
// none): "none" (no rule lists it), "pending" (only the waiting change
// lists it), "others" (the rule for the wallets can be met without it),
// "self" (it can't).
export function listedIn(R, w) {
  if (R === undefined) return "reading";
  if (!R || !R.policy) return "none";
  const indexIn = (p) => { const m = p && (p.members || []).find((x) => same(x.address, w)); return m ? Number(m.index) : null; };
  const now = indexIn(R.policy), later = indexIn(R.pending && R.pending.policy);
  if (now === null) return later === null ? "none" : "pending";
  const rule = (R.policy.rules || []).find((r) => r.class === "policy");
  return rule && metWithout(rule.tree, now) ? "others" : "self";
}

// A holder in words: an identity by its handle where the node names it,
// else its ID's ends; a wallet by its address's.
export function holderWords(r, nameOf = () => null) {
  if (isWalletHolder(r)) return `wallet ${shortOf(holderAddress(r))}`;
  return nameOf(r.holder) || `identity ${shortOf(r.holder)}`;
}

// ---------------------------------------------------------------- bodies
// A record's key as the delegation bodies name it: scope 1 an identity's
// principal, 2 a wallet's address word.
export function recordKey(r) {
  const wallet = r.scope === "wallet" || Number(r.scope) === 2;
  return {
    scope: wallet ? 2 : 1,
    holder: wallet ? (isAddress(String(r.holder)) ? addressWord(lc(r.holder)) : lc(r.holder)) : lc(r.holder),
    collection: lc(r.collection), delegate: lc(r.delegate), useCase: Number(r.useCase),
    allTokens: r.allTokens === true || r.allTokens === 1 ? 1 : 0, tokenId: lc(r.tokenId || ZERO32),
  };
}
export const managerSetBody = (holder, f) => ({ ...recordKey({ ...holder, delegate: f.delegate, useCase: f.useCase, allTokens: f.token == null, tokenId: f.tokenWord || ZERO32, collection: f.collection }), expiry: String(f.expiry) });

// ---------------------------------------------------------------- taking a handle back (E7, E14, E15)
// An identity has at most one name it can take back: the latest it gave
// up, by a release or a rename, when it had no such right already. The
// node names it while it lasts (GET identities/{p}: takeBack { handle,
// reservedUntil }), whoever gave it up, a stolen wallet included.
// { handle, until (ms) }, or null when there is none now.
export function takeBackOf(id, nowMs) {
  const tb = id && id.takeBack;
  if (!tb || typeof tb.handle !== "string" || !tb.handle) return null;
  const until = Number(tb.reservedUntil);
  return Number.isFinite(until) && until > nowMs && tb.handle !== id.handle ? { handle: tb.handle, until } : null;
}
// What giving up `handle` now does, by a release or a rename, as one
// sentence: during a live right the name goes to anyone after the
// cooldown; otherwise it stays this identity's to take back until then.
export function giveUpWords(value, id, nowMs, coolMs, whenHere) {
  const handle = displayHandle(value);
  const tb = takeBackOf(id, nowMs);
  if (tb) return tr`You can still take back ${displayHandle(tb.handle)}, so ${handle} can't be taken back: anyone can claim it after ${coolWords(coolMs)}.`;
  return tr`Only your identity can take ${handle} back, until ${whenHere(sec(nowMs + coolMs))}. After that anyone can claim it.`;
}

// ---------------------------------------------------------------- the screens
// Each a form for identity.js's change flow, from `C`: { S, A, F, f, busy,
// acct, field, note, X }. `X` holds the identity.js helpers used here
// (identity.js extrasHelpers): ID_API, short, mono, fullAddr, listOf,
// tail4, inIdentity, member, asked, answerOf, lookup, checkCard,
// lowerNote, addressProblem, COLLECTIONS, ALL_COLLECTIONS, collectionName,
// useCaseName, USE_CASES, expiryWords, tokenWord, delegationBody,
// removalWords, rejoinMs, nodeNow, whenHere.
const shutForm = (C, words, who) => ({ fields: h("div.card.sendcard", C.note(["bad", words])), ready: false, blocked: true, who, spec: () => null });
const closedWhy = (S) => (!opsOpen(S, EXTRAS_OP) ? tr("This opens with the chain's next rules.") : null);
// An address field of one of these screens' own forms (`obj`): one line,
// its letters sized to the field, as Identity's other address fields.
const addrField = (C, obj, key, label) => h("span", { class: `inp addr${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", inputmode: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "0x…", value: obj[key] || "", disabled: C.busy, "aria-label": label, oninput: (e) => { obj[key] = e.target.value.replace(/\s+/g, ""); C.A.rerender(); } }));
function chips(C) {
  const { A, busy } = C;
  return (obj, key, value, label, dflt) => {
    const on = String(obj[key] == null ? dflt : obj[key]) === String(value);
    return h("button", { type: "button", class: `idchip${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: busy, onclick: () => { obj[key] = value; A.rerender(); } }, label);
  };
}
const dateInput = (C, obj, key, label, r) => h("span", { class: `inp mt8${C.busy ? " locked" : ""}` }, h("input.v", { type: "date", "aria-label": label, value: obj[key] || "", min: dateOfSec(r.least), max: dateOfSec(r.most), disabled: C.busy, oninput: (e) => { obj[key] = e.target.value; C.A.rerender(); } }));
// Until: quick choices from today or a date, never no end (A2). `o.cap`:
// an appointment's end, which caps what a manager writes.
export function untilField(C, obj, nowMs, o = {}) {
  const chip = chips(C);
  const r = termRange(nowMs, o.cap);
  const today = Math.floor(sec(nowMs) / DAY_S);
  const quick = TERM_QUICK_DAYS.filter((d) => (today + d) * DAY_S <= r.most);
  const dflt = quick.includes(TERM_DEFAULT_DAYS) ? String(TERM_DEFAULT_DAYS) : "date";
  const picked = String(obj.until == null ? dflt : obj.until);
  const choice = picked === "date" ? { date: obj.date } : { days: Number(picked) };
  const t = termOf(choice, nowMs, o.cap);
  const node = C.field("Until", null,
    h("div.idchips", quick.map((d) => chip(obj, "until", String(d), d === 365 ? tr("A year") : tr`${d} days`, dflt)), chip(obj, "until", "date", tr("A date"), dflt)),
    picked === "date" && r.most >= r.least ? dateInput(C, obj, "date", "Until", r) : null,
    C.note(t && t.problem ? ["bad", t.problem] : t ? ["dim", `Ends on ${daySecText(t.expiry)}.${o.cap != null ? "" : " A delegation lasts at most a year."}`] : null));
  return { node, expiry: t && t.expiry != null ? t.expiry : null };
}

// ---------------------------------------------------------------- Release the handle (HANDLE_RELEASE)
// The handle typed again before Sign: a deliberate step, as the name goes
// to anyone once the cooldown ends.
export function releaseForm(C, id) {
  const { S, busy, acct, field, note, X } = C;
  const who = X.member(X.inIdentity(id, acct));
  if (closedWhy(S)) return shutForm(C, closedWhy(S), who);
  if (!id.handle) return shutForm(C, tr("Your identity has no handle to release."), who);
  const R = C.f.release || (C.f.release = {});
  const p = lc(id.principalId);
  const now = X.nodeNow(S);
  const until = now + cooldownMs(S);
  // while it can still take back an older name, this one goes to anyone (E14)
  const live = takeBackOf(id, now);
  const typed = String(R.confirm || "").trim().toLowerCase().replace(/^@/, "");
  const ok = typed === id.handle;
  const name = displayHandle(id.handle);
  const fields = h("div.card.sendcard",
    h("div.idtarget", h("span.label", tr("Releasing")), h("div.idfull", h("b", name))),
    h("div.idwarn", h("p.statehead", icon("alert", "g"), h("span", live ? tr`You can't take ${name} back after this.` : tr`Only your identity can take it back, until ${X.whenHere(sec(until))}.`)),
      live ? h("p.small", tr`You can still take back ${displayHandle(live.handle)}, until ${X.whenHere(sec(live.until))}, and an identity can take back one name at a time.`) : null,
      h("p.small", `${live ? tr`Anyone can claim it after ${coolWords(cooldownMs(S))}` : tr("After that anyone can claim it")}, and links to ${name} will point at whoever does.`),
      h("p.small", tr("Your identity keeps its wallets, REP, NIC and TDH."))),
    field(tr`Type ${name} to confirm`, null, h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v", { type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: name, dir: "ltr", value: R.confirm || "", disabled: busy, "aria-label": tr`Type ${name} to confirm`, oninput: (e) => { R.confirm = e.target.value; C.A.rerender(); } })),
      typed && !ok ? note(["bad", tr`That isn't ${name}.`]) : null));
  return {
    fields, ready: ok, who, payer: { kind: "identity", account: p },
    what: ok ? tr`${name} leaves your identity. ${giveUpWords(id.handle, id, now, cooldownMs(S), X.whenHere)}` : null,
    spec: () => ({ op: "HANDLE_RELEASE", principal: p, signer: acct, body: { expectedCurrent: id.handle } }),
    probe: () => ({ opType: "HANDLE_RELEASE", principal: p, signer: acct, body: { expectedCurrent: id.handle } }),
    check: () => X.checkCard([["expectedCurrent", id.handle, "the handle you release"]]),
  };
}
// Take a handle back (HANDLE_CLAIM, E7): the one this identity released or
// renamed away from, during its cooldown, which no one else can claim. The
// limits on claiming a new handle don't apply to it.
export function handleBackForm(C, id) {
  const { S, acct, X } = C;
  const who = X.member(X.inIdentity(id, acct));
  if (closedWhy(S)) return shutForm(C, closedWhy(S), who);
  const tb = takeBackOf(id, X.nodeNow(S));
  const cool = coolWords(cooldownMs(S));
  if (!tb) return shutForm(C, tr("Your identity has no handle to take back now."), who);
  const p = lc(id.principalId);
  const body = { handle: tb.handle, expectedCurrent: id.handle || "" };
  const name = displayHandle(id.handle);
  const fields = h("div.card.sendcard",
    h("div.idtarget", h("span.label", tr("Taking back")), h("div.idfull", h("b", displayHandle(tb.handle)))),
    id.handle ? h("p.cap.m0", tr`Taking it back uses your one take-back, so you can't take ${name} back: anyone can claim it after ${cool}.`) : null);
  return {
    fields, ready: true, who, payer: { kind: "identity", account: p },
    what: id.handle ? tr`${name} becomes ${displayHandle(tb.handle)} again.` : tr`Your identity takes ${displayHandle(tb.handle)} back.`,
    spec: () => ({ op: "HANDLE_CLAIM", principal: p, signer: acct, body }),
    probe: () => ({ opType: "HANDLE_CLAIM", principal: p, signer: acct, body }),
    check: () => X.checkCard([["handle", tb.handle, "the handle you take back"], ["expectedCurrent", id.handle || "(empty)", id.handle ? "the handle now" : "no handle now"]]),
  };
}
// The chain's handleCooldownMs, where GET ops gives it, else row 6's.
export const cooldownMs = (S) => { const v = Number(S && S.idv && S.idv.ops && S.idv.ops.handleCooldownMs); return Number.isFinite(v) && v > 0 ? v : HANDLE_COOLDOWN_MS; };
// A cooldown in words: whole days, or hours under a day.
export const coolWords = (ms) => {
  const d = Math.round(Number(ms) / 86_400_000);
  if (d >= 1) return d === 1 ? tr("1 day") : tr`${d} days`;
  const hr = Math.max(1, Math.round(Number(ms) / 3_600_000));
  return hr === 1 ? "1 hour" : tr`${hr} hours`;
};

// ---------------------------------------------------------------- Leave this identity (IDENTITY_EXIT)
// The wallet leaves as itself (principal zero) and pays its own fee; the
// identity signs nothing and pays nothing.
export function exitForm(C, id) {
  const { S, F, busy, acct, note, X } = C;
  const w = lc(F.target && typeof F.target === "string" ? F.target : acct);
  const inside = X.inIdentity(id, w);
  const self = !!w && same(acct, w);
  const who = { ok: self && inside, words: !inside ? [tr("It isn't in this identity. Switch in your wallet to the one that leaves: "), X.listOf(id.wallets), "."] : self ? tr("The wallet leaving, so it signs and pays its own fee.") : [tr("Only the wallet leaving, "), X.mono(w), ", can sign this. Switch to it in your wallet."] };
  if (closedWhy(S)) return shutForm(C, closedWhy(S), who);
  // A wallet the identity's signing rules list, in force or in a waiting
  // change, can't leave as itself (0x2212): it goes by an IDENTITY_REMOVE
  // the rules' signers sign (X.listed, below; the line's signing-rules
  // screens send it).
  const listed = X.listed ? X.listed(w) : "none";
  // the managers its leaving frees (identity.js freedCard): { node, pending }
  const freed = () => (X.freed ? X.freed(w, busy) : { node: null, pending: null });
  if (listed === "reading") return { fields: h("div.card.sendcard", note(["dim", tr("Reading this identity's signing rules…")])), ready: false, blocked: true, who, spec: () => null };
  if (listed === "failed") return { fields: h("div.card.sendcard", note(["bad", tr("This page couldn't read your signing rules, so this wallet can't leave from here now. It asks again in a moment.")])), ready: false, blocked: true, who, spec: () => null };
  if (listed !== "none") {
    // one of the other signers first, unless the rule can't be met without
    // this wallet: then it signs first, with as few others as the rule counts
    const self = listed === "self";
    return {
      fields: h("div.card.sendcard", note(["bad", EXTRAS_WORDS.POLICY_ON_MEMBER]),
        h("p.small", self ? tr("The rule for changing the wallets can't be met without this wallet. This wallet signs first, then enough of the others the rules count.")
          : tr("Another wallet the rule counts signs first, then the others it needs. This wallet's signature isn't needed.")),
        freed().node,
        busy ? null : h("div.btns.mt16", btn(self ? tr("Leave with those signers") : tr("Remove it with those signers"), { on: () => (self ? X.leaveWithSigners(w) : X.removeWithSigners(w)) }))),
      ready: false, blocked: true, who, spec: () => null,
    };
  }
  const last = (id.wallets || []).length < 2;
  const instead = !busy && !!acct && !same(acct, w) && X.inIdentity(id, acct);
  const fr = last ? { node: null, pending: null } : freed();
  const fields = h("div.card.sendcard",
    h("div.idtarget", h("span.label", tr("Leaving")), h("div.idfull", inside ? X.fullAddr(w) : X.mono(w)),
      instead ? h("p.small", tr("The connected wallet, "), X.mono(acct), ", is in this identity too. ", h("button.linkbtn", { type: "button", onclick: () => { Object.assign(F, { target: lc(acct), draft: null, msg: null }); C.A.rerender(); } }, tr("Leave with it instead"))) : null),
    last ? note(["bad", tr("An identity keeps at least one wallet, so this one can't leave.")])
      : h("div.idwarn", h("p.statehead", icon("alert", "g"), h("span", tr`It can't join or create another identity until ${X.whenHere(sec(X.nodeNow(S) + X.rejoinMs(S)))}.`)),
        h("p.small", tr("It can come back to this identity at any time. Its own balance stays with it.")),
        h("p.small", tr("This wallet pays the fee from its own balance. Your identity pays nothing and signs nothing.")),
        X.removalWords(S, id, w).map((x) => h("p.small", x))),
    fr.node);
  return {
    fields, ready: inside && !last && !fr.pending, blocked: last, who, payer: { kind: "wallet", account: w },
    what: inside ? [X.mono(w), ` leaves ${displayHandle(id.handle) || "this identity"}.`] : null,
    spec: () => ({ op: "IDENTITY_EXIT", principal: null, signer: w, body: { from: lc(id.principalId) } }),
    probe: () => ({ opType: "IDENTITY_EXIT", principal: null, signer: w || acct, body: { from: lc(id.principalId) } }),
    check: () => X.checkCard([["from", X.tail4(id.principalId), `${displayHandle(id.handle) || "your identity"}, the identity it leaves`, true]]),
  };
}

// ---------------------------------------------------------------- Appoint a delegation manager (DELEGATION_SET, use case 998)
// One wallet that sets and removes this identity's delegations of use
// cases 2 to 16, in one collection or any, until an end date at most a
// year ahead; cancelled at once with one revoke (A4).
export function managerForm(C, id) {
  const { S, acct, field, note, X } = C;
  const chip = chips(C);
  const who = X.member(X.inIdentity(id, acct));
  if (closedWhy(S)) return shutForm(C, closedWhy(S), who);
  const M = C.f.manager || (C.f.manager = {});
  const p = lc(id.principalId);
  const to = String(M.delegate || "").trim();
  const dn = to ? X.addressProblem(to) || (/^0x0{40}$/i.test(to) ? "That's the zero address." : null) : null;
  const coll = M.collection || null;
  const now = X.nodeNow(S);
  const until = untilField(C, M, now);
  // its own signing rules stop a manager acting; it may appoint one anyway
  const own = X.ownRules ? X.ownRules() : "none";
  const fields = h("div.card.sendcard",
    own === "ruled" ? note(["warn", MANAGERS_OFF]) : own === "reading" ? note(["dim", tr("Checking your signing rules…")])
      : own === "failed" ? note(["bad", tr("This page couldn't read your signing rules. A manager can't act while they are on. It asks again in a moment.")]) : null,
    field(tr("Manager"), null, addrField(C, M, "delegate", "Manager"), note(dn ? ["bad", dn] : null), X.lowerNote(to)),
    field(tr("Collection"), null, h("div.idchips", X.COLLECTIONS.map((c) => chip(M, "collection", c.contract, c.name, null))),
      !coll ? note(["dim", tr("Choose one. A manager of any collection can set delegations for all of them.")]) : null),
    until.node,
    h("p.cap.m0", tr("A manager can set and remove delegations such as minting and airdrops for you. It can't add a primary address, give all rights, or name another manager.")));
  const ready = !!(to && !dn && coll && until.expiry != null && own !== "reading" && own !== "failed");
  const record = () => ({ collection: coll, delegate: lc(to), useCase: MANAGER, token: null, expiry: until.expiry });
  const cname = coll ? (same(coll, X.ALL_COLLECTIONS) ? "any collection" : X.collectionName(coll)) : null;
  return {
    fields, ready, who, payer: { kind: "identity", account: p },
    what: ready ? [X.mono(lc(to)), tr` can set and remove delegations for every wallet in ${displayHandle(id.handle) || "this identity"}, in ${cname}, until ${daySecText(until.expiry)}. You can cancel it at any time.`] : null,
    spec: () => ({ op: "DELEGATION_SET", principal: p, signer: acct, body: X.delegationBody(record()) }),
    probe: () => ({ opType: "DELEGATION_SET", principal: p, signer: acct, body: X.delegationBody({ collection: coll || X.ALL_COLLECTIONS, delegate: to && isAddress(to) ? to : "0x" + "11".repeat(20), useCase: MANAGER, token: null, expiry: until.expiry || sec(now) + 30 * DAY_S }) }),
    check: () => X.checkCard([["delegate", to ? X.tail4(to) : "…", "the manager", true], ["useCase", String(MANAGER), "a delegation manager"], ["collection", coll ? X.tail4(coll) : "…", cname, true], ["expiry", until.expiry != null ? String(until.expiry) : "…", until.expiry != null ? `${daySecText(until.expiry)}, 00:00 UTC` : null]]),
  };
}

// ---------------------------------------------------------------- a manager's own screens (DELEGATION_MANAGER_SET and _REVOKE)
// The holders this identity's wallets manage (S.idv.xd: each wallet's
// GET delegations/by-delegate list), each the appointment that lets a
// wallet write for them now.
export function managedOf(S, nowMs) {
  const xd = (S.idv && S.idv.xd) || {};
  return Object.values(xd).flatMap((rows) => managedBy(Array.isArray(rows) ? rows : [], nowMs));
}
const apKey = (r) => [r.scope, lc(r.holder), lc(r.collection), lc(r.delegate)].join("|");
function managedPick(C, list, M, nameOf) {
  const { busy, A } = C;
  return h("ul.ptpicks", { role: "radiogroup", "aria-label": tr("Holders you manage") }, list.map((r) => {
    const on = M.pick === apKey(r);
    return h("li", h("button", { type: "button", class: `ptpick${on ? " on" : ""}`, role: "radio", "aria-checked": on ? "true" : "false", disabled: busy, onclick: () => { M.pick = apKey(r); A.rerender(); } },
      h("span.ptmark", on ? icon("check", "") : null),
      h("span.ptpm", h("b", holderWords(r, nameOf)), h("span.sub", `${C.X.collectionName(r.collection)}, by your wallet ${shortOf(r.delegate)}, until ${daySecText(r.expiry)}`))));
  }));
}
// The appointment a screen acts on: chosen on Identity, else the one picked
// here, else the only one.
function appointmentOf(C, list, M) {
  const t = C.F.target && C.F.target.managed ? C.F.target.managed : null;
  if (t && M.from !== apKey(t)) Object.assign(M, { from: apKey(t), pick: apKey(t) });
  return list.find((r) => apKey(r) === M.pick) || (list.length === 1 ? list[0] : null);
}
const managerWho = (C, ap) => {
  const m = lc(ap.delegate);
  const ok = same(C.acct, m);
  return { ok, words: ok ? tr("The manager's wallet, so it can sign.") : [tr("Only the manager's wallet, "), C.X.mono(m), ", can sign this. Switch to it in your wallet."] };
};
// Who sends a manager's or a delegate's change: the identity its wallet is
// in, so its leftover can pay; else the wallet as itself.
const senderOf = (id, X, w) => (X.inIdentity(id, w) ? lc(id.principalId) : null);
const handleBy = (X) => (pid) => { const v = X.lookup({ kind: "id", key: lc(pid) }); return v && typeof v === "object" ? displayHandle(v.handle) || null : null; };

export function managedSetForm(C, id) {
  const { S, busy, field, note, X } = C;
  const chip = chips(C);
  if (closedWhy(S)) return shutForm(C, closedWhy(S), X.member(X.inIdentity(id, C.acct)));
  const M = C.f.managedSet || (C.f.managedSet = {});
  const now = X.nodeNow(S);
  const list = managedOf(S, now);
  if (!list.length) return shutForm(C, tr("No one has made a wallet of yours their delegation manager."), X.member(X.inIdentity(id, C.acct)));
  const nameOf = handleBy(X);
  const ap = appointmentOf(C, list, M);
  const who = ap ? managerWho(C, ap) : X.member(X.inIdentity(id, C.acct));
  const anyColl = !!ap && same(ap.collection, X.ALL_COLLECTIONS);
  const coll = ap ? (anyColl ? M.collection || null : lc(ap.collection)) : null;
  const to = String(M.delegate || "").trim();
  const dn = to ? X.addressProblem(to) || (/^0x0{40}$/i.test(to) ? "That's the zero address." : null) : null;
  const use = Number(M.useCase || 0);
  const oneToken = M.tokens === "one";
  const tw = oneToken ? X.tokenWord(M.token || "") : ZERO32;
  const until = ap ? untilField(C, M, now, { cap: Number(ap.expiry) }) : null;
  const stop = holderStop(ap, ap && X.holderRules ? X.holderRules(ap) : "none");
  const sel = h("span", { class: `inp idsel${busy ? " locked" : ""}` }, h("select.v", { disabled: busy, "aria-label": tr("Use"), onchange: (e) => { M.useCase = e.target.value; C.A.rerender(); } },
    h("option", { value: "", selected: !use }, "Choose a use"),
    X.USE_CASES.filter(([n]) => managerWrites(n)).map(([n, nm]) => h("option", { value: String(n), selected: use === n }, nm))));
  const fields = h("div.card.sendcard",
    list.length > 1 ? field(tr("For"), null, managedPick(C, list, M, nameOf)) : h("div.idtarget", h("span.label", tr("For")), h("div.idfull", h("b", holderWords(list[0], nameOf)))),
    stop ? note(stop) : ap ? [
      field(tr("Delegate"), null, addrField(C, M, "delegate", "Delegate"), note(dn ? ["bad", dn] : null), X.lowerNote(to)),
      field(tr("Use"), null, sel),
      field(tr("Collection"), null, anyColl ? h("div.idchips", X.COLLECTIONS.map((c) => chip(M, "collection", c.contract, c.name, null))) : h("p.m0", X.collectionName(ap.collection))),
      field(tr("Tokens"), null, h("div.idchips", chip(M, "tokens", "all", tr("All tokens"), "all"), chip(M, "tokens", "one", tr("One token"), "all")),
        oneToken ? h("span", { class: `inp mt8${busy ? " locked" : ""}` }, h("input.v", { type: "text", inputmode: "numeric", autocomplete: "off", placeholder: tr("Token ID"), "aria-label": tr("Token ID"), value: M.token || "", disabled: busy, oninput: (e) => { M.token = e.target.value.trim(); C.A.rerender(); } })) : null,
        oneToken && M.token && tw === null ? note(["bad", tr("A token ID is a whole number.")]) : null),
      until.node,
      h("p.cap.m0", tr`As their manager you can set delegations such as minting and airdrops, ending by ${daySecText(ap.expiry)}, when your appointment ends. They show as set by you.`),
    ] : null);
  const ready = !!(ap && !stop && to && !dn && managerWrites(use) && coll && (!oneToken || (M.token && tw)) && until.expiry != null);
  const holder = ap ? { scope: ap.scope, holder: ap.holder } : null;
  const body = () => managerSetBody(holder, { collection: coll, delegate: lc(to), useCase: use, token: oneToken ? M.token : null, tokenWord: oneToken ? tw : ZERO32, expiry: until.expiry });
  const sender = ap ? senderOf(id, X, ap.delegate) : null;
  const useName = use ? X.useCaseName(use) : null;
  return {
    fields, ready, blocked: !!stop, who, payer: sender ? { kind: "identity", account: sender } : { kind: "wallet", account: ap ? lc(ap.delegate) : C.acct },
    what: ready ? [X.mono(lc(to)), ` gets ${useName} for ${holderWords(ap, nameOf)}, in ${same(coll, X.ALL_COLLECTIONS) ? "any collection" : X.collectionName(coll)}, until ${daySecText(until.expiry)}.`] : null,
    spec: () => ({ op: "DELEGATION_MANAGER_SET", principal: sender, signer: lc(ap.delegate), body: body() }),
    probe: () => ({ opType: "DELEGATION_MANAGER_SET", principal: sender, signer: ap ? lc(ap.delegate) : C.acct, body: ap ? managerSetBody(holder, { collection: coll || ap.collection, delegate: to && isAddress(to) ? lc(to) : "0x" + "11".repeat(20), useCase: 2, token: null, tokenWord: ZERO32, expiry: Number(ap.expiry) }) : null }),
    check: () => X.checkCard([["holder", ap ? X.tail4(recordKey(ap).holder) : "…", ap ? holderWords(ap, nameOf) : null, true], ["delegate", to ? X.tail4(to) : "…", "the delegate", true], ["useCase", use ? String(use) : "…", useName], ["collection", coll ? X.tail4(coll) : "…", coll ? X.collectionName(coll) : null, true], ["expiry", until && until.expiry != null ? String(until.expiry) : "…", until && until.expiry != null ? `${daySecText(until.expiry)}, 00:00 UTC` : null]]),
  };
}

// A holder's records a manager may remove: use cases 1 to 996, in the
// appointment's collection (any, for a manager of every collection).
export function removable(rows, ap, all) {
  return (rows || []).filter((r) => managerRemoves(r.useCase) && (same(ap.collection, all) || same(r.collection, ap.collection)));
}
const recordPick = (C, rows, picked, choose, label, line) => h("ul.ptpicks", { role: "radiogroup", "aria-label": label }, rows.map((x) => {
  const on = picked === x;
  return h("li", h("button", { type: "button", class: `ptpick${on ? " on" : ""}`, role: "radio", "aria-checked": on ? "true" : "false", disabled: C.busy, onclick: () => { choose(x); C.A.rerender(); } },
    h("span.ptmark", on ? icon("check", "") : null), h("span.ptpm", ...line(x))));
}));
export function managedRevokeForm(C, id) {
  const { S, note, X } = C;
  if (closedWhy(S)) return shutForm(C, closedWhy(S), X.member(X.inIdentity(id, C.acct)));
  const M = C.f.managedRevoke || (C.f.managedRevoke = {});
  const now = X.nodeNow(S);
  const list = managedOf(S, now);
  if (!list.length) return shutForm(C, tr("No one has made a wallet of yours their delegation manager."), X.member(X.inIdentity(id, C.acct)));
  const nameOf = handleBy(X);
  const ap = appointmentOf(C, list, M);
  const who = ap ? managerWho(C, ap) : X.member(X.inIdentity(id, C.acct));
  const stop = holderStop(ap, ap && X.holderRules ? X.holderRules(ap) : "none");
  // the holder's records, from this validator's node
  const holderPath = ap ? (isWalletHolder(ap) ? holderAddress(ap) : lc(ap.holder)) : null;
  const rows = ap && !stop ? X.asked(`xh:${holderPath}`, () => X.answerOf(`${X.ID_API}/delegations/by-holder/${holderPath}?at=head`).then((r) => (r.status === 200 && r.body && Array.isArray(r.body.data) ? r.body.data : "?")), 15000) : undefined;
  const can = Array.isArray(rows) ? removable(rows.filter((x) => !x.expired), ap, X.ALL_COLLECTIONS) : [];
  const key = (r) => JSON.stringify(recordKey(r));
  const r = can.find((x) => key(x) === M.rec) || null;
  const setBy = (x) => (x.setBy && !/^0x0{40}$/i.test(x.setBy) && same(x.setBy, ap.delegate) ? ", set by you" : "");
  const fields = h("div.card.sendcard",
    list.length > 1 ? C.field("For", null, managedPick(C, list, M, nameOf)) : h("div.idtarget", h("span.label", tr("For")), h("div.idfull", h("b", holderWords(list[0], nameOf)))),
    !ap ? null : stop ? note(stop) : rows === undefined ? note(["dim", tr("Reading their delegations…")]) : rows === "?" ? note(["bad", tr("This validator didn't list their delegations. Try again in a moment.")])
      : can.length ? recordPick(C, can, r, (x) => { M.rec = key(x); }, "Their delegations", (x) => [h("b", X.useCaseName(x.useCase)), h("span.sub", `To ${shortOf(x.delegate)}, ${X.collectionName(x.collection)}, ${X.expiryWords(x)}${setBy(x)}`)])
        : note(["dim", tr("They have no delegation you can remove.")]));
  const sender = ap ? senderOf(id, X, ap.delegate) : null;
  return {
    fields, ready: !!(ap && !stop && r), blocked: !!stop, who, payer: sender ? { kind: "identity", account: sender } : { kind: "wallet", account: ap ? lc(ap.delegate) : C.acct },
    what: ap && r ? [tr`The ${X.useCaseName(r.useCase)} delegation from ${holderWords(ap, nameOf)} to `, X.mono(lc(r.delegate)), " ends."] : null,
    spec: () => ({ op: "DELEGATION_MANAGER_REVOKE", principal: sender, signer: lc(ap.delegate), body: recordKey(r) }),
    probe: () => ({ opType: "DELEGATION_MANAGER_REVOKE", principal: sender, signer: ap ? lc(ap.delegate) : C.acct, body: r ? recordKey(r) : ap ? recordKey({ ...ap, useCase: 2 }) : null }),
    check: () => X.checkCard(r ? [["holder", X.tail4(recordKey(r).holder), holderWords(ap, nameOf), true], ["delegate", X.tail4(r.delegate), "the delegate", true], ["useCase", String(r.useCase), X.useCaseName(r.useCase)], ["collection", X.tail4(r.collection), X.collectionName(r.collection), true]] : []),
  };
}

// ---------------------------------------------------------------- Refuse a delegation that names you (DELEGATION_RENOUNCE)
// The records in force that name a wallet of this identity as delegate
// (S.idv.xd). That wallet signs: the chain takes the delegate from its
// signature.
export function namingYou(S) {
  const xd = (S.idv && S.idv.xd) || {};
  return Object.values(xd).flatMap((rows) => (Array.isArray(rows) ? rows : [])).filter((r) => !r.expired);
}
export function refuseForm(C, id) {
  const { S, F, acct, X } = C;
  if (closedWhy(S)) return shutForm(C, closedWhy(S), X.member(X.inIdentity(id, acct)));
  const Rf = C.f.refuse || (C.f.refuse = {});
  const rows = namingYou(S);
  const key = (r) => JSON.stringify(recordKey(r));
  const t = F.target && F.target.refuse ? F.target.refuse : null;
  if (t && Rf.from !== key(t)) Object.assign(Rf, { from: key(t), pick: key(t) });
  const r = rows.find((x) => key(x) === Rf.pick) || (rows.length === 1 ? rows[0] : null);
  const nameOf = handleBy(X);
  const d = r ? lc(r.delegate) : null;
  const who = r ? { ok: same(acct, d), words: same(acct, d) ? tr("The wallet it names, so it can sign.") : [tr("Only the wallet it names, "), X.mono(d), ", can refuse it. Switch to it in your wallet."] } : X.member(X.inIdentity(id, acct));
  if (!rows.length) return shutForm(C, tr("No delegation names a wallet of yours."), who);
  const fields = h("div.card.sendcard",
    recordPick(C, rows, r, (x) => { Rf.pick = key(x); }, "Delegations that name you", (x) => [h("b", tr`${X.useCaseName(x.useCase)} from ${holderWords(x, nameOf)}`), h("span.sub", tr`To your wallet ${shortOf(x.delegate)}, ${X.collectionName(x.collection)}, ${X.expiryWords(x)}`)]),
    h("p.cap.m0", tr("The one who set it can set it again, and you can refuse it again.")));
  const sender = d ? senderOf(id, X, d) : null;
  return {
    fields, ready: !!r, who, payer: sender ? { kind: "identity", account: sender } : { kind: "wallet", account: d || acct },
    what: r ? [tr`The ${X.useCaseName(r.useCase)} delegation from ${holderWords(r, nameOf)} to `, X.mono(d), " ends."] : null,
    spec: () => ({ op: "DELEGATION_RENOUNCE", principal: sender, signer: d, body: recordKey(r) }),
    probe: () => ({ opType: "DELEGATION_RENOUNCE", principal: sender, signer: d || acct, body: r ? recordKey(r) : null }),
    check: () => X.checkCard(r ? [["holder", X.tail4(recordKey(r).holder), holderWords(r, nameOf), true], ["delegate", X.tail4(d), "your wallet", true], ["useCase", String(r.useCase), X.useCaseName(r.useCase)], ["collection", X.tail4(r.collection), X.collectionName(r.collection), true]] : []),
  };
}

// ---------------------------------------------------------------- the reads
// As app.js refresh asks them (`get(name, path, ms, apply, onErr)`), while
// the chain runs the identity extras: each wallet's records as a delegate (GET
// delegations/by-delegate/{w}: the holders it manages and the delegations
// that name it), into S.idv.xd. A handle to take back comes with the
// identity itself (GET identities/{p}'s takeBack).
export function extrasReads(S, get, api) {
  const I = S.idv || {};
  if (!opsOpen(S, EXTRAS_OP) || !I.mine || !I.mine.principalId) return;
  const xd = I.xd || (I.xd = {});
  for (const w of (I.mine.wallets || []).map(lc)) get(`xd:${w}`, `${api}/delegations/by-delegate/${w}?at=head&limit=500`, 30000, (v) => { xd[w] = Array.isArray(v.data) ? v.data : []; }, (e) => { if (e && e.status === 404) xd[w] = []; });
}
// HANDLE_CLAIM's word on a handle with the identity extras (E7): a handle this
// identity released is its own to take back until its cooldown ends.
export const takeBackWords = (hd, until, whenHere) => tr`${displayHandle(hd)} is yours to take back, until ${whenHere(sec(until))}.`;

// ---------------------------------------------------------------- Identity
// A handle given up by a release or a rename, on top of Identity, with
// Take it back, while the identity can.
export function releasedBanner(S, id, can, X) {
  const tb = takeBackOf(id, X.nodeNow(S));
  if (!tb) return null;
  const words = tr`${displayHandle(tb.handle)} is no longer your handle. Only your identity can take it back, until ${X.whenHere(sec(tb.until))}.`;
  return h("div.card.you.idhold", { role: "status" }, icon("info", "g you"), h("div.grow", h("b", words)),
    can ? btn(tr("Take it back"), { href: HANDLE_BACK_PATH, cls: "btn-sm btn-primary" }) : null);
}
// The managers this identity named (its 998 records), each with Cancel;
// the holders its wallets manage, with what a manager can do; and the
// delegations that name its wallets, each with Refuse. `go(path, target)`
// opens a screen with that row chosen. `rows`: the identity's records as
// Identity lists them (identity.js delegationRows).
export function extrasSection(S, id, can, X, rows, go) {
  const now = X.nodeNow(S);
  const nameOf = handleBy(X);
  const mine = managersOf(rows, now);
  const managed = managedOf(S, now);
  const naming = namingYou(S).filter((r) => Number(r.useCase) !== MANAGER);
  const act = (label, path, target, aria) => h("button.idwact.quiet", { type: "button", "aria-label": aria, onclick: () => go(path, target) }, label);
  const whenWords = (r) => (r.counts ? tr`Until ${daySecText(r.expiry)}` : r.expired ? tr("Ended") : tr("No end date within a year, so it manages nothing until you set it again"));
  // an imported appointment never acts; none acts while its holder has signing rules
  const offWords = (r) => (isImported(r) ? tr("Brought over from the old delegation contract. It can't act until you set it again.") : r.counts && X.holderRules && ["ruled", "identity"].includes(X.holderRules(r)) ? tr("Can't act while your signing rules are on.") : null);
  const item = (top, acts, meta, ended, why) => h(ended ? "li.iddi.ended" : "li.iddi", h("div.iddtop", top, acts && acts.length ? h("span.ptacts", acts) : null), h("div.iddmeta", meta.filter(Boolean).map((x, i) => [i ? " · " : "", h("span.nowrap", x)])),
    why ? h("p.cap.m0", why) : null);
  const managers = mine.length
    ? h("ul.ptloans", mine.map((r) => { const off = offWords(r); return item(h("span", h("b.mono", shortOf(r.delegate)), " ", h("span.cap", X.collectionName(r.collection))),
      can && !r.expired ? [act(tr("Cancel manager"), "/identity/delegations/revoke", r, `Cancel the manager ${shortOf(r.delegate)}`)] : [],
      [isImported(r) ? null : whenWords(r), r.scope === "identity" ? tr("Every wallet") : tr`Only ${shortOf(isWalletHolder(r) ? holderAddress(r) : r.holder)}`], !r.counts || !!off, off); }))
    : h("p.cap.m0", tr("No managers. A manager can set delegations such as minting for you, until a date you choose."));
  const managing = managed.length ? [h("h3.idgrouph", tr("You manage")), h("ul.ptloans", managed.map((r) => item(h("span", h("b", holderWords(r, nameOf)), " ", h("span.cap", X.collectionName(r.collection))),
    can ? [act(tr("Add a delegation"), MANAGED_SET_PATH, { managed: r }, `Add a delegation for ${holderWords(r, nameOf)}`), act(tr("Remove one"), MANAGED_REVOKE_PATH, { managed: r }, `Remove a delegation of ${holderWords(r, nameOf)}`)] : [],
    [tr`Until ${daySecText(r.expiry)}`, tr`By your wallet ${shortOf(r.delegate)}`])))] : null;
  const named = naming.length ? [h("h3.idgrouph", tr("Delegations that name you")), h("ul.ptloans", naming.map((r) => item(h("span", h("b", X.useCaseName(r.useCase)), " ", h("span.cap", `from ${holderWords(r, nameOf)}`)),
    can ? [act(tr("Refuse"), REFUSE_PATH, { refuse: r }, `Refuse ${X.useCaseName(r.useCase)} from ${holderWords(r, nameOf)}`)] : [],
    [tr`To your wallet ${shortOf(r.delegate)}`, X.collectionName(r.collection), X.expiryWords(r)])))] : null;
  return h("section.section.idsec",
    h("div.idsechead", h("h2.sechead", tr("Delegation managers")), can ? btn(tr("Appoint a manager"), { href: MANAGER_PATH, cls: "btn-sm btn-ghost", icon: "plus" }) : null),
    h("div.card.idcard.ptcard", managers, managing, named,
      h("p.cap.idnote", tr("A manager can set delegations such as minting and airdrops. It can never give all rights, choose your primary wallet or name another manager. Cancel manager ends it at once."))));
}

// ---------------------------------------------------------------- managers a wallet's leaving frees
// The words over the identity's managers, and over another wallet's, that
// can act again once the signing rules end (rules.js managersNote too).
export const IDENTITY_FREED = "These managers can act for your identity again once its signing rules end.";
export const otherFreed = (w) => `These managers can act for ${shortOf(w)} again once the signing rules end.`;
// P61, "Protected holders: when it ends": while signing rules are on, no
// manager acts for the identity or its wallets. A wallet that leaves is out
// from under them, and when it is the rules' last member they end. So
// before it leaves: its own appointments (wallet scope) while only its
// identity's rules protect it; and when its leaving ends them, the
// identity's and each other wallet's of the identity that has no wallet
// rules of its own. Live ones only: use case 998, set on the chain, in
// term. `st`: { identity, own } as rulesState says the identity's rules
// and the wallet's own wallet rules, `ends` whether its leaving ends the
// identity's, `others` { wallet: rulesState of its own rules } for the
// identity's other wallets. Records are Identity's reads (S.idv.deleg and
// wdeleg, GET delegations/by-holder/{p} and /{w}: an array, undefined while
// asked, "?" when the node didn't answer). `pending`: "reading" or
// "failed" while any read this needs hasn't answered, and then Leave and
// Remove wait (Sign off), so no manager comes free unseen.
export function freedManagers(S, w, st, nowMs) {
  const I = S.idv || {};
  const out = { pending: null, wallet: [], identity: [], others: [] };
  if (st.identity === "reading" || st.identity === "failed") return { ...out, pending: st.identity };
  if (st.identity !== "ruled") return out;
  const W = I.wdeleg || {};
  const live = (r) => appointmentCounts(r, nowMs);
  const states = [];
  const readOf = (v) => (v === undefined ? "reading" : v === "?" ? "failed" : "none");
  // a wallet's own live appointments, while no wallet rules of its own protect it
  const ownOf = (x, own) => {
    states.push(own);
    if (own !== "none") return [];
    const rows = W[lc(x)];
    states.push(readOf(rows));
    return Array.isArray(rows) ? rows.filter((r) => isWalletHolder(r) && live(r)) : [];
  };
  out.wallet = ownOf(w, st.own);
  if (st.ends) {
    states.push(readOf(I.deleg));
    out.identity = Array.isArray(I.deleg) ? I.deleg.filter((r) => !isWalletHolder(r) && live(r)) : [];
    out.others = Object.entries(st.others || {}).filter(([x]) => !same(x, w)).map(([x, own]) => ({ wallet: lc(x), rows: ownOf(x, own) })).filter((o) => o.rows.length);
  }
  out.pending = states.includes("failed") ? "failed" : states.includes("reading") ? "reading" : null;
  return out;
}
// Those managers, each with Cancel (`cancel(r)` opens Revoke a delegation
// with it chosen); while pending, what is being waited for; null for none.
// `o.ownOnly` draws only the leaving wallet's own: on a screen whose own
// list (rules.js managersNote) carries the identity's and the other
// wallets'. It changes the drawing alone: `fr.pending` still counts every
// read, so Sign waits the same.
export function freedManagersCard(fr, collectionName, cancel, busy, o = {}) {
  if (fr.pending) {
    const bad = fr.pending === "failed";
    return h("div.idfreed", h("div", { class: `fnote ${bad ? "bad" : "dim"}` }, icon(bad ? "alert" : "info", "g"),
      h("span", bad ? tr("This validator didn't answer. Try again in a moment.") : tr("Checking which managers this frees…"))));
  }
  const identity = o.ownOnly ? [] : fr.identity, others = o.ownOnly ? [] : fr.others;
  if (!fr.wallet.length && !identity.length && !others.length) return null;
  const row = (r) => h("li.iddi", h("div.iddtop", h("span", h("b.mono", shortOf(r.delegate)), " ", h("span.cap", collectionName(r.collection))),
    busy ? null : h("span.ptacts", h("button.idwact.quiet", { type: "button", "aria-label": tr`Cancel the manager ${shortOf(r.delegate)}`, onclick: () => cancel(r) }, tr("Cancel manager")))),
  h("div.iddmeta", h("span.nowrap", tr`Until ${daySecText(r.expiry)}`)));
  const part = (rows, words) => (rows.length ? [h("p.small", h("b", words)), h("ul.ptloans", rows.map(row))] : null);
  return h("div.idfreed", part(fr.wallet, "These managers can act for this wallet again once it leaves."),
    part(identity, IDENTITY_FREED),
    others.map((x) => part(x.rows, otherFreed(x.wallet))));
}

// ---------------------------------------------------------------- Transactions
// The identity extras' screens in Transactions' Identity group
// (txfamilies.js txEntries), each only where identity.js has it (`o.has`),
// with an identity; the page lists each while the chain runs the operation
// it names. A manager is a delegation for use case 998 (DELEGATION_SET),
// which the chain takes only with the extras, so it is listed only then.
// Each opens empty (`o.startIdentity`). Leaving stays the group's own
// entry (Identity opens this screen in its place).
export function txEntries(S, o = {}) {
  if (o.identity === null || typeof o.has !== "function") return null;
  const e = (route, glyph, name, line, op) => (o.has(route) ? { route, glyph, name, line, op, start: o.startIdentity } : null);
  return { key: "identity", label: tr("Identity"), entries: [
    e(RELEASE_PATH, "x", tr("Release the handle"), tr`Gives up your identity's handle. Only your identity can take it back, for ${coolWords(cooldownMs(S))}. A wallet in the identity signs.`, "HANDLE_RELEASE"),
    opsOpen(S, EXTRAS_OP) ? e(MANAGER_PATH, "key", tr("Appoint a delegation manager"), tr("One wallet that sets delegations such as minting for you, until a date you choose. A wallet in the identity signs."), "DELEGATION_SET") : null,
    e(MANAGED_SET_PATH, "key", tr("Set a delegation as a manager"), tr("For someone who made a wallet of yours their manager. That wallet signs."), "DELEGATION_MANAGER_SET"),
    e(MANAGED_REVOKE_PATH, "stop", tr("Remove a delegation as a manager"), tr("For someone who made a wallet of yours their manager. That wallet signs."), "DELEGATION_MANAGER_REVOKE"),
    e(REFUSE_PATH, "stop", tr("Refuse a delegation"), tr("Ends a delegation that names a wallet of yours. That wallet signs."), "DELEGATION_RENOUNCE"),
  ].filter(Boolean) };
}

// ---------------------------------------------------------------- after signing, and refusals
export const EXTRAS_DONE = {
  HANDLE_RELEASE: ["Handle released.", "Your handle is being released.", "The handle wasn't released."],
  IDENTITY_EXIT: ["The wallet left the identity.", "The wallet is leaving the identity.", "The wallet didn't leave the identity."],
  MANAGER_SET: ["Manager appointed.", "The manager is being appointed.", "The manager wasn't appointed."],
  DELEGATION_MANAGER_SET: ["Delegation set.", "The delegation is being set.", "The delegation wasn't set."],
  DELEGATION_MANAGER_REVOKE: ["Delegation removed.", "The delegation is being removed.", "The delegation wasn't removed."],
  DELEGATION_RENOUNCE: ["Delegation refused.", "The delegation is being refused.", "The delegation wasn't refused."],
};
export const EXTRAS_LABEL = { HANDLE_RELEASE: "Handle", IDENTITY_EXIT: "Wallet", MANAGER_SET: "Manager", DELEGATION_MANAGER_SET: "Delegation", DELEGATION_MANAGER_REVOKE: "Delegation", DELEGATION_RENOUNCE: "Delegation" };
// What a change was, for its page (identity.js describe): null for any
// other change.
export function extrasDescribe(spec, X) {
  const b = spec.body || {};
  switch (spec.op) {
    case "HANDLE_RELEASE": return { op: spec.op, what: displayHandle(b.expectedCurrent) };
    case "IDENTITY_EXIT": return { op: spec.op, what: spec.signer, payer: "wallet" };
    case "DELEGATION_SET": return Number(b.useCase) === MANAGER ? { op: "MANAGER_SET", what: `${shortOf(b.delegate)}, ${X.collectionName(b.collection)}, until ${daySecText(b.expiry)}` } : null;
    case "DELEGATION_MANAGER_SET":
    case "DELEGATION_MANAGER_REVOKE":
    case "DELEGATION_RENOUNCE": return { op: spec.op, what: `${X.useCaseName(b.useCase)} to ${shortOf(b.delegate)}` };
    default: return null;
  }
}
// Appoint a manager while the identity has signing rules (a manager's
// write for it is refused, 0x2122 field 2).
export const MANAGERS_OFF = "A manager can't act while your signing rules are on.";
// The identity extras' refusals in words, by code name (P61's).
export const EXTRAS_WORDS = {
  // 0x2122: no appointment in term, or the holder (or the identity its wallet is in) has signing rules
  NOT_MANAGER: "That wallet isn't their manager, or signing rules protect them, so a manager can't act for them.",
  // IDENTITY_EXIT of a wallet the identity's signing rules name (in force or a change waiting)
  POLICY_ON_MEMBER: "This wallet is listed in the identity's signing rules. It can leave only with the signers those rules ask for.",
  PRIMARY_NOT_BOUND: "A primary address must be a wallet of this identity.",
};
