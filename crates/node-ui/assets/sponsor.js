import { tr } from "./language.js";
// Fee sponsors (rule version 11, P61 "Fee sponsors"): a wallet sets money
// aside to pay the fees of the wallets and identities it lists, for the
// kinds of transaction it chooses, within its limits, until a date. The
// sponsor pays fees only: nobody it lists can move its money, and it can
// end the sponsorship at any time and take back what's left.
//
// The screens:
// - /sponsor/new sets one (FEE_SPONSOR_SET);
// - /sponsor lists the connected wallet's sponsorships;
// - /sponsor/0x… shows one, what it pays for and what's left;
// - /sponsor/0x…/end ends it (FEE_SPONSOR_REVOKE).
// They sign as escrow's screens do, with escrow.js's signScreen: the form
// is checked field by field, the node's draft is checked against it before
// any wallet sees it, and the fee shows as about and at most. Every figure
// comes from the node (GET /api/v1/chain/id/sponsors/…).

import { h, icon, btn, whenHere, short, appTalks } from "./lib.js";
import { levelHandles, matchesHandle, lookupHandle, displayHandle, amount, parseAmount, isAddress, checksumOk, addressWord, units } from "./chain.js";
import { ID_API } from "./identity.js";
import { layout, nodeNow } from "./send.js";
import { askWords } from "./records.js";
import { signScreen, enterScreen, askOnce, readJson, dataOf, opsOf, field, noteOf, textIn, chooseWallet, otherWays, appWindow, timeAnchor } from "./escrow.js";
import { discover } from "./grant.js";

// ---------------------------------------------------------------- the routes
export const SPONSOR_PATH = "/sponsor";
export const NEW_SPONSOR_PATH = "/sponsor/new";
const ONE = /^\/sponsor\/(0x[0-9a-fA-F]{64})(?:\/(end))?$/;
export function sponsorRoute(p) {
  if (p === SPONSOR_PATH || p === NEW_SPONSOR_PATH) return { page: p };
  const m = ONE.exec(String(p || ""));
  return m ? { id: m[1].toLowerCase(), end: !!m[2] } : null;
}
export const isSponsorPath = (p) => !!sponsorRoute(p);
export const hasSponsorScreen = (p) => p === SPONSOR_PATH || p === NEW_SPONSOR_PATH;

// ---------------------------------------------------------------- what the chain says
const DAY_MS = 86_400_000;
// Rule version 11's entry: an allowance ends within maxSponsorMs (0x0651)
// of its setting, and a beneficiary's third failure in a day stops it for
// them until 00:00 UTC (sponsorFailStrikes, 0x0652).
export const MAX_SPONSOR_MS = 365 * DAY_MS;
export const FAIL_STRIKES = 3;
export const MAX_BENEFICIARIES = 8;
export const MAX_OPS = 32;
// The most any cap may be: 2.1e28 base units.
export const CAP_MAX = 21_000_000_000n * 10n ** 18n;
export const MEMBER = { IDENTITY: 1, ADDRESS: 2 };
export const FLAGS = { NONE: 0, FAILURES: 1, FAILURES_AND_TIPS: 5 };
// Fee modes 1 and 2 are refused for these (P61 "Fee modes 1 and 2"): the
// claims, which pay from what they claim; keeping or leaving an identity,
// whose fee can be waived; and a sponsorship's own setting and ending.
export const NOT_SPONSORED = ["0x0903", "0x0905", "0x010d", "0x010e", "0x0a01", "0x0a02"];
// FEE_SPONSOR_SET's and FEE_SPONSOR_REVOKE's types are chain.js's TX_TYPES
// entries (escrow.js's checkEscrowDraft reads them there). The draft
// check's words for each of their fields:
export const SET_SAY = { beneficiaries: "the people it pays for", ops: "the kinds of transaction it pays for", perActionCap: "the most for one transaction", perBeneficiaryCap: "the most for each person", totalCap: "the amount set aside", perBeneficiaryDayCap: "the most for each person each day", perBeneficiaryDayFailCap: "the most for failed transactions", flags: "what it pays for failures and tips", expiresAt: "its end" };
export const REVOKE_SAY = { allowanceId: "the sponsorship it ends" };
const lc = (a) => String(a == null ? "" : a).toLowerCase();
const isId = (x) => /^0x[0-9a-f]{64}$/.test(lc(x));
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const dateOf = (ms) => whenHere(Math.floor(Number(ms) / 1000));
const mono = (a) => h("span.mono", short(a));
const code4 = (n) => `0x${Number(n).toString(16).padStart(4, "0")}`;
export const sponsorOpen = (ops) => !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && o.name === "FEE_SPONSOR_SET"));

// The kinds of transaction an allowance can pay for: what the chain runs
// now, less those it never sponsors, each in plain words, by area.
const AREAS = [["0x01", "Identity"], ["0x03", "Permissions"], ["0x04", "Groups and waves"], ["0x05", "Groups and waves"], ["0x06", "Decisions"], ["0x07", "Ratings and proxy TDH"], ["0x08", "Ratings and proxy TDH"], ["0x09", "Money"], ["0x0b", "Money"]];
export function sponsorable(ops) {
  const list = ops && Array.isArray(ops.ops) ? ops.ops : [];
  const seen = new Set();
  const out = [];
  for (const o of list) {
    if (!o || !Number.isInteger(o.opType)) continue;
    const code = code4(o.opType);
    const words = askWords(code);
    if (seen.has(code) || NOT_SPONSORED.includes(code) || !words) continue;
    seen.add(code);
    const area = (AREAS.find(([p]) => code.startsWith(p)) || [null, "Other"])[1];
    out.push({ code, op: o.opType, words, area });
  }
  return out.sort((a, b) => a.op - b.op);
}

// ---------------------------------------------------------------- the body
// FEE_SPONSOR_SET's body as the draft request sends it: the beneficiaries
// as the chain's set orders them (kind, then value), the operations
// ascending, every amount and the end as decimal strings.
export function setBody(o) {
  const members = [...o.members].map((m) => ({ kind: Number(m.kind), value: lc(m.value) }))
    .sort((a, b) => a.kind - b.kind || (a.value < b.value ? -1 : a.value > b.value ? 1 : 0));
  return {
    beneficiaries: members,
    ops: [...new Set(o.ops.map((c) => (typeof c === "string" ? parseInt(c, 16) : Number(c))))].sort((a, b) => a - b),
    perActionCap: String(o.perAction), perBeneficiaryCap: String(o.perPerson || 0n), totalCap: String(o.total),
    perBeneficiaryDayCap: String(o.perDay || 0n), perBeneficiaryDayFailCap: String(o.failCap || 0n), flags: o.flags, expiresAt: String(o.expiresAt),
  };
}

// One "Pay for" entry: a wallet address, an identity's 64-digit ID, or a
// handle. `look(key)` gives what the node said: an identity's
// { principalId, kind, status }, null for none, "?" when it didn't say,
// undefined while asked. Returns { member, words } or { why } or { wait }.
export function beneficiary(text, sponsor, look) {
  const t = String(text || "").trim();
  if (!t) return { why: tr("Enter a wallet address, an identity's 64-digit ID, or a handle.") };
  const idWords = (d, named) => {
    if (d === undefined) return { wait: true };
    if (d === null) return { why: named ? tr`No identity has the handle ${displayHandle(named)}.` : tr("No identity on the chain has that ID.") };
    if (!d || typeof d !== "object" || !isId(d.principalId) || !matchesHandle(named, d)) return { why: tr("This validator didn't say who that is. Try again in a minute.") };
    if (d.kind !== "person" && d.kind !== "shared") return { why: tr("That isn't a person's identity or a shared wallet.") };
    if (d.status !== "active" && d.status !== "held") return { why: tr("That identity can't sign transactions now, so nothing would use this.") };
    return { member: { kind: MEMBER.IDENTITY, value: lc(d.principalId) }, words: d.handle ? `@${displayHandle(d.handle)}'s ${d.kind === "shared" ? "shared wallet" : "identity"}` : d.kind === "shared" ? "a shared wallet" : "an identity" };
  };
  if (/^0x[0-9a-fA-F]{40}$/.test(t)) {
    if (!checksumOk(t)) return { why: tr("One letter's case is wrong. Check the address where you copied it.") };
    if (/^0x0{40}$/.test(t)) return { why: tr("That's the zero address. Nothing signs from it.") };
    if (lc(t) === lc(sponsor)) return { why: tr("That's this wallet. It pays its own fees already.") };
    return { member: { kind: MEMBER.ADDRESS, value: addressWord(lc(t)) }, words: "a wallet" };
  }
  if (/^0x[0-9a-fA-F]{64}$/.test(t)) return idWords(look(`id:${lc(t)}`));
  const hd = lookupHandle(t);
  if (hd) return idWords(look(`h:${hd}`), hd);
  return { why: tr("Enter a wallet address, an identity's 64-digit ID, or a handle.") };
}

// A cap as typed: its units, 0 for an empty optional one, or why not.
function capOf(text, o = {}) {
  const raw = String(text == null ? "" : text).trim();
  if (!raw && o.optional) return { units: 0n };
  const p = parseAmount(raw);
  if (p.problem) return { why: p.problem };
  if (p.units > CAP_MAX) return { why: tr`At most ${amount(CAP_MAX.toString(), { dp: 0 })}.` };
  if (o.most != null && p.units > o.most) return { why: o.mostWhy };
  return { units: p.units };
}

// The set form, checked field by field before any draft. `f`: { who:
// [{ to }], ops: Set of codes, total, perAction, perPerson, perDay,
// failures, failCap, tips, days }. `o`: { sponsor, now, choices (codes),
// look }. Returns { ok, problems, wait, body, … }.
export function checkSponsor(f, o) {
  const p = {};
  let wait = false;
  const members = [], words = [];
  const rows = f.who || [];
  if (!rows.length) p.who = "Add at least one wallet or identity to pay for.";
  if (rows.length > MAX_BENEFICIARIES) p.who = `At most ${MAX_BENEFICIARIES}.`;
  rows.forEach((r, i) => {
    const b = beneficiary(r.to, o.sponsor, o.look);
    if (b.wait) { wait = true; return; }
    if (b.why) { p[`who${i}`] = b.why; return; }
    if (members.some((m) => m.kind === b.member.kind && m.value === b.member.value)) { p[`who${i}`] = "Each one once."; return; }
    members.push(b.member);
    words[i] = b.words;
  });
  const chosen = [...(f.ops || [])].filter((c) => (o.choices || []).includes(c));
  if (!chosen.length) p.ops = "Choose at least one kind of transaction.";
  else if (chosen.length > MAX_OPS) p.ops = `At most ${MAX_OPS} kinds of transaction.`;
  const total = capOf(f.total);
  if (total.why) p.total = total.why;
  const most = total.units != null ? total.units : null;
  const over = { most, mostWhy: "At most the amount set aside." };
  const perAction = capOf(f.perAction, over);
  if (perAction.why) p.perAction = perAction.why;
  const perPerson = capOf(f.perPerson, { ...over, optional: true });
  if (perPerson.why) p.perPerson = perPerson.why;
  const perDay = capOf(f.perDay, { ...over, optional: !f.tips });
  if (perDay.why) p.perDay = f.tips && !String(f.perDay || "").trim() ? "With tips paid, set a most for each person each day." : perDay.why;
  const failCap = f.failures ? capOf(f.failCap, over) : { units: 0n };
  if (failCap.why) p.failCap = String(f.failCap || "").trim() ? failCap.why : "Set the most for failed transactions, or don't pay for them.";
  if (f.tips && !f.failures) p.tips = "Tips are paid only together with failed transactions.";
  const days = String(f.days || "").trim();
  if (!/^\d{1,3}$/.test(days) || Number(days) < 1 || Number(days) > 365) p.days = "Between 1 and 365 days.";
  // the end: the days asked from the form's anchor (escrow.js timeAnchor),
  // else now, kept inside the chain's year from a draft's start
  const at = o.at != null ? o.at : o.now;
  const expiresAt = p.days ? null : Math.min(at + Number(days) * DAY_MS, at + MAX_SPONSOR_MS - 600_000);
  const flags = f.failures ? (f.tips ? FLAGS.FAILURES_AND_TIPS : FLAGS.FAILURES) : FLAGS.NONE;
  const ok = !wait && !Object.keys(p).length;
  return {
    ok, wait, problems: p, members, words, ops: chosen, flags, expiresAt,
    total: total.units, perAction: perAction.units, perPerson: perPerson.units, perDay: perDay.units, failCap: failCap.units,
    body: ok ? setBody({ members, ops: chosen, perAction: perAction.units, perPerson: perPerson.units, total: total.units, perDay: perDay.units, failCap: failCap.units, flags, expiresAt }) : null,
  };
}

// ---------------------------------------------------------------- the reads
// A sponsorship as the node gives it (GET /v1/sponsors/{id} and
// /v1/sponsors/by-sponsor/{a}), checked; null when it isn't that shape.
export function allowanceOf(d) {
  const amt = (x) => digits(x);
  if (!d || typeof d !== "object" || !isId(d.allowanceId) || !isAddress(String(d.sponsor || "")) || !Array.isArray(d.beneficiaries) || !Array.isArray(d.ops)) return null;
  if (![d.perActionCap, d.perBeneficiaryCap, d.totalCap, d.perBeneficiaryDayCap, d.perBeneficiaryDayFailCap, d.left, d.expiresAt].every(amt)) return null;
  const who = d.beneficiaries.map((b) => (b && (b.kind === "identity" || b.kind === "address") && typeof b.value === "string" ? { kind: b.kind, value: lc(b.value) } : null));
  const ops = d.ops.map((x) => (x && typeof x.code === "string" && /^0x[0-9a-f]{4}$/i.test(x.code) ? lc(x.code) : null));
  if (who.includes(null) || ops.includes(null)) return null;
  const uses = Array.isArray(d.uses) ? d.uses.filter((u) => u && Number.isInteger(u.slot) && digits(u.spent)).map((u) => ({ slot: u.slot, spent: u.spent, daySpent: digits(u.daySpent) ? u.daySpent : "0", dayFailures: Number.isInteger(u.dayFailures) ? u.dayFailures : 0 })) : [];
  return {
    allowanceId: lc(d.allowanceId), sponsor: lc(d.sponsor), who, ops,
    perActionCap: d.perActionCap, perBeneficiaryCap: d.perBeneficiaryCap, totalCap: d.totalCap, perBeneficiaryDayCap: d.perBeneficiaryDayCap, perBeneficiaryDayFailCap: d.perBeneficiaryDayFailCap,
    flags: Number(d.flags) || 0, expiresAt: Number(d.expiresAt), left: d.left, uses,
  };
}
// A page of a wallet's sponsorships (GET /v1/sponsors/by-sponsor/{a}: data
// { sponsor, allowances, complete, asOf } and the list's `next`): its
// allowances, whether the node's index holds all of the wallet's history
// (`complete`), and the cursor for the page after it. "?" when it isn't
// that shape.
export function pageOf(body) {
  const d = body && typeof body === "object" ? body.data : null;
  const xs = Array.isArray(d) ? d : d && Array.isArray(d.allowances) ? d.allowances : null;
  if (!xs) return "?";
  const list = xs.map(allowanceOf);
  if (list.includes(null)) return "?";
  return { list, complete: !(d && d.complete === false), next: body && typeof body.next === "string" && body.next ? body.next : null };
}
const byPage = (a, after) => readJson(`${ID_API}/sponsors/by-sponsor/${lc(a)}${after ? `?after=${encodeURIComponent(after)}` : ""}`)
  .then((r) => (r.status === 404 ? null : r.status === 200 ? pageOf(r.body) : "?"));
const mineOf = (S, A, a) => askOnce(S, A, `sp:${lc(a)}`, () => byPage(a, null), 15000);
const oneOf = (S, A, id) => askOnce(S, A, `spa:${id}`, () => readJson(`${ID_API}/sponsors/${id}?at=head`).then((r) => { const d = dataOf(r); return d === null || d === "?" ? d : allowanceOf(d) || "?"; }), 15000);
// An identity by its ID or its handle, for "Pay for".
function lookFor(S, A) {
  return (key) => {
    if (key.startsWith("id:")) return askOnce(S, A, key, () => readJson(`${ID_API}/identities/${key.slice(3)}?at=head`).then(dataOf), 60000);
    if (key.startsWith("h:t-") && !levelHandles(S.chain)) return null;
    if (key.startsWith("h:")) return askOnce(S, A, key, () => readJson(`${ID_API}/identities/by-handle/${key.slice(2)}?at=head`).then(dataOf), 60000);
    return "?";
  };
}
// A beneficiary in words: a wallet's address, an identity by its handle
// where the node has one.
function whoWords(S, A, b) {
  if (b.kind === "address") return mono("0x" + b.value.slice(-40));
  const d = askOnce(S, A, `id:${b.value}`, () => readJson(`${ID_API}/identities/${b.value}?at=head`).then(dataOf), 60000);
  return d && typeof d === "object" && d.handle ? `@${displayHandle(d.handle)}` : [tr("identity "), mono(b.value)];
}

// ---------------------------------------------------------------- the pages
const LEDE = "Set money aside from this wallet to pay the fees of the wallets and identities you list, for the kinds of transaction you choose, up to the limits you set. You pay their fees only: nobody you list can move your money. You can end it at any time and take back what's left.";
export function sponsorPage(S, A) {
  const r = sponsorRoute(S.path) || { page: SPONSOR_PATH };
  const F = enterScreen(S);
  const main = (kids) => ({ top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "transactions", title: tr("Fees for others") });
  const back = h("div.btns.mt16", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }));
  const ops = opsOf(S, A);
  if (ops === undefined) return main(layout(".idflow", [h("h1.h1", tr("Pay others' fees.")), h("p.lede", tr("Reading the 6529 chain…"))], [], []));
  if (ops === null || ops === "?" || !sponsorOpen(ops)) {
    return main(layout(".idflow", [h("h1.h1", tr("Pay others' fees.")), h("p.lede", ops === "?" ? tr("This validator didn't answer. Try again in a minute.") : tr("The chain doesn't run fee sponsors yet, so nothing can be signed here."))], [back], []));
  }
  if (r.page === NEW_SPONSOR_PATH) return main(signScreen(S, A, [h("h1.h1", tr("Pay others' fees.")), h("p.lede", LEDE)], () => setForm(S, A, ops)));
  if (r.page === SPONSOR_PATH) return main(listView(S, A, F));
  const a = oneOf(S, A, r.id);
  if (!r.end) return main(oneView(S, A, F, r.id, a));
  const head = [h("h1.h1", tr("End this sponsorship.")), h("p.lede", tr("What's left comes back to the wallet that set it up, at once. Fees it already paid stay paid. It can't be undone."))];
  if (a === undefined) return main(layout(".idflow", head, [h("p.cap", tr("Reading it from the chain…"))], []));
  if (a === null || a === "?") return main(layout(".idflow", head, [h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", a === null ? tr("This sponsorship isn't on the chain. It may have ended.") : tr("This validator didn't answer. Try again in a minute.")))), back], []));
  return main(signScreen(S, A, head, () => endForm(S, A, a), `/sponsor/${r.id}`));
}

// /sponsor: the connected wallet's sponsorships.
function listView(S, A, F) {
  const cur = curOf(S);
  const head = [h("h1.h1", tr("Your sponsorships.")), h("p.lede", tr("The money each of this wallet's sponsorships has left to pay others' fees. Open one to see what it pays for, or to end it and take back what's left."))];
  const lay = (body, side) => layout(".idflow", head, body, side || []);
  if (appTalks(S)) return lay(appWindow(S, A, S.path));
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A), otherWays(S, A));
  const first = mineOf(S, A, F.account);
  const add = h("div.btns.mt16", btn(tr("Pay others' fees"), { href: NEW_SPONSOR_PATH }), btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }));
  if (first === undefined) return lay([h("p.cap", tr("Reading this wallet's sponsorships…"))]);
  if (first === null) return lay([h("p.cap", tr("This validator doesn't list sponsorships yet.")), add]);
  if (first === "?") return lay([h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", tr("This validator didn't answer. Try again in a minute.")))), add]);
  // the pages read so far, older ones after "Look further back"
  const key = lc(F.account);
  const more = F.spMore && F.spMore.key === key ? F.spMore : (F.spMore = { key, list: [], next: first.next, busy: false });
  const list = [...first.list, ...more.list];
  const next = more.list.length || more.read ? more.next : first.next;
  const back = next ? h("div.btns.mt16", btn(more.busy ? tr("Reading…") : tr("Look further back"), { cls: "btn-ghost", disabled: more.busy, on: () => {
    more.busy = true;
    A.rerender();
    byPage(key, next).then((pg) => { more.busy = false; more.read = true; if (pg && typeof pg === "object") { more.list.push(...pg.list); more.next = pg.next; } else more.next = null; A.rerender(); }, () => { more.busy = false; A.rerender(); });
  } })) : null;
  const partial = !first.complete ? h("p.cap.mt12", tr("This validator's records of this wallet don't reach back to when sponsorships began, so an older one may be missing here.")) : null;
  if (!list.length) return lay([h("div.card", h("p.statehead", icon("info", "g"), h("span", next ? tr`No sponsorship of ${short(F.account)} among its latest transactions.` : tr`${short(F.account)} pays no one's fees.`))), back, partial, add]);
  const rows = list.map((a) => h("a.card.row.sponsorrow", { href: `/sponsor/${a.allowanceId}`, "data-allowance": a.allowanceId },
    h("span.grow", h("b", tr`${amount(a.left)} of ${amount(a.totalCap)} ${cur} left`), h("br"),
      h("small.dim", `${a.who.length === 1 ? "1 wallet or identity" : tr`${a.who.length} wallets and identities`}, ${a.ops.length === 1 ? "1 kind of transaction" : tr`${a.ops.length} kinds of transaction`}. ${a.expiresAt <= nodeNow(S) ? "Ended" : "Ends"} ${dateOf(a.expiresAt)}.`))));
  return lay([...rows, back, partial, add]);
}

// /sponsor/0x…: one sponsorship, what it pays for and what's left.
function oneView(S, A, F, id, a) {
  const cur = curOf(S);
  const lay = (head, body) => layout(".idflow", head, body, []);
  if (a === undefined) return lay([h("h1.h1", tr("Sponsorship.")), h("p.lede", tr("Reading it from the chain…"))], []);
  if (a === null || a === "?") return lay([h("h1.h1", tr("Sponsorship.")), h("p.lede", a === null ? tr("This sponsorship isn't on the chain. It may have ended or been ended; what was left went back to the wallet that set it up.") : tr("This validator didn't answer. Try again in a minute."))], [h("div.btns", btn(tr("Your sponsorships"), { href: SPONSOR_PATH, cls: "btn-ghost" }))]);
  const over = a.expiresAt <= nodeNow(S);
  const status = `${amount(a.left)} of ${amount(a.totalCap)} ${cur} left. ${over ? "It stopped paying" : "It pays until"} ${dateOf(a.expiresAt)}.`;
  const none = (x, words) => (BigInt(x) === 0n ? "No limit" : words);
  const pays = (a.flags & FLAGS.FAILURES) ? `Paid, up to ${amount(a.perBeneficiaryDayFailCap)} ${cur} a day for each person; after ${FAIL_STRIKES} in a day it stops for them until midnight UTC` : "Not paid: each person pays for their own";
  const rows = [
    h("dt", tr("Pays for")), h("dd", a.who.map((b, i) => [i ? ", " : "", whoWords(S, A, b)])),
    h("dt", tr("When they")), h("dd", a.ops.map((c) => askWords(c) || "another kind of transaction").join("; ")),
    h("dt", tr("Most for one transaction")), h("dd", `${amount(a.perActionCap)} ${cur}`),
    h("dt", tr("Most for each person")), h("dd", none(a.perBeneficiaryCap, `${amount(a.perBeneficiaryCap)} ${cur}`)),
    h("dt", tr("Most for each person each day")), h("dd", none(a.perBeneficiaryDayCap, `${amount(a.perBeneficiaryDayCap)} ${cur}`)),
    h("dt", tr("Failed transactions")), h("dd", pays),
    h("dt", tr("Tips")), h("dd", (a.flags & 4) ? tr("Paid, within each person's daily most") : tr("Not paid")),
    h("dt", tr("Set up by")), h("dd", mono(a.sponsor)),
  ];
  const used = a.uses.length ? h("div.card.mt16", h("span.label", tr("Used so far")), h("dl.kv", a.uses.map((u) => {
    const b = a.who[u.slot];
    return b ? [h("dt", whoWords(S, A, b)), h("dd", tr`${amount(u.spent)} ${cur} in all, ${amount(u.daySpent)} today`)] : null;
  }))) : null;
  const mine = !!F.account && lc(F.account) === a.sponsor;
  const end = mine ? btn(tr("End it"), { href: `/sponsor/${id}/end`, cls: "btn-ghost" }) : F.account ? null : btn(tr("Connect the wallet that set it up to end it"), { href: `/sponsor/${id}/end`, cls: "btn-ghost" });
  return lay([h("h1.h1", tr("Sponsorship.")), h("p.lede", status)], [h("div.card", h("dl.kv", rows)), used, h("div.btns.mt16", end, btn(tr("Your sponsorships"), { href: SPONSOR_PATH, cls: "btn-quiet" })), h("p.cap.mt12", "ID ", h("span.mono", id))]);
}

// ---------------------------------------------------------------- the forms
const FAIL_WHY = `A failed transaction still costs its fee. Paying for a few means a mistake doesn't cost them, and after ${FAIL_STRIKES} in a day it stops paying for that person until midnight UTC.`;
function setForm(S, A, ops) {
  const F = enterScreen(S), f = F.form;
  const acct = lc(F.account), cur = curOf(S), now = nodeNow(S);
  const choices = sponsorable(ops);
  if (!f.who) Object.assign(f, { who: [{ to: "" }], ops: new Set(choices.filter((c) => c.code === "0x0901").map((c) => c.code)), total: "", perAction: "0.10", perPerson: "", perDay: "", failures: true, failCap: "0.05", tips: false, days: "30" });
  const c = checkSponsor(f, { sponsor: acct, now, at: timeAnchor(f, "days", now, F.phase === "idle"), choices: choices.map((x) => x.code), look: lookFor(S, A) });
  const P = c.problems;
  const typed = (k) => String(f[k] == null ? "" : f[k]).trim() !== "";
  const who = f.who.map((r, i) => h("div.idrow",
    field(i === 0 ? tr("Pay for") : tr(`And`), null, textIn(S, A, r, "to", { addr: true, placeholder: tr("0x…, an identity's ID, or a handle"), label: tr`Pay for ${i + 1}` }),
      noteOf("bad", r.to ? P[`who${i}`] : null), c.words[i] ? h("div.fnote.ok", icon("checkc", "g"), h("span", c.words[i])) : null),
    f.who.length > 1 ? h("button.linkbtn", { type: "button", onclick: () => { f.who.splice(i, 1); A.rerender(); } }, tr("Remove")) : null));
  const addWho = f.who.length < MAX_BENEFICIARIES ? h("button.linkbtn", { type: "button", onclick: () => { f.who.push({ to: "" }); A.rerender(); } }, tr("Add another")) : null;
  const areas = [...new Set(choices.map((x) => x.area))];
  const box = (x) => h("label.check", h("input", { type: "checkbox", checked: f.ops.has(x.code), onchange: () => { if (f.ops.has(x.code)) f.ops.delete(x.code); else f.ops.add(x.code); A.rerender(); } }), ` ${x.words}`);
  const opsField = h("div.fld", h("span.fl", h("span.flname", tr("When they")), h("span", tr`${c.ops.length} chosen, up to ${MAX_OPS}`)),
    areas.map((ar) => h("div.opgroup", h("small.dim", ar), choices.filter((x) => x.area === ar).map(box))), noteOf("bad", P.ops));
  const tipBox = h("label.check", h("input", { type: "checkbox", checked: !!f.tips, disabled: !f.failures, onchange: () => { f.tips = !f.tips; A.rerender(); } }), tr(" Pay tips they add"));
  const fields = h("div.card.sendcard", who, addWho, noteOf("bad", P.who), opsField,
    field(tr("Set aside"), h("span", cur), textIn(S, A, f, "total", { numeric: true, placeholder: "0.00", label: tr("Set aside") }), noteOf("bad", typed("total") ? P.total : null), noteOf("dim", tr("Leaves this wallet now. What's left comes back when it ends, or when you end it."))),
    field(tr("Most for one transaction"), h("span", cur), textIn(S, A, f, "perAction", { numeric: true, label: tr("Most for one transaction") }), noteOf("bad", P.perAction), noteOf("dim", tr("A transaction whose fee could be more is turned away before it costs anything."))),
    field(tr("Most for each person"), h("span", `${cur}, optional`), textIn(S, A, f, "perPerson", { numeric: true, placeholder: tr("No limit"), label: tr("Most for each person") }), noteOf("bad", P.perPerson)),
    field(tr("Most for each person each day"), h("span", f.tips ? cur : `${cur}, optional`), textIn(S, A, f, "perDay", { numeric: true, placeholder: f.tips ? "0.00" : tr("No limit"), label: tr("Most for each person each day") }), noteOf("bad", P.perDay), noteOf("dim", tr("Starts again at midnight UTC."))),
    h("div.fld", h("label.check", h("input", { type: "checkbox", checked: !!f.failures, onchange: () => { f.failures = !f.failures; if (!f.failures) f.tips = false; A.rerender(); } }), tr(" Pay for failed transactions too")),
      f.failures ? field(tr("Up to, for each person each day"), h("span", cur), textIn(S, A, f, "failCap", { numeric: true, label: tr("Most for failed transactions") }), noteOf("bad", P.failCap)) : null,
      noteOf("dim", FAIL_WHY)),
    h("div.fld", tipBox, noteOf("bad", P.tips), noteOf("dim", tr("A tip can get a transaction in sooner when blocks are full. To pay tips, set a most for each person each day."))),
    field(tr("Ends"), h("span", tr("days from now")), textIn(S, A, f, "days", { numeric: true, label: tr("Ends in days") }), noteOf("bad", P.days), c.expiresAt ? noteOf("dim", tr`It pays until ${dateOf(c.expiresAt)}. What's left comes back to you then.`) : null));
  const n = c.members.length;
  return {
    ok: c.ok, fields, warnings: [], amount: c.total, payer: acct, anchor: { f, key: "days" },
    what: c.ok ? `${amount(c.total.toString())} ${cur} leaves this wallet now to pay the fees of ${n === 1 ? "1 wallet or identity" : `${n} wallets and identities`}, up to ${amount(c.perAction.toString())} ${cur} a transaction, until ${dateOf(c.expiresAt)}. What's left comes back to you then, or when you end it.` : null,
    spec: () => ({ op: "FEE_SPONSOR_SET", principal: null, signer: acct, body: c.body, say: SET_SAY }),
    check: () => setCheck(c, cur),
  };
}

// The "Check this in your wallet" rows for a sponsorship, in the order the
// wallet lists the body: each beneficiary (its kind, and the end of its
// value), each kind of transaction as the number the wallet writes, every
// cap, the flags and the end (M3).
function setCheck(c, cur) {
  const b = c.body;
  const n = b.beneficiaries.length, k = b.ops.length;
  const of = new Map(c.members.map((m, i) => [`${m.kind}:${m.value}`, c.words[i]]));
  const money = (units) => `${amount(units.toString())} ${cur}`;
  const cap = (key, units, some, none) => [key, units.toString(), units === 0n ? none : `${money(units)} ${some}`];
  return [
    ["beneficiaries", null, n === 1 ? "the 1 wallet or identity you listed, below" : `the ${n} wallets and identities you listed, each below`],
    ...b.beneficiaries.flatMap((m) => {
      const id = m.kind === MEMBER.IDENTITY;
      const who = id ? of.get(`${m.kind}:${m.value}`) || "an identity" : `the wallet ${short(`0x${m.value.slice(-40)}`)}`;
      return [["kind", String(m.kind), id ? "an identity" : "a wallet"], ["value", m.value.slice(-8), who, true]];
    }),
    ["ops", null, k === 1 ? "the 1 kind of transaction you chose, below as its number" : `the ${k} kinds of transaction you chose, each below as its number`],
    ...b.ops.map((op) => { const w = askWords(code4(op)); return ["ops", String(op), w ? `when they ${w}` : "a kind of transaction you chose"]; }),
    cap("perActionCap", c.perAction, "for one transaction", "no most for one transaction"),
    cap("perBeneficiaryCap", c.perPerson, "for each person", "0: no most for each person"),
    cap("totalCap", c.total, "set aside", "nothing set aside"),
    cap("perBeneficiaryDayCap", c.perDay, "for each person each day", "0: no most for each person each day"),
    cap("perBeneficiaryDayFailCap", c.failCap, "of failed transactions for each person each day", "0: failed transactions not paid"),
    ["flags", String(c.flags), c.flags === FLAGS.NONE ? "failed transactions not paid" : c.flags === FLAGS.FAILURES ? "failed transactions paid" : "failed transactions and tips paid"],
    ["expiresAt", String(c.expiresAt), `the end, ${dateOf(c.expiresAt)}`],
  ];
}

function endForm(S, A, a) {
  const F = enterScreen(S);
  const acct = lc(F.account), cur = curOf(S);
  const facts = h("dl.kv", h("dt", tr("Left")), h("dd", `${amount(a.left)} of ${amount(a.totalCap)} ${cur}`), h("dt", tr("Pays until")), h("dd", dateOf(a.expiresAt)), h("dt", tr("Set up by")), h("dd", mono(a.sponsor)));
  if (acct !== a.sponsor) return { ok: false, fields: h("div.card.sendcard", facts, noteOf("bad", tr`Only the wallet that set it up can end it. Connect ${short(a.sponsor)}.`)), spec: () => null, check: () => [] };
  return {
    ok: true, fields: h("div.card.sendcard", facts), warnings: [], amount: null, payer: acct,
    what: tr`${amount(a.left)} ${cur} comes back to this wallet at once, and it pays no more fees. Fees it already paid stay paid.`,
    spec: () => ({ op: "FEE_SPONSOR_REVOKE", principal: null, signer: acct, body: { allowanceId: a.allowanceId }, say: REVOKE_SAY }),
    check: () => [["allowanceId", a.allowanceId.slice(-4), "this sponsorship", true]],
  };
}

// ---------------------------------------------------------------- the Transactions page's entries
// Each entry is listed only once /ops says the chain runs its operation
// (`ops`), so the page never offers a screen that can only say it doesn't
// run yet; while /ops is unknown none is listed.
export function sponsorEntries(has = hasSponsorScreen, ops = null) {
  const runs = (...names) => !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && names.includes(o.name)));
  return [
    runs("FEE_SPONSOR_SET") && has(NEW_SPONSOR_PATH) ? { route: NEW_SPONSOR_PATH, glyph: "coins", name: "Pay others' fees", line: tr("Set money aside to pay the fees of wallets and identities you choose. Your wallet signs."), open: true } : null,
    runs("FEE_SPONSOR_SET", "FEE_SPONSOR_REVOKE") && has(SPONSOR_PATH) ? { route: SPONSOR_PATH, glyph: "history", name: "Your sponsorships", line: tr("What each one has left, and ending one to take it back. Your wallet signs."), open: true } : null,
  ].filter(Boolean);
}
