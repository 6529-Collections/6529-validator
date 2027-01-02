import { tr } from "./language.js";
// Pay several people at once (rule version 18, P61 "Batch payments"): one
// wallet pays up to 32 addresses in one transaction, all or nothing. Each
// payment lands as a transfer from that wallet would: at once to an
// address that has used the 6529 chain, or below the least held amount;
// otherwise it waits for that address to claim it, and comes back after
// 30 days if nobody does (held.js).
//
// The screen takes a row per payment (an address or a handle, and an
// amount), or a pasted list, one payment a line. It checks every line
// before any draft: the address, each address once, never this wallet, an
// amount of at least the smallest unit. It says for each row whether the
// payment arrives at once or waits until a date, from the node's held
// read, and refuses a batch that would pass a waiting limit. Before Sign,
// it shows every address this wallet hasn't paid before in full, and asks
// whether they're right (as Send does for one). The node drafts the
// payment (escrow.js's signScreen), this page checks the draft output by
// output against the rows before any wallet sees it, and shows the fee as
// about and at most, and who pays it. The chain wants the payments in
// address order; the page sorts them and says so.

import { h, icon, btn, short, whenHere, dayDate } from "./lib.js";
import { testHandleFormat, levelHandles, paymentAddress, lookupHandle, displayHandle, amount, parseAmount, isAddress, checksumOk, TX_TYPES } from "./chain.js";
import { ID_API } from "./identity.js";
import { layout, nodeNow, handleWords } from "./send.js";
import { signScreen, enterScreen, askOnce, readJson, dataOf, opsOf, field, noteOf, textIn, isBusy } from "./escrow.js";
import { heldFacts, EXPIRY_MS, fullAddress } from "./held.js";

// ---------------------------------------------------------------- the routes
export const BATCH_PATH = "/pay";
export const isBatchPath = (p) => p === BATCH_PATH;
export const hasBatchScreen = (p) => p === BATCH_PATH;

// ---------------------------------------------------------------- what the chain says
// CE's most outputs of one batch, and the most the payments may add up to:
// BALANCE_TRANSFER's bound, 2.1e28 base units (P61 "Batch payments", step 6).
export const MAX_OUTPUTS = 32;
export const MAX_SUM = 21_000_000_000n * 10n ** 18n;
// BATCH_TRANSFER's EIP-712 types are chain.js's TX_TYPES row, the one
// table read against chain-tx's schema.rs; the draft check takes the
// currency, then the payments, each field by field, and says them in
// these words.
export const BATCH_TYPE = TX_TYPES.BATCH_TRANSFER;
export const BATCH_SAY = { assetId: "the currency", outputs: "the payments" };
export const batchOpen = (ops) => !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && o.name === "BATCH_TRANSFER"));

const ZERO20 = "0x" + "0".repeat(40);
// Send (transactions.js SEND_PATH), for one payment at a time
const SEND = "/transactions/send";
const lc = (a) => String(a == null ? "" : a).toLowerCase();
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const dateOf = (ms) => whenHere(Math.floor(Number(ms) / 1000));
const people = (n) => (n === 1 ? "1 person" : `${n} people`);
const payments = (n) => (n === 1 ? "1 payment" : `${n} payments`);

// ---------------------------------------------------------------- a pasted list
// A pasted list, one payment a line: an address or a handle, then its
// amount, apart by a comma, a semicolon, a tab or spaces ("0x12…ab, 25",
// or a handle, a space and 1250.50). Blank lines are passed over. An
// amount with a thousands comma is refused here: in a list, "1,500"
// could be a separator or fifteen hundred. Returns { rows, problems }
// with each problem's line number, from 1; a list of more than 32 is
// refused whole.
export function parseList(text) {
  const rows = [], problems = [];
  String(text == null ? "" : text).split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    const m = /^(\S+?)\s*[,;\t ]\s*(\S.*)$/.exec(line);
    if (!m) return problems.push({ line: i + 1, why: "Write an address or a handle, then its amount." });
    const amt = m[2].trim();
    if (amt.includes(",")) return problems.push({ line: i + 1, why: "Write the amount without commas: 1500, not 1,500." });
    rows.push({ to: m[1], amount: amt, line: i + 1 });
  });
  if (rows.length > MAX_OUTPUTS) return { rows: [], problems: [{ line: null, why: `This list has ${rows.length}. One batch pays at most ${MAX_OUTPUTS}: split it into two batches.` }] };
  return { rows, problems };
}

// ---------------------------------------------------------------- the rows, checked
// One row's recipient: an address (its letters' case right where it has
// mixed case, not the zero address) or a handle the node names an
// identity's primary wallet for. `look(handle)` gives the node's identity
// ({ primary, wallets, … }), false or null for none, "?" when it didn't
// say, undefined while asked. Returns { to, via } or { why } or { wait }.
export function recipientOf(text, look, tests = true) {
  const t = String(text || "").trim();
  if (!t) return { why: "Enter an address or a handle." };
  if (/^0x/i.test(t)) {
    if (!isAddress(t)) return { why: "An address is 0x and 40 characters, digits and a to f." };
    if (!checksumOk(t)) return { why: "One letter's case is wrong. Check the address where you copied it." };
    if (lc(t) === ZERO20) return { why: "That's the zero address. Nobody can use what's sent there." };
    return { to: lc(t) };
  }
  const hd = lookupHandle(t, tests);
  if (!hd && tests && /^@?t-/i.test(t)) return { why: testHandleFormat() };
  if (!hd) return { why: "An address is 0x and 40 characters. A handle is 3 to 15 letters, digits or underscores." };
  const id = look(hd);
  if (id === undefined) return { wait: true };
  if (id === null || id === false) return { why: tr`No identity has the handle ${displayHandle(hd)}.` };
  const to = paymentAddress(hd, id);
  if (!to) return { why: "This validator didn't say where that handle goes. Try again in a moment." };
  return { to, via: { handle: hd, identity: id } };
}

// The rows checked before any draft, each on its own: its recipient, each
// address once, never the sending wallet, an amount of at least the
// smallest unit; then 1 to 32 payments and their total at most 2.1e28.
// `o`: { sender, look, assetId }. Returns { ok, wait, checking (by row:
// its handle still being read), problems: { to<i>, amount<i>, rows },
// outputs (by row, null where the row isn't right), sorted (the payments
// in the chain's order), total, body }.
export function checkBatch(rows, o) {
  const p = {};
  const used = (rows || []).map((r, i) => ({ r, i })).filter(({ r }) => String(r.to || "").trim() || String(r.amount || "").trim());
  const outputs = (rows || []).map(() => null);
  const checking = (rows || []).map(() => false);
  let wait = false;
  const first = new Map();
  for (const { r, i } of used) {
    const who = recipientOf(r.to, o.look || (() => "?"), o.testHandles);
    const amt = parseAmount(r.amount);
    if (who.wait) wait = checking[i] = true;
    else if (who.why) p[`to${i}`] = who.why;
    else if (who.to === lc(o.sender)) p[`to${i}`] = "That's this wallet. A batch pays others.";
    else if (first.has(who.to)) p[`to${i}`] = `Payment ${first.get(who.to) + 1} already pays ${short(who.to)}. Each address once: put them together.`;
    if (amt.problem) p[`amount${i}`] = amt.problem === "At most 18 decimal places." ? "At most 18 decimal places: the smallest amount is 0.000000000000000001." : amt.problem;
    if (who.to && !p[`to${i}`]) first.set(who.to, i);
    if (who.to && !p[`to${i}`] && !amt.problem) outputs[i] = { to: who.to, amount: amt.units, via: who.via || null };
  }
  if (!used.length) p.rows = "Add at least one payment.";
  else if (used.length > MAX_OUTPUTS) p.rows = `At most ${MAX_OUTPUTS} payments in one batch.`;
  const good = outputs.filter(Boolean);
  const total = good.reduce((s, x) => s + x.amount, 0n);
  if (total > MAX_SUM) p.rows = "The payments add up to more than one transaction can move.";
  const sorted = [...good].sort((a, b) => (a.to < b.to ? -1 : a.to > b.to ? 1 : 0));
  const ok = !wait && !Object.keys(p).length && good.length === used.length && good.length > 0;
  return { ok, wait, checking, problems: p, outputs, sorted, total, body: ok ? batchBody(o.assetId, sorted) : null };
}

// BATCH_TRANSFER's body as the draft request sends it: the currency, then
// the payments in address order (the chain refuses any other order),
// amounts as decimal strings.
export function batchBody(assetId, outputs) {
  const rows = outputs.map((x) => ({ to: lc(x.to), amount: String(x.amount) }));
  rows.sort((a, b) => (a.to < b.to ? -1 : a.to > b.to ? 1 : 0));
  return { assetId: lc(assetId), outputs: rows };
}

// ---------------------------------------------------------------- arrives at once, or waits
// What happens to each payment at its recipient, from the node's held
// reads (held.js heldFacts): `facts(a)` gives an address's, undefined
// while asked, null or "?" when the node didn't say. `sender`'s read
// counts what this wallet already has waiting. Returns per payment
// { state, until?, words, kind } and the batch's { block, why } when it
// would pass a waiting limit. States: "at_once" (it has used the chain,
// or the amount is under the least held), "waits" (until a date),
// "unknown", "asking", "full" (the address can't take one more), and
// "off" where the rules hold nothing. A payment whose address the node
// didn't say may wait, so it counts against this wallet's limit, and the
// batch waits for the wallet's own read whenever any payment may wait.
export function holdsOf(outputs, facts, sender, now, cur) {
  const F = facts(sender);
  let waiting = 0, unknown = 0, asking = false;
  const each = outputs.map((x) => {
    if (!x) return null;
    const R = facts(x.to);
    if (R === undefined || F === undefined) { asking = true; return { state: "asking", kind: "dim", words: tr("Checking whether this address has used the 6529 chain…") }; }
    if (!R || typeof R !== "object") { unknown += 1; return { state: "unknown", kind: "dim", words: tr("This validator didn't say whether this address has used the 6529 chain. If it never has, this payment waits for its claim.") }; }
    if (!R.holdsNow) return { state: "off", kind: "ok", words: tr("Arrives at once.") };
    if (R.usedChain) return { state: "at_once", kind: "ok", words: tr("Arrives at once.") };
    if (R.minPending && x.amount < BigInt(R.minPending)) return { state: "at_once", kind: "ok", words: tr`Arrives at once: under ${amount(R.minPending, { dp: 0 })} ${cur} never waits.` };
    if (R.counts.asRecipient >= R.counts.recipientLimit) return { state: "full", kind: "bad", words: tr`${short(x.to)} already has ${R.counts.recipientLimit} payments waiting to be claimed. Leave it out until some are claimed or come back.` };
    waiting += 1;
    const until = now + (R.expiryMs || EXPIRY_MS);
    return { state: "waits", until, kind: "warn", words: tr`Waits for them to claim it until ${dateOf(until)}. If they don't, it comes back to you.` };
  });
  let why = null;
  const may = waiting + unknown;
  if (each.some((x) => x && x.state === "full")) why = tr("One of the addresses can't take another waiting payment.");
  else if (may > 0 && F !== undefined && (!F || typeof F !== "object")) why = tr("This validator didn't say how many payments this wallet already has waiting to be claimed, so it can't tell whether this batch fits. Try again in a minute.");
  else if (F && typeof F === "object" && F.counts.asSender + may > F.counts.limit) {
    const room = Math.max(0, F.counts.limit - F.counts.asSender);
    why = `This wallet can have ${F.counts.limit} payments waiting to be claimed, and has ${F.counts.asSender}. This batch ${unknown ? "could" : "would"} add ${may}; ${room === 0 ? "none fits" : `only ${room} ${room === 1 ? "fits" : "fit"}`}. Pay fewer new addresses, or wait until some are claimed or come back.`;
  }
  return { each, waiting, unknown, block: asking || !!why, why };
}

// ---------------------------------------------------------------- the page
const HEAD = [h("h1.h1", "Pay several people at once."), h("p.lede", "Up to 32 payments from this wallet in one transaction, with one fee. Either every payment goes through or none does. Your wallet signs, and it can't be undone.")];
export function batchPage(S, A) {
  enterScreen(S);
  const main = (kids) => ({ top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "transactions", title: tr("Pay several people") });
  const back = h("div.btns.mt16", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }));
  const ops = opsOf(S, A);
  if (ops === undefined) return main(layout(".idflow", HEAD, [h("p.cap", tr("Reading the 6529 chain…"))], []));
  if (ops === null || ops === "?" || !batchOpen(ops)) {
    const send = ops === "?" ? back : h("div.btns.mt16", btn(tr("Send"), { href: SEND }), btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }));
    return main(layout(".idflow", HEAD, [h("p.cap", ops === "?" ? tr("This validator didn't answer. Try again in a minute.") : tr("The chain doesn't take payments to several people at once yet. Send to one at a time from Send.")), send], []));
  }
  return main(signScreen(S, A, HEAD, () => batchForm(S, A, ops)));
}

// Whether this wallet has paid each address before, as Send tells it: a
// payment of it still waiting there (its held read's yourWaitingSends), or
// for this validator's own wallet, the node's last transfer to it
// (GET /api/v1/address/{a}: last_sent). `facts(a)` and `info(a)` give
// those reads (undefined while asked). Returns by row { before, note }:
// `before` true when it has, false when the page can't see that it has,
// undefined while asked.
export function paidBefore(outputs, facts, info, sender, own) {
  const F = facts(sender);
  const waitingTo = new Set(F && typeof F === "object" ? F.yourWaitingSends.map((x) => x.recipient) : []);
  return outputs.map((x) => {
    if (!x) return null;
    if (waitingTo.has(x.to)) return { before: true, note: ["ok", tr("A payment from this wallet already waits for this address.")] };
    if (!own) return { before: F === undefined ? undefined : false, note: null };
    const v = info(x.to);
    if (v === undefined) return { before: undefined, note: null };
    if (v && typeof v === "object" && Number(v.last_sent) > 0) return { before: true, note: ["ok", tr`You sent to this address on ${dayDate(Math.floor(Number(v.last_sent) / 86_400_000))}.`] };
    return { before: false, note: v && typeof v === "object" ? ["dim", tr("You haven't sent to this address before.")] : null };
  });
}

// The node's reads this screen asks: a handle's identity, and an
// address's held facts.
const handleLook = (S, A) => (hd) => askOnce(S, A, `bh:${hd}`, () => readJson(`${ID_API}/identities/by-handle/${hd}?at=head`).then(dataOf), 60000);
const heldLook = (S, A) => (a) => askOnce(S, A, `bf:${lc(a)}`, () => readJson(`${ID_API}/held/${lc(a)}?at=head`).then((r) => { const d = dataOf(r); return d === null || d === "?" ? d : heldFacts(d) || "?"; }), 15000);
// This validator's own wallet's last transfer to an address.
const addressLook = (S, A) => (a) => askOnce(S, A, `ba:${lc(a)}`, () => readJson(`/api/v1/address/${lc(a)}`).then((r) => (r.status === 200 && r.body && typeof r.body === "object" ? r.body : "?")), 60000);

// The card Sign shows before the wallet opens (signScreen's `confirm`),
// asking whether the new addresses are right: each in full, in groups of
// four, as Send shows one, in the page's order under its payment's number
// and amount (`list`: { at, to, words }). Yes signs; Change goes back to
// the form.
function newAddressCard(list, own, name, yes, no) {
  return h("div.card.replacecard", { role: "group", "data-addrcheck": "" },
    h("p.statehead", icon("alert", "g you"), h("b", list.length === 1 ? tr("Is this the right address?") : tr("Are these the right addresses?"))),
    h("p.small", own ? tr`This wallet hasn't sent to ${list.length === 1 ? "it" : "them"} before. Check every character against where you got ${list.length === 1 ? "it" : "them"}.` : tr`This page can't see whether this wallet has sent to ${list.length === 1 ? "it" : "them"} before. Check every character against where you got ${list.length === 1 ? "it" : "them"}.`),
    list.map((x) => [h("p.small.mt12", { "data-pay": "" }, tr`Payment ${x.at} · ${x.words}`), h("p.mono", { "data-full": "" }, fullAddress(x.to))]),
    h("div.btns.mt16", btn(tr`Yes, sign in ${name}`, { on: yes }), btn(list.length === 1 ? tr("Change it") : tr("Change them"), { cls: "btn-ghost", on: no })));
}

function batchForm(S, A, ops) {
  const F = enterScreen(S), f = F.form;
  if (!f.rows) Object.assign(f, { rows: [{ to: "", amount: "" }, { to: "", amount: "" }], paste: "", pasting: false, pasted: null });
  const acct = lc(F.account), cur = curOf(S), now = nodeNow(S);
  // nothing on the form changes while the wallet is open (M1)
  const busy = isBusy(F);
  const c = checkBatch(f.rows, { sender: acct, look: handleLook(S, A), testHandles: levelHandles(S.chain), assetId: ops.currencyAsset || "" });
  const P = c.problems;
  const hold = holdsOf(c.outputs, heldLook(S, A), acct, now, cur);
  const own = !!(S.awards && acct === lc(S.awards.account));
  const before = paidBefore(c.outputs, heldLook(S, A), addressLook(S, A), acct, own);
  const note = (kind, words, extra = {}) => h("div", { class: `fnote ${kind}`, ...extra }, icon(kind === "ok" ? "checkc" : kind === "bad" ? "alert" : "info", "g"), h("span", words));
  const rowNote = (x, i) => {
    if (c.checking[i]) return note("dim", "Checking that handle…");
    if (!x) return null;
    const hd = hold.each[i], b = before[i];
    return [x.via ? note("ok", handleWords(x.via.handle, x.via.identity)) : null,
      b && b.note ? note(b.note[0], b.note[1]) : null,
      hd ? note(hd.kind === "warn" ? "dim" : hd.kind, hd.words, { "data-hold": hd.state }) : null];
  };
  const link = (words, on) => h("button.linkbtn", { type: "button", disabled: busy, onclick: busy ? null : on }, words);
  const rows = f.rows.map((r, i) => h("div.idrow", { "data-row": String(i + 1) },
    field(tr`Payment ${i + 1}`, null, textIn(S, A, r, "to", { addr: true, placeholder: tr("0x… or a handle"), label: tr`Payment ${i + 1}: address or handle` }), noteOf("bad", r.to ? P[`to${i}`] : null)),
    field(tr("Amount"), h("span", cur), textIn(S, A, r, "amount", { numeric: true, placeholder: "0.00", label: tr`Payment ${i + 1}: amount` }), noteOf("bad", r.amount ? P[`amount${i}`] : null)),
    rowNote(c.outputs[i], i),
    f.rows.length > 1 ? link("Remove", () => { f.rows.splice(i, 1); A.rerender(); }) : null));
  const add = f.rows.length < MAX_OUTPUTS ? link("Add a payment", () => { f.rows.push({ to: "", amount: "" }); A.rerender(); }) : null;
  // a pasted list replaces the rows only when every line of it is right (M3)
  const use = () => {
    const L = parseList(f.paste);
    f.pasted = L.problems;
    if (!L.problems.length && L.rows.length) { f.rows = L.rows.map((x) => ({ to: x.to, amount: x.amount })); f.pasting = false; }
    A.rerender();
  };
  const paste = f.pasting
    ? h("div.fld", h("span.fl", h("span.flname", tr("Paste a list")), h("span", tr("one payment a line: address or handle, then amount"))),
      h("span.inp", h("textarea.v.mono", { rows: "6", autocomplete: "off", autocapitalize: "off", spellcheck: "false", readonly: busy, placeholder: "0x1234…abcd, 25\n@handle, 120.50", "aria-label": tr("Paste a list"), oninput: (ev) => { f.paste = ev.target.value; } }, f.paste || "")),
      f.pasted && f.pasted.length ? h("div.fnote.bad", { "data-pasted": "" }, icon("alert", "g"), h("span", [...f.pasted.map((x) => (x.line ? `Line ${x.line}: ${x.why}` : x.why)), "Nothing was changed."].join(" "))) : null,
      h("div.btns", btn(tr("Use this list"), { cls: "btn-ghost btn-sm", disabled: busy, on: use }),
        btn(tr("Close"), { cls: "btn-quiet btn-sm", disabled: busy, on: () => { f.pasting = false; f.pasted = null; A.rerender(); } })))
    : link("Paste a list", () => { f.pasting = true; A.rerender(); });
  const n = c.sorted.length;
  const sum = n ? h("p.idfee", { "data-total": "" }, `${payments(n)}, ${amount(c.total)} ${cur} in all.`) : null;
  // the addresses this wallet hasn't paid before, asked about at Sign, before
  // the wallet opens (H1, signScreen's confirm): once for these payments, so
  // any change to them asks again
  const fresh = c.ok ? c.outputs.map((x, i) => (x && before[i] && before[i].before === false ? { at: i + 1, to: x.to, words: `${amount(x.amount)} ${cur}` } : null)).filter(Boolean) : [];
  const reading = c.ok && c.sorted.some((x) => { const b = before[c.outputs.indexOf(x)]; return !b || b.before === undefined; });
  const name = (F.wallet && F.wallet.info && F.wallet.info.name) || "your wallet";
  const confirm = c.ok && fresh.length && !reading ? { key: JSON.stringify(c.body), card: (yes, no) => newAddressCard(fresh, own, name, yes, no) } : null;
  const fields = h("div.card.sendcard", rows, h("div.btns", add, paste), noteOf("bad", P.rows), noteOf("bad", hold.why), sum);
  // what happens: each payment counted by where it lands (H2)
  const atOnce = hold.each.filter((x) => x && (x.state === "at_once" || x.state === "off")).length;
  const waits = hold.each.filter((x) => x && x.state === "waits");
  const unknown = hold.each.filter((x) => x && x.state === "unknown").length;
  const last = waits.length ? Math.max(...waits.map((x) => x.until)) : null;
  const lands = atOnce === n ? [" Each arrives at once."] : [
    atOnce ? ` ${atOnce} ${atOnce === 1 ? "arrives" : "arrive"} at once.` : null,
    waits.length ? ` ${waits.length} ${waits.length === 1 ? "waits" : "wait"} to be claimed until ${dateOf(last)}, and ${waits.length === 1 ? "comes" : "come"} back to you if not.` : null,
    unknown ? ` ${unknown} may wait to be claimed: this validator didn't say whether ${unknown === 1 ? "that address has" : "those addresses have"} used the 6529 chain.` : null,
  ].filter(Boolean);
  const what = c.ok ? [tr`You pay ${people(n)} ${amount(c.total)} ${cur} in all, in one transaction.`, ...lands, tr(" If one can't be paid, none is, and the fee is still charged.")] : null;
  const tail = (a) => a.slice(-4);
  // the table the wallet's request is read against: while the wallet is
  // open, from the draft it was sent; each payment named as the page has it
  // and in the chain's order (M2)
  const drafted = F.draft && F.draft.typedData && F.draft.typedData.message && F.draft.typedData.message.body;
  const shown = busy && drafted && Array.isArray(drafted.outputs) ? drafted.outputs.map((o) => ({ to: lc(o.to), amount: BigInt(String(o.amount)) })) : c.sorted;
  const rowOf = (to) => c.outputs.findIndex((x) => x && x.to === to) + 1;
  return {
    // while the wallet is open the draft it was sent stands: a read that
    // changes then doesn't take the check table away (L1)
    ok: (busy && !!drafted) || (c.ok && !!ops.currencyAsset && !hold.block && !reading), fields, warnings: [], amount: c.ok ? c.total : null, payer: acct, what, confirm,
    spec: () => ({ op: "BATCH_TRANSFER", principal: null, signer: acct, body: c.body, say: BATCH_SAY }),
    check: () => [["assetId", tail(lc((drafted && drafted.assetId) || ops.currencyAsset || "")), `the chain's currency, ${cur}`, true], ["outputs", null, `${payments(shown.length)}, below, in address order`],
      ...shown.flatMap((x) => {
        const at = rowOf(x.to), who = at ? `Payment ${at} on this page` : "A payment";
        return [["to", tail(x.to), `${who}: ${amount(x.amount)} ${cur} to ${short(x.to)}`, true], ["amount", x.amount.toString(), `${who}, written with 18 decimal places`]];
      })],
  };
}

// ---------------------------------------------------------------- the Transactions page's entry
// Listed only once the node's /ops says the chain runs BATCH_TRANSFER, so
// the page never offers a screen that can't sign.
export function batchEntries(has = hasBatchScreen, ops = null) {
  return has(BATCH_PATH) && batchOpen(ops) ? [{ route: BATCH_PATH, glyph: "out", name: "Pay several people at once", line: tr("Up to 32 payments from your wallet in one transaction, with one fee. Your wallet signs."), open: true }] : [];
}
