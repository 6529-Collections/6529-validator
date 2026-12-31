import { tr } from "./language.js";
// Account: the holder's money (14 Nov 2026). What the validator
// earned is the headline (awards.js); under it the balance: every transfer
// sent and received, and the ledger that adds up to the balance, with Send
// beside it. Send lives on Transactions (transactions.js); this button is
// its second way in, quiet, by the balance (29 Nov: "A Send button
// may also sit on the page that shows your balance; that's secondary").
// From rule version 7 an identity holds what its wallets hold (holdings.js):
// the balance part then opens with Your balance, the identity's total
// with each wallet's part under it; Send stays by this wallet's own.

import { h, icon, btn, howBox, dayDate, copyText, lineOnce, UNREAD } from "./lib.js";
import { units, amount, accountLines, centsText } from "./chain.js";
import { awardsPage, transfersCard } from "./awards.js";
import { sendOpen } from "./send.js";
import { holdingsShown } from "./holdings.js";
import { myWallet } from "./chainauth.js";
import { LEFT_NAME } from "./identity.js";

const short = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);

// The Account tab, and /awards, its old address. Every state before there
// is a balance is Awards' own.
export function accountPage(S, A) {
  return awardsPage(S, A, balancePart);
}

// The balance part: the transfers on the left (the list; awards.js draws
// its rows), the ledger and Send on the right; from rule version 7 Your
// balance above the ledger, with Send.
export function balancePart(S, A, cur) {
  const hold = holdingsShown(S);
  return h("section.section.split.awsplit",
    h("div", h("div.awtxhead", h("span.label", tr("Sent and received"))), transfersCard(S, cur)),
    h("div", hold ? yourBalance(S, cur, hold) : null, ledgerCard(S, cur, hold)));
}

// Your balance (rule version 7): the identity's total, each wallet's part
// under it, this validator's wallet marked, and what is left in the
// identity itself only when there is any; the parts add up to the total as
// shown (holdings.js). Send isn't here: it sends from this wallet alone,
// so it sits by this wallet's part, under the ledger (29 Nov).
function yourBalance(S, cur, hold) {
  const me = String(myWallet(S) || "").toLowerCase();
  return [h("span.label", tr("Your balance")), h("div.card.acbal",
    h("p.acbal-n", h("b", hold.total), h("span.cur", cur)),
    h("p.cap.acbal-how", tr("Your identity holds what its wallets hold.")),
    h("dl.acparts", hold.wallets.map((w) => [h("dt", h("span.mono", short(w.address)), w.address === me ? h("span.acme", tr("This validator")) : null), h("dd", w.text)]),
      hold.left ? [h("dt", LEFT_NAME), h("dd", hold.left)] : null))];
}

// Send by the balance: a secondary button, never the page's call to
// action; while sending isn't open, the line that says when it opens.
function sendHere(cur) {
  return sendOpen() ? h("div.btns.acsend", btn(tr`Send ${cur}`, { href: "/transactions/send", cls: "btn-sm btn-ghost", icon: "out" }))
    : h("p.cap.acsend", tr`Sending ${cur} opens with the next update.`);
}

// `hold`: Your balance is shown above it (rule version 7), so the ledger's
// sum is this wallet's part, In this wallet; Send sits under it either
// way, by what it can send.
// The node's Fees paid counts the fees of this wallet's own transfers and
// the credit fees its award payouts paid (chain-api awards.rs totals); a
// fee it paid for anything else, such as its identity's change, is left
// out, and Earned and Released read that much lower (3 Dec: its own line
// comes in 0.31.3).
export const SHORT_NOTE = "Fees paid counts the fees of this wallet's transfers and its award payouts. A fee it paid for anything else, such as an identity change, leaves Earned and Released that much lower. A later update shows those fees on their own line.";
function ledgerCard(S, cur, hold = null) {
  const a = S.awards, tt = a.totals;
  // The page's own figures (chain.js accountLines, direction A's rule):
  // both sums hold as shown. Where the node's totals don't add up, each
  // line shows on its own, without the signs.
  // A line the node sent no amount for says so, and the others show on
  // their own (lib.js lineOnce).
  const L = lineOnce(() => accountLines({ ...tt, vesting: a.vesting, spendable: a.spendable }), () => null);
  const show = (k, base) => lineOnce(() => (L ? centsText(L[k]) : amount(base)), () => h("span.dim", UNREAD));
  const row = (op, k, v, cls, second) => [h("span", { class: `op${cls ? " " + cls : ""}` }, L && (second ? L.second : L.first) ? op : ""), h("dt", { class: cls || null }, k), h("dd", { class: cls || null }, v)];
  // the totals count today's currency only: after the switch, from its day
  // from the switch after it; and from the node's own ledger's first day
  // when that is later (a rebuilt index: `totals_from_day`)
  const c = S.chain, base = c.switch && !c.currency.test ? c.switch.day : c.start_day;
  const from = a.totals_from_day != null && (base == null || a.totals_from_day > base) ? a.totals_from_day : base;
  const since = from != null ? dayDate(Math.max(from, 0)) : "the start";
  return [h("span", { class: `label${hold ? " acsince" : ""}` }, tr`Since ${since}`), h("div.card", h("dl", { class: `ledger${L && L.first && L.second ? "" : " nosigns"}` },
    row("", tr("Earned"), show("earned", tt.earned)), row("−", tr("Still vesting"), show("vesting", a.vesting)),
    lineOnce(() => units(tt.forfeited ?? "0") > 0n, () => true) ? row("−", tr("Forfeited"), show("forfeited", tt.forfeited)) : null,
    row("=", tr("Released"), show("released", tt.released)),
    row("+", tr("Fees earned"), show("fees_earned", tt.fees_earned), null, true), row("+", tr("Received"), show("received", tt.received), null, true), row("−", tr("Sent"), show("sent", tt.sent), null, true), row("−", tr("Fees paid"), show("fees_paid", tt.fees_paid), null, true),
    h("span.rule2"), row("=", hold ? tr("In this wallet") : tr("Balance"), show("spendable", a.spendable), "sum", true)),
  sendHere(cur),
  h("p.cap.mt8.acshort", SHORT_NOTE),
  h("div.holder", h("div.addr", h("span", tr("Held by "), h("span.mono", short(a.account))), h("button.linkbtn.copy", { type: "button", onclick: () => copyText(a.account) }, icon("copy", ""), tr("Copy"))),
    howBox(tr("Every transfer pays a fee. It goes, by weight, to the validators whose votes on its block reach the chain. Fees earned are your validator's part."), null, null, tr("Where fees earned come from")),
    howBox(tr("The chain counts all your identity's TDH through one of its wallets, and pays the awards to that wallet."), null, null, tr("Your identity's awards, in one wallet")),
    howBox(tr`Wallet apps show Ethereum balances. ${cur} is on the 6529 chain, so this page shows it. Your wallet signs each send.`, null, null, tr("Why your wallet app doesn't show it"))))];
}
