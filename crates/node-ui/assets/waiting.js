import { tr } from "./language.js";
// Waiting for you (/transactions/waiting): what needs you, one action each:
// payments to claim, requests to sign, proposals to approve, changes
// waiting to apply, escrows with a deadline, NFTs sent to you, results
// ready to count. Each family adds its items through txfamilies.js
// (txWaiting); an item shows only where the node has a read behind it.
// The families' reads (txReads) are asked here too, as on Transactions
// (app.js, transactions.js familyReads).

import { h, icon } from "./lib.js";
import { FAMILIES } from "./txfamilies.js";
import { readPlan, familyReadsOf, readsState } from "./transactions.js";
import { isPagePath } from "./records.js";

export const WAITING_PATH = "/transactions/waiting";

// Every family's items, in the list's order: [{ key, count, words, route }],
// each `key` as its family gives it, from txWaiting(S, reads), `reads` what
// its own txReads last gave, by key (transactions.js familyReadsOf). An
// item with nothing waiting (a count that isn't a whole number above 0) is
// left out, and so is one whose route isn't a page of this app (records.js
// isPagePath), and a family whose hook fails, so one family's read never
// empties the list.
export function waitingItems(S, families = FAMILIES) {
  const out = [], plan = readPlan(S, families);
  for (const f of families) {
    if (typeof f.txWaiting !== "function") continue;
    let items;
    try { items = f.txWaiting(S, familyReadsOf(S, f, plan)); } catch (_) { continue; }
    for (const it of Array.isArray(items) ? items : []) {
      if (it && Number.isInteger(it.count) && it.count > 0 && isPagePath(it.route)) out.push(it);
    }
  }
  return out;
}

// One item: what waits, how many, and the one place to act on it.
function item(it) {
  return h("li", h("a.txp-row", { href: it.route, "data-nav": "" },
    h("span.txp-i", icon("bell", "")),
    h("span.txp-m", h("b", it.words), h("span.sub", tr`${it.count} waiting`)),
    icon("arrow", "g chev")));
}

// `families`: txfamilies.js FAMILIES.
export function waitingPage(S, A, families = FAMILIES) {
  const items = waitingItems(S, families);
  const reads = readsState(S, families);
  const c = S.chain;
  const off = c === null ? "This release of the validator doesn't run the 6529 chain."
    : c && (c.state === "off" || c.state === "stopped") ? "The 6529 chain isn't running on this computer now." : null;
  // "Nothing waits for you" only once every read answered
  const body = off ? h("p.cap", off)
    : [items.length ? h("ul.card.txp-list", items.map(item)) : reads.pending || reads.failed ? null : h("p.cap", tr("Nothing waits for you.")),
      reads.pending ? h("p.loading", tr("Reading what waits for you…")) : null,
      reads.failed ? h("p.cap", tr("This validator didn't answer for some of these. It asks again in a minute.")) : null];
  return {
    top: { on: "transactions", crumb: tr("Waiting for you") },
    main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("div.txp-head", { "data-answer": "" },
      h("h1.display", tr("Waiting for you")),
      h("p.lede", tr("What needs you on the 6529 chain, one action each."))), body)),
    tab: "transactions",
    title: tr("Waiting for you"),
  };
}
