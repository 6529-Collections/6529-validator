// Transactions (29 Nov 2026, assets/transactions.js): a tab in the top
// menu that lists every transaction the page can make, grouped, each with
// one line and a link to its own input screen. Send lives there; Awards
// (the earnings, awards.js) offers no Send; the Account tab keeps Send as
// a small secondary button by the balance (account.js).
//
//   node --test crates/node-ui/tools/transactions29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const L = await import("../assets/lib.js");
const N = await import("../assets/nav.js");
const T = await import("../assets/transactions.js");
const I = await import("../assets/identity.js");
const H = await import("../assets/holdings.js");
const W = await import("../assets/awards.js");
const AC = await import("../assets/account.js");
const X = await import("../assets/send.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const APP = src("../assets/app.js");
const NAV_RS = src("../src/nav.rs");
// The paths the server serves the page at (src/routes.rs PAGES): a link to
// any other path is a dead link on a direct load or a reload.
const ROUTES_RS = src("../src/routes.rs");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));

const E = 10n ** 18n;
const u = (x) => (BigInt(Math.round(x * 100)) * E / 100n).toString();
const T0 = 20777; // Fri 20 Nov 2026, the chain's first day
const NOW = (T0 + 20) * 86400000 + 14 * 3600000 + 32 * 60000;
function chain(o = {}) {
  return {
    state: "live", reason: null, network_id: "0x" + "4e".repeat(32), proposes: true, proposes_why: null, start_day: T0 - 2, start_date: "2026-11-20",
    head: { height: 59214, slot: 59300, time: NOW }, finalized: { height: 59190, slot: 59276, time: NOW - 600000, epoch: 7412, tdh_day: T0 + 19 },
    catch_up: null, slot_ms: 30000, epoch_slots: 8, final_after_ms: 600000,
    currency: { symbol: "$fake6529", asset_id: "0x805b", decimals: 18, test: true },
    switch: { day: 20819, date: "2027-01-01", to_symbol: "$6529" },
    rules: { vest_divisor: 91, vest_dust: E.toString() },
    fees: { transfer_estimate: u(0.22), transfer_most: u(0.568) },
    ...o,
  };
}
const awards = () => ({
  account: "0x7a3f00000000000000000000000000000000c91e", kind: "address", role: "signer",
  spendable: u(21620.81), vesting: u(247518.65),
  next_payout: { day: T0 + 21, date: "2026-12-11", time: NOW + 9.5 * 3600000, amount: u(2719.99), first_day: T0 + 20, last_day: T0 + 20, expected: false },
  today: { day: T0 + 20, date: "2026-12-10", blocks: 0, votes: 1738, estimate: u(8200), settles_at: NOW + 9.5 * 3600000 },
  totals: { earned: u(274608.29), released: u(27089.64), fees_earned: u(31.61), received: u(500), sent: u(6000), fees_paid: u(0.44), forfeited: "0" },
  incident: null, as_of: { height: 59214, time: NOW, final: false }, keys: [{ code: "9f3a2c71", name: "Mac mini", share: "1.0000" }],
});
const days = (n) => ({ account: "0x7a3f", days: Array.from({ length: n }, (_, i) => ({ day: T0 + 19 - i, date: "", award: { total: u(13482.84 - i * 10), blocks_part: "0", votes_part: u(13482.84 - i * 10) }, blocks: 0, released: u(2600.4 - i * 100), fees: u(1.37), forfeited: "0", credit_fees: "0", vesting_after: u(247518.65 - i * 10000), settled_height: 59000 - i * 2880, final: true, off_ms: 0 })) });
const transfers = { transfers: [{ id: "0xa3d9", dir: "out", counterparty: "0x91c2000000000000000000000000000000004b2e", amount: u(5000), fee: u(0.2201), max_fee: u(0.568), state: "final", height: 52000, time: NOW - 2 * 86400000, final_time: NOW - 2 * 86400000 + 600000, final_eta: null, error: null }], more: false };
const money = () => ({ session: { admin: true, mode: "node" }, chain: chain(), awards: awards(), awardsDays: days(5), transfers });
// Send at its address (29 Nov; under Transactions from 0.31.2)
const sendLinks = (main) => all(main, "a").filter((a) => a.getAttribute("href") === "/transactions/send");

// The screens identity.js has today, and the two a parallel change adds.
const IDENTITY = ["/identity/create", "/identity/handle", "/identity/wallets/add", "/identity/wallets/remove", "/identity/delegations/add", "/identity/delegations/revoke", "/identity/fund"];
const SLOTS = ["/identity/rate", "/identity/profile"];
// rule version 10's screens (details, merges): listed once identity.js has
// them and GET ops lists each one's operation (identity.js txEntries)
const TEN = [["/identity/statement", "Add or change a detail"], ["/identity/statement/remove", "Remove a detail"], ["/identity/merge", "Merge two identities"], ["/identity/merge/finish", "Finish a merge"]];

test("the top menu shows Transactions, after Identity, on every bar and list", () => {
  const i = N.TABS.findIndex((t) => t.key === "transactions");
  assert.deepEqual(N.TABS[i], { route: "/transactions", key: "transactions", label: "Transactions" });
  assert.equal(N.TABS[i - 1].key, "identity");
  // the Rust list the app's own screens draw (tests/nav.rs holds the two equal)
  assert.match(NAV_RS, /Tab \{ route: "\/transactions", key: "transactions", label: "Transactions" \},/);
  assert.match(NAV_RS, /pub const TABS: \[Tab; 9\]/);
  // the top bar and ≡'s list draw every entry of nav.js
  assert.match(APP, /h\("nav\.nav", \{ "aria-label": tr\("Screens"\) \}, TABS\.map\(tab\)\)/);
  const menu = L.navMenu({ on: "transactions", pages: N.TABS.map((t) => L.h("a", { href: t.route }, t.label)), app: false, open: true, close() {} });
  assert.ok(all(menu, "a").some((a) => a.getAttribute("href") === "/transactions" && textOf(a) === "Transactions"));
  // the phone: under More, with its glyph, marked while it is the page
  assert.equal(L.TAB_ICONS.transactions, "swap");
  const bar = L.phoneTabs({ tabs: N.TABS, here: "transactions" });
  const sheet = all(bar, "nav.tabsheet")[0];
  const on = all(sheet, "a.on");
  assert.equal(on.length, 1);
  assert.equal(on[0].getAttribute("href"), "/transactions");
  assert.equal(on[0].getAttribute("aria-current"), "page");
  assert.ok(all(bar, "button.tabmore")[0].classList.contains("on"));
  // a page of its own: served, routed, and a tab, so no Back
  assert.ok(PAGES.has("/transactions"));
  assert.match(APP, /import \{ transactionsPage, familyReads, SEND_PATH \} from "\.\/transactions\.js";/);
  assert.match(APP, /if \(p === "\/transactions"\) return transactionsPage\(S, A\);/);
  assert.equal(L.backParent("/transactions"), null);
});

// This validator's wallet and its identity as the page reads them
// (holdings.js identityOf): one, none (404), or not read yet.
const ME = "0x7a3f00000000000000000000000000000000c91e";
const PRINCIPAL = "0x" + "1d".repeat(32);
const withId = (o = {}) => ({ chain: chain(), chainMe: { wallet: ME }, hold: { for: ME, principal: PRINCIPAL }, ...o });
const noId = (o = {}) => ({ chain: chain(), chainMe: { wallet: ME }, hold: { for: ME, principal: null }, ...o });
const names = (g) => all(g, ".txp-row").map((x) => textOf(all(x, "b")[0]));
const groupsOf = (v) => Object.fromEntries(all(v.main, "section.txp-group").map((g) => [textOf(all(g, "h2")[0]), g]));
const rowNamed = (v, name) => all(v.main, ".txp-row").find((x) => textOf(all(x, "b")[0]) === name);

// What /ops lists from rule version 11: the money screens' operations,
// and a page whose escrow.js read of /ops already has them (`A` draws
// again; the read is kept a minute, so nothing is fetched).
const OPS11 = { ops: ["ESCROW_CREATE", "ESCROW_FUND", "ESCROW_RELEASE", "ESCROW_REFUND", "ESCROW_CANCEL", "PENDING_CLAIM", "FEE_SPONSOR_SET", "FEE_SPONSOR_REVOKE"].map((name) => ({ name })) };
const A0 = { rerender() {} };
const withOps = (S, ops = OPS11) => Object.assign(S, { esc: { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: { ops: { at: Date.now(), value: ops } }, pre: null } });

test("the page: one headline, the groups and their entries, each a link to its own screen", () => {
  const v = T.transactionsPage(withOps(withId()), A0);
  assert.equal(v.top.on, "transactions");
  assert.equal(v.tab, "transactions");
  assert.equal(v.title, "Transactions");
  const h1 = all(v.main, "h1");
  assert.equal(h1.length, 1, "one headline");
  assert.equal(textOf(h1[0]), "Transactions");
  assert.equal(textOf(all(v.main, "p.lede")[0]), "You sign each in your wallet. Its fee in $fake6529 shows before you sign.");
  // the groups, in order
  const groups = all(v.main, "section.txp-group");
  assert.deepEqual(groups.map((g) => textOf(all(g, "h2")[0])), ["Money", "Identity"]);
  // Money: Send, then escrow's entries (escrow.js, rule version 11)
  assert.deepEqual(names(groups[0]), ["Send $fake6529", "Hold a payment", "Put up a prize", "Act on an escrow", "Claim transfers", "Pay others' fees", "Your sponsorships"]);
  // with an identity: its changes, and the screens a parallel change adds
  // only once identity.js has them; rule version 10's not before GET ops
  // lists them (here it isn't read)
  const extra = [[SLOTS[0], "Give REP or NIC"], [SLOTS[1], "Edit identity"]].filter(([r]) => I.hasScreen(r)).map(([, n]) => n);
  assert.deepEqual(names(groups[1]), ["Claim or change a handle", "Add a wallet", "Leave the identity", "Add a delegation", "Revoke a delegation", "Add $fake6529 to the identity", ...extra]);
  const ten = T.transactionsPage(withId({ idv: { ops: { ops: ["PROFILE_STATEMENT_SET", "PROFILE_STATEMENT_REMOVE", "IDENTITY_MERGE", "IDENTITY_MERGE_STEP"].map((name) => ({ name })) } } }), null);
  assert.deepEqual(names(groupsOf(ten).Identity), ["Claim or change a handle", "Add a wallet", "Leave the identity", "Add a delegation", "Revoke a delegation", "Add $fake6529 to the identity", ...extra, ...TEN.filter(([r]) => I.hasScreen(r)).map(([, n]) => n)]);
  // each entry opens its screen: Send's, and identity.js's own (KINDS)
  const href = (name) => { const a = rowNamed(v, name); return a ? a.getAttribute("href") : null; };
  assert.equal(href("Send $fake6529"), "/transactions/send");
  assert.equal(T.SEND_PATH, "/transactions/send");
  assert.match(APP, /if \(p === SEND_PATH \|\| p === "\/awards\/send"\) return sendPage\(S, A, null\);/);
  const want = { "Claim or change a handle": IDENTITY[1], "Add a wallet": IDENTITY[2], "Add a delegation": IDENTITY[4], "Add $fake6529 to the identity": IDENTITY[6] };
  for (const [name, route] of Object.entries(want)) {
    assert.equal(href(name), route, name);
    assert.ok(I.hasScreen(route), `${route}: a screen of identity.js`);
  }
  // leaving and revoking need a choice made on Identity: they open Identity,
  // never their screen with an earlier choice still in it, and say so
  assert.equal(href("Leave the identity"), "/identity");
  assert.equal(href("Revoke a delegation"), "/identity");
  assert.ok(I.hasScreen(IDENTITY[3]) && I.hasScreen(IDENTITY[5]), "Identity has the screens they lead to");
  assert.equal(all(v.main, "a").filter((a) => [IDENTITY[3], IDENTITY[5]].includes(a.getAttribute("href"))).length, 0);
  assert.match(textOf(rowNamed(v, "Leave the identity")), /^Leave the identity ?A wallet leaves its identity\. Only that wallet signs\. Choose the wallet on Identity\.$/);
  assert.match(textOf(rowNamed(v, "Revoke a delegation")), /^Revoke a delegation ?Ends a delegation\. A wallet in the identity signs\. Choose the delegation on Identity\.$/);
  assert.match(textOf(rowNamed(v, "Send $fake6529")), /^Send \$fake6529 ?To another address\. Your wallet signs, and it can't be undone\.$/);
  // every link a page the server serves, opened in the page (data-nav)
  for (const a of all(v.main, "a")) {
    assert.ok(PAGES.has(a.getAttribute("href")), `${a.getAttribute("href")} is served`);
    assert.equal(a.getAttribute("data-nav"), "");
  }
  // each entry one line: what it does and who signs
  for (const row of all(v.main, "a.txp-row")) {
    const line = textOf(all(row, ".sub")[0]);
    assert.match(line, /\bsigns?\b/, `${textOf(all(row, "b")[0])}: ${line}`);
    assert.ok(line.length <= 110, `one short line: ${line}`);
  }
  // the page sets no style attribute (the Content Security Policy)
  assert.equal(all(v.main, "[style]").length, 0);
});

test("Create an identity only for a wallet without one; the changes to an identity only where there may be one", () => {
  // none: creating one, or adding this wallet to one you have
  const none = T.transactionsPage(noId(), null);
  assert.deepEqual(names(groupsOf(none).Identity), ["Create an identity", "Join an identity"]);
  const join = rowNamed(none, "Join an identity");
  assert.equal(join.getAttribute("href"), "/identity/wallets/add");
  assert.match(textOf(join), /^Join an identity ?Two wallets sign: this validator's and one already in the identity\.$/);
  assert.ok(!names(groupsOf(withId()).Identity).includes("Join an identity"), "with an identity: Add a wallet");
  const create = rowNamed(none, "Create an identity");
  assert.equal(create.getAttribute("href"), "/identity/create");
  assert.match(textOf(create), /^Create an identity ?This validator's wallet signs and becomes the identity's first wallet\.$/);
  // one, or not read yet: never Create
  for (const S of [withId(), { chain: chain() }, { chain: chain(), chainMe: { wallet: ME } }]) {
    const v = T.transactionsPage(S, null);
    assert.ok(!names(groupsOf(v).Identity).includes("Create an identity"), JSON.stringify(S.hold || null));
    assert.ok(names(groupsOf(v).Identity).includes("Claim or change a handle"));
  }
  // Identity's own read of the same wallet counts too (identity.js S.idv)
  assert.equal(H.identityOf({ chainMe: { wallet: ME }, idv: { mine: null, mineFor: ME } }), null);
  assert.equal(H.identityOf({ chainMe: { wallet: ME }, idv: { mine: { principalId: PRINCIPAL }, mineFor: ME } }), PRINCIPAL);
  assert.equal(H.identityOf({ chainMe: { wallet: ME }, idv: { mine: null, mineFor: "0x" + "99".repeat(20) } }), undefined, "another wallet's read says nothing");
  assert.equal(H.identityOf({ chainMe: { wallet: ME }, hold: { for: ME, principal: PRINCIPAL } }), PRINCIPAL);
  assert.equal(H.identityOf({}), undefined);
});

test("only screens this release has: no promises, and no empty group", () => {
  // as this build has them: Give REP or NIC and Edit identity listed only
  // with their screens, and nothing says it comes later
  const v = T.transactionsPage(withId(), null);
  for (const [route, name] of [[SLOTS[0], "Give REP or NIC"], [SLOTS[1], "Edit identity"]]) {
    const row = rowNamed(v, name);
    if (I.hasScreen(route)) {
      assert.equal(row.getAttribute("href"), route);
      assert.ok(PAGES.has(route), `${route} is served`);
    } else assert.equal(row, undefined, `${name}: no line for a screen that isn't there`);
  }
  assert.doesNotMatch(textOf(v.main), /later update|coming|soon/i);
  assert.equal(all(v.main, ".txp-row.off").length, 0);
  assert.equal(T.LATER, undefined, "no such words left");
  // once the screens are there, each a link like the others
  const every = T.transactionsPage(withId(), null, () => true);
  assert.deepEqual(["Give REP or NIC", "Edit identity"].map((n) => rowNamed(every, n).getAttribute("href")), SLOTS);
  // none at all: Identity has nothing to list, and isn't shown
  const bare = T.transactionsPage(withId(), null, () => false);
  assert.deepEqual(Object.keys(groupsOf(bare)), ["Money"]);
  assert.equal(all(bare.main, "a.txp-row").length, 1, "Send alone");
});

test("the words: the chain's currency, its state once, and none of the page's banned words", () => {
  // the page reads the chain itself, and draws again when its currency or
  // state changes
  assert.match(APP, /const txPage = S\.path === "\/transactions" \|\| S\.path === HISTORY_PATH \|\| S\.path === WAITING_PATH \|\| S\.path === CANCEL_PATH;/);
  assert.match(APP, /if \(node && txPage\) \{\n    const was = txChain\(S\.chain\);\n    get\("chain", "\/api\/v1\/chain", 60000, \(v\) => \{ S\.chain = v; if \(txChain\(v\) !== was\) lastKey = ""; \}/);
  // after the switch: the currency the node names
  const after = textOf(T.transactionsPage({ chain: chain({ currency: { symbol: "$6529", asset_id: "0x34c9", decimals: 18, test: false }, switch: null }) }, null).main);
  assert.match(after, /Send \$6529/);
  assert.match(after, /Add \$6529 to the identity/);
  assert.doesNotMatch(after, /fake6529/);
  // no chain here, or not running: said once, under the lede
  assert.match(textOf(T.transactionsPage({ chain: null }, null).main), /This release of the validator doesn't run the 6529 chain\./);
  assert.match(textOf(T.transactionsPage({ chain: chain({ state: "off", reason: "config" }) }, null).main), /The 6529 chain isn't running on this computer now\./);
  assert.equal(all(T.transactionsPage({ chain: chain() }, null).main, ".txp-note").length, 0);
  // before the chain is read: the test currency, nothing about the chain
  const unread = textOf(T.transactionsPage({ chain: undefined }, null).main);
  assert.match(unread, /Send \$fake6529/);
  assert.doesNotMatch(unread, /doesn't run|isn't running/);
  for (const t of [after, unread]) {
    assert.doesNotMatch(t, /\b(seamless(ly)?|effortless(ly)?|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily)\b/i);
    assert.doesNotMatch(t, /!|coming soon|\bnonce\b|\bprincipal\b|\bbody\b|op code/i);
  }
  // Send off: its line says when it opens, and nothing links to its form
  X.setSendOpen(false);
  try {
    const off = T.transactionsPage({ chain: chain() }, null);
    assert.equal(sendLinks(off.main).length, 0);
    assert.match(textOf(off.main), /Send \$fake6529 ?Sending \$fake6529 opens with the next update\./);
  } finally { X.setSendOpen(true); }
});

test("Awards no longer offers Send: the earnings alone, with no way to the form", () => {
  const v = W.awardsPage(money(), null);
  const t = textOf(v.main);
  assert.match(t, /Earned so far 274,608\.29 \$fake6529/, "the earnings drawn");
  assert.match(t, /Each day/);
  assert.equal(sendLinks(v.main).length, 0, "no link to Send");
  assert.doesNotMatch(t, /\bSend\b|Sending|Sent and received/);
  // and not in its source: Send is Transactions' and the balance's
  const AW = src("../assets/awards.js");
  assert.doesNotMatch(AW, /"\/awards\/send"/);
  assert.doesNotMatch(AW, /from "\.\/send\.js"/);
});

test("the balance page offers Send: Account, a small secondary button under the balance, with the transfers beside it", () => {
  const v = AC.accountPage(money(), null);
  // the Account tab, the earnings first
  assert.equal(v.top.on, "account");
  assert.match(APP, /if \(p === "\/account" \|\| p === "\/awards"\) return accountPage\(S, A\);/);
  const t = textOf(v.main);
  assert.match(t, /Earned so far 274,608\.29 \$fake6529/);
  const sends = sendLinks(v.main);
  assert.equal(sends.length, 1);
  const b = sends[0];
  assert.equal(textOf(b), "Send $fake6529");
  assert.ok(b.classList.contains("btn") && b.classList.contains("btn-sm") && b.classList.contains("btn-ghost"), b.getAttribute("class"));
  assert.ok(!b.classList.contains("btn-primary"), "never the page's call to action");
  assert.equal(all(all(v.main, "section.tlhero")[0], "a.btn").length, 0, "nothing in the hero");
  // right under the ledger's sum, the balance
  const card = b.parentNode.parentNode;
  const ledger = all(card, "dl.ledger")[0];
  assert.ok(ledger, "in the ledger's card");
  assert.equal(card.children.indexOf(ledger) + 1, card.children.indexOf(b.parentNode), "after the ledger");
  assert.match(textOf(ledger), /= ?Balance ?21,620\.81$/);
  // the list beside it: its container here, its rows awards.js's
  const split = all(v.main, "section.awsplit")[0];
  assert.match(textOf(split), /^Sent and received/);
  assert.equal(all(all(split, "ul.txlist")[0], "li").length, 1);
  assert.match(textOf(all(split, "ul.txlist")[0]), /Sent to 0x91c2…4b2e/);
  // Send off: the line where the button was
  X.setSendOpen(false);
  try {
    const off = AC.accountPage(money(), null);
    assert.equal(sendLinks(off.main).length, 0);
    assert.match(textOf(off.main), /= ?Balance ?21,620\.81 ?Sending \$fake6529 opens with the next update\./);
  } finally { X.setSendOpen(true); }
});

test("Add a delegation opens empty: no unsigned choice from an earlier visit comes back", () => {
  const S = withId({ idf: { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: { useCase: "1", delegate: "0x" + "6c".repeat(20), covers: "identity" }, target: null, hold: null, ask: {} } });
  const v = T.transactionsPage(S, null);
  const a = all(v.main, "a.txp-row").find((x) => x.getAttribute("href") === "/identity/delegations/add");
  a.click();
  assert.deepEqual(S.idf.form, {}, "the earlier visit's broad choice is gone");
  // and Identity's own Add a delegation does the same
  assert.match(src("../assets/identity.js"), /btn\(tr\("Add a delegation"\), \{ href: "\/identity\/delegations\/add", cls: `btn-sm btn-ghost \$\{cls\}`, icon: "plus", on: \(\) => resetIdentityFlow\(S\) \}\)/);
});

test("Send's screen sits under Transactions", () => {
  const v = X.sendPage({ chain: undefined }, null, null);
  assert.equal(v.top.on, "transactions");
  assert.equal(v.tab, "transactions");
  // a sent transfer's own page is Account's, whose list opens it: its tab,
  // its Back and its button agree
  const sent = X.sendPage({ chain: undefined }, null, "0xa3d9");
  assert.equal(sent.top.on, "account");
  assert.equal(sent.tab, "account");
  const SEND = src("../assets/send.js");
  assert.doesNotMatch(SEND, /Back to Awards|Back to Account/);
  assert.equal((SEND.match(/btn\(tr`Back to \$\{tr\(BALANCE_TAB\)\}`, \{ href: "\/account"/g) || []).length, 5);
  assert.equal(L.backParent("/awards/send"), "/transactions");
  // a sent transfer's own page goes back to the list it is on
  assert.equal(L.backParent("/awards/send/0xa3d9"), "/account");
});

test("money entries are listed only once /ops says the chain runs their operation (M5)", () => {
  const money = (S, A) => names(groupsOf(T.transactionsPage(S, A)).Money);
  // /ops not answered yet: Send alone, nothing that could only say it doesn't run
  const before = globalThis.fetch;
  globalThis.fetch = () => new Promise(() => {});
  try {
    assert.deepEqual(money(withId(), A0), ["Send $fake6529"]);
  } finally {
    globalThis.fetch = before;
  }
  // a print of the page, with no app to draw again: /ops isn't asked
  assert.deepEqual(money(withId(), null), ["Send $fake6529"]);
  // /ops couldn't be read, or lists none of them (before rule version 11)
  for (const ops of ["?", null, { ops: [{ name: "BALANCE_TRANSFER" }] }]) assert.deepEqual(money(withOps(withId(), ops), A0), ["Send $fake6529"], JSON.stringify(ops));
  // each entry by its own operation
  const only = (...ns) => ({ ops: ns.map((name) => ({ name })) });
  assert.deepEqual(money(withOps(withId(), only("ESCROW_CREATE")), A0), ["Send $fake6529", "Hold a payment", "Put up a prize"]);
  assert.deepEqual(money(withOps(withId(), only("ESCROW_RELEASE")), A0), ["Send $fake6529", "Act on an escrow"]);
  assert.deepEqual(money(withOps(withId(), only("PENDING_CLAIM")), A0), ["Send $fake6529", "Claim transfers"]);
  assert.deepEqual(money(withOps(withId(), only("FEE_SPONSOR_REVOKE")), A0), ["Send $fake6529", "Your sponsorships"]);
  assert.deepEqual(money(withOps(withId(), only("FEE_SPONSOR_SET")), A0), ["Send $fake6529", "Pay others' fees", "Your sponsorships"]);
  // Claim also by the node's rule version (rule version 11 holds transfers)
  const S = withOps(withId(), null);
  S.chain = { ...S.chain, rule_version: 11 };
  assert.deepEqual(money(S, A0), ["Send $fake6529", "Claim transfers"]);
});
