// What an identity holds (0.29.0, assets/holdings.js): from rule version 7
// addresses hold $fake6529 and an identity holds what its wallets hold.
// Account shows Your balance, the identity's total, with each wallet's part
// under it and what is left in the identity only when there is any;
// Transactions drops adding to the identity and offers Move to a wallet
// only while something is left in it. Under rule version 6 both are as
// they were.
//
//   node --test crates/node-ui/tools/holdings29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const HD = await import("../assets/holdings.js");
const AC = await import("../assets/account.js");
const W = await import("../assets/awards.js");
const T = await import("../assets/transactions.js");
const I = await import("../assets/identity.js");

const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const ROUTES_RS = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");

const E = 10n ** 18n;
// an amount in base units from a decimal string, exactly
const u = (x) => { const [a, b = ""] = String(x).split("."); return (BigInt(a) * E + BigInt((b + "0".repeat(18)).slice(0, 18))).toString(); };
const T0 = 20777;
const NOW = (T0 + 20) * 86400000 + 14 * 3600000 + 32 * 60000;
const ME = "0x7a3f00000000000000000000000000000000c91e";
const OTHER = "0x91c2000000000000000000000000000000004b2e";
const PRINCIPAL = "0x" + "1d".repeat(32);
function chain(rv, o = {}) {
  return {
    state: "live", reason: null, rule_version: rv, network_id: "0x" + "4e".repeat(32), proposes: true, proposes_why: null, start_day: T0 - 2, start_date: "2026-11-20",
    head: { height: 59214, slot: 59300, time: NOW }, finalized: { height: 59190, slot: 59276, time: NOW - 600000, epoch: 7412, tdh_day: T0 + 19 },
    catch_up: null, slot_ms: 30000, epoch_slots: 8, final_after_ms: 600000,
    currency: { symbol: "$fake6529", asset_id: "0x805b", decimals: 18, test: true },
    switch: { day: 20819, date: "2027-01-01", to_symbol: "$6529" },
    rules: { vest_divisor: 91, vest_dust: E.toString() },
    fees: { transfer_estimate: u("0.22"), transfer_most: u("0.568") },
    ...o,
  };
}
const awards = () => ({
  account: ME, kind: "address", role: "signer",
  spendable: u("21620.81"), vesting: u("247518.65"),
  next_payout: { day: T0 + 21, date: "2026-12-11", time: NOW + 9.5 * 3600000, amount: u("2719.99"), first_day: T0 + 20, last_day: T0 + 20, expected: false },
  today: { day: T0 + 20, date: "2026-12-10", blocks: 0, votes: 1738, estimate: u("8200"), settles_at: NOW + 9.5 * 3600000 },
  totals: { earned: u("274608.29"), released: u("27089.64"), fees_earned: u("31.61"), received: u("500"), sent: u("6000"), fees_paid: u("0.44"), forfeited: "0" },
  incident: null, as_of: { height: 59214, time: NOW, final: false }, keys: [{ code: "9f3a2c71", name: "Mac mini", share: "1.0000" }],
});
const days = (n) => ({ account: "0x7a3f", days: Array.from({ length: n }, (_, i) => ({ day: T0 + 19 - i, date: "", award: { total: u("13482.84"), blocks_part: "0", votes_part: u("13482.84") }, blocks: 0, released: u("2600.40"), fees: u("1.37"), forfeited: "0", credit_fees: "0", vesting_after: u("247518.65"), settled_height: 59000 - i * 2880, final: true, off_ms: 0 })) });
const transfers = { transfers: [], more: false };
// The identity's holdings as the node gives them: two wallets, and what is
// left in the identity itself. Addresses as the chain may write them.
const holdings = (left = "0.40", parts = ["21620.81", "500"]) => {
  const wallets = [{ address: ME.toUpperCase().replace("0X", "0x"), amount: u(parts[0]) }, { address: OTHER, amount: u(parts[1]) }];
  const total = wallets.reduce((s, w) => s + BigInt(w.amount), BigInt(u(left))).toString();
  return { total, identity: u(left), wallets };
};
const state = (rv, hold) => ({ session: { admin: true, mode: "node" }, chain: chain(rv), awards: awards(), awardsDays: days(3), transfers, ...(hold === undefined ? {} : { hold: { for: ME, principal: PRINCIPAL, holdings: hold } }) });
const sendLinks = (main) => all(main, "a").filter((a) => a.getAttribute("href") === "/transactions/send");
const cents = (x) => BigInt(String(x).replace(/[,.]/g, ""));

test("the rule: from rule version 7, by the chain's rule version in force, in one helper", () => {
  // chain.js rulesV7, the one place the pages ask (identity.js and send.js
  // ask it too)
  assert.match(readFileSync(new URL("../assets/holdings.js", import.meta.url), "utf8"), /export const identityHolds = \(S\) => rulesV7\(S && S\.chain\);/);
  assert.match(readFileSync(new URL("../assets/chain.js", import.meta.url), "utf8"), /export const rulesV7 = \(c\) => Number\(c && c\.rule_version\) >= 7;/);
  assert.equal(HD.identityHolds({ chain: chain(6) }), false);
  assert.equal(HD.identityHolds({ chain: chain(7) }), true);
  assert.equal(HD.identityHolds({ chain: chain(8) }), true);
  for (const S of [{}, { chain: undefined }, { chain: null }, { chain: chain(undefined) }]) assert.equal(HD.identityHolds(S), false);
  // every page asks the one helper
  for (const f of ["account.js", "awards.js", "transactions.js"]) {
    const src = readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8");
    assert.doesNotMatch(src, /rule_version\)? ?>= ?7|rule_version >= HOLDINGS/, `${f} reads the rule itself`);
  }
});

test("rule version 6: Account as it was, whatever the node sends", () => {
  const v = AC.accountPage(state(6, holdings()), null);
  const t = textOf(v.main);
  assert.doesNotMatch(t, /Your balance|Left in the identity|holds what its wallets hold/);
  assert.match(t, /Balance 21,620\.81 Still vesting 247,518\.65/, "the hero's balance, the wallet's");
  const ledger = all(v.main, "dl.ledger")[0];
  assert.match(textOf(ledger), /= ?Balance ?21,620\.81$/);
  // Send under the ledger's sum
  const send = sendLinks(v.main);
  assert.equal(send.length, 1);
  assert.equal(send[0].parentNode.parentNode, ledger.parentNode);
  assert.equal(all(v.main, ".acbal").length, 0);
});

test("rule version 7: Your balance, the identity's total, with each wallet's part and what is left in the identity", () => {
  const v = AC.accountPage(state(7, holdings("0.40")), null);
  const t = textOf(v.main);
  // the hero says the same total
  assert.match(t, /Your balance 22,121\.21 Still vesting 247,518\.65/);
  const card = all(v.main, ".acbal")[0];
  assert.ok(card, "the Your balance card");
  const col = card.parentNode.children;
  assert.equal(textOf(col[col.indexOf(card) - 1]), "Your balance");
  assert.match(textOf(card), /^22,121\.21 ?\$fake6529 ?Your identity holds what its wallets hold\. ?0x7a3f…c91e ?This validator ?21,620\.81 ?0x91c2…4b2e ?500\.00 ?Left in the identity ?0\.40$/);
  // this validator's wallet marked, the other not
  assert.deepEqual(all(card, ".acme").map(textOf), ["This validator"]);
  // the parts add up to the total as shown
  const parts = all(all(card, "dl.acparts")[0], "dd").map((d) => cents(textOf(d)));
  assert.equal(parts.reduce((a, b) => a + b, 0n), cents("22,121.21"));
  // Send isn't in Your balance: it sends this wallet's part alone, so it
  // sits right under the ledger's In this wallet, once, quiet
  // (29 Nov)
  const send = sendLinks(v.main);
  assert.equal(send.length, 1);
  assert.equal(all(card, "a").length, 0, "nothing to press in Your balance");
  assert.ok(send[0].classList.contains("btn-ghost") && send[0].classList.contains("btn-sm"));
  // the ledger after it is this wallet's part
  const ledger = all(v.main, "dl.ledger")[0];
  assert.match(textOf(ledger), /= ?In this wallet ?21,620\.81$/);
  const lcard = ledger.parentNode;
  assert.equal(send[0].parentNode.parentNode, lcard);
  assert.equal(lcard.children.indexOf(ledger) + 1, lcard.children.indexOf(send[0].parentNode), "right under In this wallet");
  assert.match(t, /Held by 0x7a3f…c91e/);
  // word for word, never the wording ruled out
  assert.doesNotMatch(t, /your wallet is not your identity/i);
  assert.equal(all(v.main, "[style]").length, 0);
});

test("rule version 7: no leftover line when nothing is left in the identity, and the list still adds up", () => {
  const v = AC.accountPage(state(7, holdings("0")), null);
  const card = all(v.main, ".acbal")[0];
  assert.doesNotMatch(textOf(card), /Left in the identity/);
  assert.match(textOf(card), /^22,120\.81 ?\$fake6529/);
  assert.equal(all(all(card, "dl.acparts")[0], "dt").length, 2, "the two wallets");
  // parts with fractions of a cent: rounded down each, the total their sum,
  // and a leftover under a cent, which adds no cent to the total, says so:
  // never 0.00, never a figure the total leaves out, never rounded up
  const odd = HD.holdingsShown(state(7, holdings("0.009", ["1.005", "2.0049"])));
  assert.deepEqual(odd.wallets.map((w) => w.text), ["1.00", "2.00"]);
  assert.equal(odd.total, "3.00");
  assert.equal(odd.left, "under 0.01");
  assert.equal(HD.holdingsShown(state(7, holdings("0.00995"))).left, "under 0.01");
  assert.equal(HD.holdingsShown(state(7, holdings("0.01"))).left, "0.01");
  // a node whose parts don't add up: its own total, rounded down
  const off = holdings("0.40");
  off.total = (BigInt(off.total) + 5n * 10n ** 15n).toString();
  assert.equal(HD.holdingsShown(state(7, off)).total, "22,121.21");
});

test("rule version 7 before the holdings are read, or without an identity: as rule version 6, never a guess", () => {
  for (const S of [state(7), state(7, null)]) {
    const v = AC.accountPage(S, null);
    const t = textOf(v.main);
    assert.doesNotMatch(t, /Your balance|Left in the identity/);
    assert.match(t, /Balance 21,620\.81/);
    assert.equal(sendLinks(v.main).length, 1);
  }
  assert.equal(HD.leftInIdentity(state(7)), null);
  assert.equal(HD.leftInIdentity(state(7, holdings("0.40"))), BigInt(u("0.40")));
});

test("Transactions: Add to the identity under rule version 6; from 7 it goes, and Move to a wallet shows only while something is left", () => {
  const names = (v) => all(v.main, ".txp-row").map((x) => textOf(all(x, "b")[0]));
  const hrefs = (v) => all(v.main, "a.txp-row").map((a) => a.getAttribute("href"));
  const yes = () => true;
  // rule version 6: as it was
  const six = T.transactionsPage(state(6, holdings("0.40")), null, yes);
  assert.ok(names(six).includes("Add $fake6529 to the identity"));
  assert.ok(hrefs(six).includes("/identity/fund"));
  assert.ok(!names(six).includes("Move to a wallet"));
  // rule version 7: never Add to the identity
  for (const S of [state(7), state(7, null), state(7, holdings("0")), state(7, holdings("0.40"))]) {
    const v = T.transactionsPage(S, null, yes);
    assert.ok(!names(v).includes("Add $fake6529 to the identity"), `rule version 7 lists Add to the identity (holdings ${S.hold ? JSON.stringify(S.hold.holdings) : "not read"})`);
    assert.ok(!hrefs(v).includes("/identity/fund"));
    assert.doesNotMatch(textOf(v.main), /to the identity's balance/);
  }
  // Move to a wallet: only with something left, not while unknown
  for (const S of [state(7), state(7, null), state(7, holdings("0"))]) assert.ok(!names(T.transactionsPage(S, null, yes)).includes("Move to a wallet"));
  const left = T.transactionsPage(state(7, holdings("0.40")), null, yes);
  const move = all(left.main, "a.txp-row").find((a) => a.getAttribute("href") === "/identity/move");
  assert.ok(move, "a link to its screen");
  assert.match(textOf(move), /^Move to a wallet ?Moves what's left in the identity to one of its wallets\. A wallet in the identity signs\.$/);
  // in the Identity group, where adding to the identity was
  const ids = names(left);
  assert.equal(ids.indexOf("Move to a wallet"), ids.indexOf("Revoke a delegation") + 1);
  // as this build has the screen: a link, served, or no line at all
  const real = T.transactionsPage(state(7, holdings("0.40")), null);
  const row = all(real.main, ".txp-row").find((x) => textOf(all(x, "b")[0]) === "Move to a wallet");
  if (I.hasScreen("/identity/move")) {
    assert.equal(row.getAttribute("href"), "/identity/move");
    assert.match(ROUTES_RS, /"\/identity\/move",/);
  } else assert.equal(row, undefined, "no line for a screen that isn't there");
  // a wallet without an identity: nothing of an identity's money at all
  const none = { ...state(7, null), hold: { for: ME, principal: null, holdings: null } };
  assert.ok(!names(T.transactionsPage(none, null, yes)).some((n) => /Move to a wallet|to the identity/.test(n)));
  // Send stays in Money, under both
  for (const v of [six, left]) assert.equal(textOf(all(all(v.main, "section.txp-group")[0], "b")[0]), "Send $fake6529");
});

test("the reads: this wallet's identity under either rule; its account only under 7, the first time in one go", async () => {
  const calls = [];
  const get = (name, path, ms, apply, onErr) => calls.push({ name, path, apply, onErr });
  // the node's answers, by path
  const asked = [];
  const answers = { [`/api/v1/chain/id/identities/by-wallet/${ME}?at=head`]: { data: { principalId: PRINCIPAL } }, [`/api/v1/chain/account/${PRINCIPAL}`]: { available: "0", holdings: holdings("0.40") } };
  const fetchJson = (p) => { asked.push(p); return p in answers ? Promise.resolve(answers[p]) : Promise.reject(Object.assign(new Error("404"), { status: 404 })); };
  // rule version 6: the wallet's identity (Transactions offers Create an
  // identity only without one), never its account
  const S6 = { chain: chain(6), awards: awards() };
  HD.holdingsReads(S6, get, () => {}, fetchJson);
  assert.deepEqual(calls.map((c) => c.path), [`/api/v1/chain/id/identities/by-wallet/${ME}?at=head`]);
  assert.equal(calls[0].apply({ data: { principalId: PRINCIPAL } }), null, "no account read under rule version 6");
  assert.equal(HD.identityOf(S6), PRINCIPAL);
  HD.holdingsReads(S6, get, () => {}, fetchJson);
  assert.ok(!calls.some((c) => c.path.startsWith("/api/v1/chain/account/")) && asked.length === 0, "nothing of its holdings");
  assert.equal(HD.holdingsShown({ ...S6, hold: { ...S6.hold, holdings: holdings("0.40") } }), null);
  calls.length = 0;
  // Transactions, no wallet known yet: this validator's wallet, then at
  // once its identity and that identity's account
  let drawn = 0;
  const S0 = { chain: chain(7) };
  HD.holdingsReads(S0, get, () => drawn++, fetchJson);
  assert.deepEqual(calls.map((c) => c.path), ["/api/v1/chain/me"]);
  await calls[0].apply({ wallet: ME });
  assert.equal(S0.chainMe.wallet, ME);
  assert.deepEqual(asked, [`/api/v1/chain/id/identities/by-wallet/${ME}?at=head`, `/api/v1/chain/account/${PRINCIPAL}`]);
  assert.equal(HD.holdingsShown(S0).total, "22,121.21");
  assert.ok(drawn >= 1, "drawn again once it is known");
  // Account, the wallet known: its identity, and at once its account
  calls.length = 0; asked.length = 0; drawn = 0;
  const S = { chain: chain(7), awards: awards() };
  HD.holdingsReads(S, get, () => drawn++, fetchJson);
  assert.deepEqual(calls.map((c) => c.path), [`/api/v1/chain/id/identities/by-wallet/${ME}?at=head`]);
  await calls[0].apply({ data: { principalId: PRINCIPAL } });
  assert.equal(S.hold.principal, PRINCIPAL);
  assert.deepEqual(asked, [`/api/v1/chain/account/${PRINCIPAL}`]);
  assert.equal(HD.holdingsShown(S).total, "22,121.21");
  assert.ok(drawn >= 1);
  // then each on its own clock, nothing asked twice at once
  calls.length = 0; asked.length = 0;
  HD.holdingsReads(S, get, () => drawn++, fetchJson);
  assert.deepEqual(calls.map((c) => c.path), [`/api/v1/chain/id/identities/by-wallet/${ME}?at=head`, `/api/v1/chain/account/${PRINCIPAL}`]);
  assert.equal(calls[0].apply({ data: { principalId: PRINCIPAL } }), null, "a known identity asks nothing more");
  assert.equal(asked.length, 0);
  // the read itself is kept, for whether anyone rated it (txhistory.js)
  const read = { principalId: PRINCIPAL, rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 } };
  calls[0].apply({ data: read });
  assert.deepEqual(S.hold.identity, read);
  // no identity (404): nothing held, nothing guessed
  calls[0].onErr({ status: 404 });
  assert.equal(S.hold.principal, null);
  assert.equal(S.hold.identity, null);
  assert.equal(HD.holdingsShown(S), null);
  // app.js asks them on Transactions, and on Account under the rule, and
  // draws again when they move
  assert.match(APP, /import \{ holdingsReads, identityHolds \} from "\.\/holdings\.js";/);
  // on Transactions and its own lists (app.js txPage)
  assert.match(APP, /if \(node && \(txPage \|\| \(\(S\.path === "\/account" \|\| S\.path === "\/awards"\) && identityHolds\(S\)\)\)\) holdingsReads\(S, get, \(\) => \{ lastKey = ""; \}\);/);
});
