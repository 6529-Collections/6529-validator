// The identity page's History (idhistory.js): the newest transactions of
// the identity and each of its wallets, merged, each once, newest first;
// Done as soon as a block holds one, with "In a block" or "In a block,
// and final" on hover; the handle and detail changes among them; and
// record words that list rows got wrong said truly. Anyone sees an
// identity's history, and only your own says "you". Every key and figure
// is made up (idfix-more.mjs).
//
//   node --test crates/node-ui/tools/idmore-history.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const Hs = await import("../assets/idhistory.js");
const Tx = await import("../assets/txhistory.js");
const X = await import("./idfix-more.mjs");

const ctx = (o = {}) => ({ principalId: X.P, identity: X.IDENTITY, mine: true, session: {}, app: false, now: X.NOW, go() {}, rerender() {}, ...o });
const data = (c = ctx()) => X.dataRounds(Hs, c);
const draw = (c, d) => Hs.render(c, d === undefined ? data(c) : d);
const recent = (el) => all(all(el, "div.idm-block")[0], "li.idm-tx");
const changes = (el) => all(all(el, "div.idm-block")[1], "li.idm-tx");
const ACC = (a) => `/api/v1/chain/account/${a}/txs`;
const hex = (n) => "0x" + n.toString(16).padStart(64, "0");
const tx = (n, o = {}) => ({ id: hex(0x900 + n), kind: "0x0701", from: X.P, fee: "0", result: { ok: true, code: "0x0000" }, state: "final", block: { height: 60000 + n, root: hex(1), time: X.NOW - (100 - n) * 60000, position: 0, of: 1, final: true, safe: true }, ...o });
const page = (txs, more = false) => ({ transactions: txs, more, returns: [], as_of: X.NOW });

test("its reads are the node's account lists: the identity's own and each wallet's", () => {
  assert.equal(Hs.SECTION.title, "History");
  assert.deepEqual(Hs.reads(ctx()).map((r) => r.url), [`${ACC(X.P)}?limit=20`, ...X.WALLETS.map((w) => `${ACC(w)}?limit=10`)]);
  assert.deepEqual(Hs.reads(ctx({ principalId: null, identity: null })), []);
});

test("one list across the identity and its wallets, each transaction once, newest first, ten at most", () => {
  const d = data();
  // the same transfer listed under two wallets
  const dup = d[`txs:${X.W1}`].transactions[0];
  d[`txs:${X.W2}`] = page([...d[`txs:${X.W2}`].transactions, dup]);
  const el = draw(ctx(), d);
  const rows = recent(el).map(textOf);
  assert.equal(rows.length, 9);
  assert.equal(rows.filter((r) => /sent 250\.00/.test(r)).length, 1);
  assert.match(rows[0], /^You added your Discord name./);
  assert.match(rows[1], /^You sent 250\.00 \$fake6529 to lanternfish/);
  const times = recent(el).map((li) => textOf(all(li, "span.sub")[0]));
  assert.equal(times[0], "Fri 11 Dec, 12:57 UTC");
  // more than ten: the newest ten
  const many = data();
  many[`txs:${X.P}`] = page(Array.from({ length: 15 }, (_, i) => tx(i)));
  assert.equal(recent(draw(ctx(), many)).length, Hs.SHOWN);
  for (const li of recent(el)) assert.match(all(li, "a.idm-open")[0].getAttribute("href"), /^\/chain\/tx\/0x[0-9a-f]{64}$/);
});

test("Done as soon as a block holds it; in a block or final on hover; anything else says where it is", () => {
  const el = draw(ctx());
  const first = all(recent(el)[0], "span.idm-done")[0];
  assert.equal(textOf(first), "Done");
  assert.equal(first.getAttribute("title"), "In a block");
  const second = all(recent(el)[1], "span.idm-done")[0];
  assert.equal(second.getAttribute("title"), "In a block, and final");
  const d = data();
  d[`txs:${X.P}`] = page([tx(1, { state: "waiting_for_block", block: null, result: null }), tx(0, { state: "failed", result: { ok: false, code: "0x0217" } })]);
  const rows = recent(draw(ctx(), d)).filter((li) => !all(li, "span.idm-done").length).map((li) => textOf(all(li, "span.idm-state")[0]));
  assert.deepEqual(rows, ["Waiting for a block", "Failed"]);
});

test("records a list row got wrong are said truly: wallet rules, a handle change, a detail", () => {
  const t = textOf(draw(ctx()));
  assert.match(t, /You set who signs for 0x3c9e…71d4, its daily limit and its recovery\./);
  assert.match(t, /You claimed 25\.00 \$fake6529\./);
  assert.doesNotMatch(t, /claimed your awards/);
  assert.doesNotMatch(t, /signing rules|a looser rule waits/);
  assert.match(t, /You set your handle to northlight./);
  assert.match(t, /You added your About text./);
  assert.doesNotMatch(t, /claimed or changed|added or changed/);
  // a rating and a detail say who and what, from each one's own page
  assert.match(t, /You rated lanternfish \+500 in Memes\./);
  assert.match(t, /You added your Discord name./);
  assert.doesNotMatch(t, /gave a rating/);
  // the identity's own rules, signed for it
  const d = data();
  d[`txs:${X.P}`] = page([tx(1, { kind: "0x0105" })]);
  assert.match(textOf(draw(ctx(), d)), /You changed your identity's signing rules\./);
  // a decoded change keeps records.js's own words
  d[`txs:${X.P}`] = page([tx(1, { kind: "0x0130", op: { handle: "northlight" } })]);
  assert.match(textOf(draw(ctx(), d)), /You released your handle, northlight\./);
});

test("a rating's and a detail's own pages are read for the shown rows, then the rated identity's handle", () => {
  const urls = Hs.reads(ctx(), X.dataFor(Hs.reads(ctx(), X.dataFor(Hs.reads(ctx()))))).map((r) => r.url);
  assert.ok(urls.some((u) => /^\/api\/v1\/chain\/tx\/0x[0-9a-f]{64}$/.test(u)));
  assert.ok(urls.some((u) => /\/identities\/0x[0-9a-f]{64}\?at=head$/.test(u)));
  // two undecoded details in one block show once
  const d = data();
  const b = tx(3).block;
  d[`txs:${X.P}`] = page([tx(4, { kind: "0x0131", block: b }), tx(3, { kind: "0x0131", block: b })]);
  const rows = recent(draw(ctx(), d)).map(textOf).filter((r) => /set a detail/.test(r));
  assert.equal(rows.length, 1);
});

test("anyone sees it; only your own says you, and links to all your transactions", () => {
  const you = draw(ctx()), them = draw(ctx({ mine: false }));
  assert.match(textOf(them), /^Recent transactions northlight added its Discord name./);
  assert.match(textOf(them), /northlight rated lanternfish \+500 in Memes\./);
  // its own wallets go by its name
  assert.match(textOf(them), /northlight set who signs for its wallet 0x3c9e…71d4, its daily limit and its recovery\./);
  // the other side by its handle where the node knows it, else its short address
  assert.match(textOf(them), /northlight sent 250\.00 \$fake6529 to lanternfish ?\./);
  assert.match(textOf(them), /0xc5e2…2c71 sent 1,200\.00 \$fake6529 to northlight ?\./);
  assert.match(textOf(you), /You sent 250\.00 \$fake6529 to lanternfish ?\./);
  assert.doesNotMatch(textOf(them), /0x5eed…a1b2 sent/);
  // a handle is a name, without the @
  assert.doesNotMatch(textOf(them), /@/);
  assert.doesNotMatch(all(them, "a.idm-open").map((a) => a.getAttribute("aria-label")).join(" "), /@/);
  assert.doesNotMatch(textOf(them), /\byou(r)?\b/i);
  const see = (el) => all(el, "a.idm-more").map((a) => [textOf(a), a.getAttribute("href")]);
  assert.deepEqual(see(you), [["All your transactions", "/transactions/history"]]);
  // its page on Chain is linked under its name, not again here
  assert.deepEqual(see(them), []);
});

test("handle and detail changes are rows of the one list; what each set is one Coming row, with no heading of its own", () => {
  const el = draw(ctx({ mine: false }));
  assert.doesNotMatch(textOf(el), /Handle and details|in the list above/);
  assert.equal((textOf(el).match(/northlight set its handle to northlight./g) || []).length, 1);
  assert.deepEqual(all(el, "div.idp-coming").map(textOf), []);
  assert.equal(all(el, "h3").length, 1);
});

test("newest first by the block's time, whatever the heights say", () => {
  const d = data();
  // another node's fixtures: heights out of step with the times
  d[`txs:${X.P}`] = page([tx(9, { block: { ...tx(9).block, height: 90, time: X.NOW - 3 * 86400000 } }), tx(5, { block: { ...tx(5).block, height: 10, time: X.NOW - 86400000 } })]);
  d[`txs:${X.W1}`] = page([tx(7, { kind: "transfer", from: X.W1, to: X.W2, amount: "1000000000000000000", block: { ...tx(7).block, height: 50, time: X.NOW - 2 * 86400000 } })]);
  d[`txs:${X.W2}`] = page([]);
  d[`txs:${X.W3}`] = page([]);
  const times = Hs.mergedRows(ctx(), d).rows.map((t) => t.block.time);
  assert.deepEqual(times, [...times].sort((a, b) => b - a));
});

test("a failed read says whose: the identity's own list, its wallets', or both", () => {
  const d = data();
  d[`txs:${X.P}`] = { error: { status: 500 } };
  let t = textOf(draw(ctx(), d));
  assert.match(t, /Some of your identity's transactions couldn't be read\./);
  assert.doesNotMatch(t, /wallets' transactions/);
  const e = data();
  e[`txs:${X.W2}`] = { error: { status: 500 } };
  t = textOf(draw(ctx({ mine: false }), e));
  assert.match(t, /Some of its wallets' transactions couldn't be read\./);
  d[`txs:${X.W2}`] = { error: { status: 500 } };
  assert.match(textOf(draw(ctx(), d)), /Some of your identity's and wallets' transactions couldn't be read\./);
});

test("a list with more to read stops the merged list at its oldest row", () => {
  const d = data();
  // the identity's list goes on past height 60005; a wallet's row below it may hide others
  d[`txs:${X.P}`] = page([tx(9), tx(5)], true);
  d[`txs:${X.W1}`] = page([tx(7, { kind: "transfer", from: X.W1, to: X.W2, amount: "1" }), tx(2, { kind: "transfer", from: X.W1, to: X.W2, amount: "1" })]);
  d[`txs:${X.W2}`] = page([]);
  d[`txs:${X.W3}`] = page([]);
  const m = Hs.mergedRows(ctx(), d);
  assert.deepEqual(m.rows.map((t) => t.block.height), [60009, 60007, 60005]);
  assert.equal(m.more, true);
});

test("no end-of-list claim unless every list says it is complete; read whole without it, only that this validator lists none", () => {
  const accts = [X.P, X.W1, X.W2, X.W3];
  const lists = (o = {}, wallet = { complete: true }) => Object.fromEntries(accts.map((a) => [`txs:${a}`, a === X.P ? { ...page([]), ...o } : { ...page([]), ...wallet }]));
  const block = (el) => textOf(all(el, "div.idm-block")[0]);
  // every list complete, none with more, no rows: nothing yet
  assert.equal(block(draw(ctx(), lists({ complete: true }))), "Recent transactions No transactions yet. All your transactions");
  // the identity's list not complete, or saying nothing either way: no
  // claim, only that this validator lists none, yours or this identity's
  for (const o of [{ complete: false }, {}]) {
    assert.equal(block(draw(ctx(), lists(o))), "Recent transactions This validator lists no transactions for you. All your transactions");
    assert.equal(block(draw(ctx({ mine: false }), lists(o))), "Recent transactions This validator lists no transactions for this identity.");
  }
  // a wallet's list not complete: no claim either
  assert.doesNotMatch(textOf(draw(ctx(), lists({ complete: true }, {}))), /No transactions yet/);
  // a 404 is nothing for a wallet, never for the identity, whose received ratings it could hide
  const gone = { error: { status: 404 } };
  assert.match(textOf(draw(ctx(), { ...lists({ complete: true }), [`txs:${X.W2}`]: gone })), /No transactions yet\./);
  assert.doesNotMatch(textOf(draw(ctx(), { ...lists({ complete: true }), [`txs:${X.P}`]: gone })), /No transactions yet/);
  // a list that failed: its own line, and neither of these
  const failed = textOf(draw(ctx(), { ...lists({ complete: false }), [`txs:${X.W1}`]: { error: "x", status: 503 } }));
  assert.match(failed, /Some of your wallets' transactions couldn't be read\./);
  assert.doesNotMatch(failed, /No transactions yet|lists no transactions/);
  assert.equal(Hs.mergedRows(ctx(), lists({ complete: true })).complete, true);
  assert.equal(Hs.mergedRows(ctx(), {}).complete, false);
  // complete only where the read says so and there is no next page
  for (const o of [{ complete: true, more: true }, { complete: "true" }, { complete: 1 }]) {
    assert.equal(Hs.mergedRows(ctx(), lists(o)).complete, false, JSON.stringify(o));
    assert.doesNotMatch(textOf(draw(ctx(), lists(o))), /No transactions yet/, JSON.stringify(o));
  }
  assert.equal(Hs.mergedRows(ctx(), lists({ complete: true }, { complete: true, more: true })).complete, false, "a wallet's list with a next page");
});

test("ratings received up to the block a list gives may be missing: said by that block's day, \"you\" on your own page, unless no one rated the identity", () => {
  const accts = [X.P, X.W1, X.W2, X.W3];
  const lists = (o = {}, wallet = { complete: true }) => Object.fromEntries(accts.map((a) => [`txs:${a}`, a === X.P ? { ...page([]), ...o } : { ...page([]), ...wallet }]));
  const block = (el) => textOf(all(el, "div.idm-block")[0]);
  const BLOCK = "/api/v1/chain/block/61820";
  const LINE = /Ratings (you|it) received/;
  // the block at 09:12 UTC on 7 Dec
  const at = { height: 61820, time: Date.UTC(2026, 11, 7, 9, 12, 40), state: "final" };
  const from = lists({ complete: false, ratings_received_from: 61820 });
  // the block's read, once a list gives it, once an hour
  assert.ok(!Hs.reads(ctx(), lists({ complete: false })).some((r) => r.key === "from"));
  assert.deepEqual(Hs.reads(ctx(), from).filter((r) => r.key === "from").map((r) => [r.url, r.every]), [[BLOCK, 3600000]]);
  // while it is read: no line yet
  assert.equal(block(draw(ctx(), from)), "Recent transactions This validator lists no transactions for you. All your transactions");
  // its day: the block's own day, in the app's date form with its year
  // (lib.js dayDate); "up to" takes in that day's earlier ratings, and
  // "may be missing" says no more than the node does. "You" on your own
  // page, "it" on another identity's
  assert.equal(Tx.blockDay(at.time), "Mon 7 Dec 2026");
  assert.equal(block(draw(ctx(), { ...from, from: at })), "Recent transactions This validator lists no transactions for you. Ratings you received up to Mon 7 Dec 2026 may be missing here. All your transactions");
  assert.equal(block(draw(ctx({ mine: false }), { ...from, from: at })), "Recent transactions This validator lists no transactions for this identity. Ratings it received up to Mon 7 Dec 2026 may be missing here.");
  // a block at midnight, or a second before the next: that day
  for (const t of [Date.UTC(2026, 11, 7), Date.UTC(2026, 11, 7, 23, 59, 59)]) assert.match(textOf(draw(ctx(), { ...from, from: { ...at, time: t } })), /Ratings you received up to Mon 7 Dec 2026 may be missing here\./);
  // its read failed, gave no time, or a time past the last a date holds:
  // by the block, in the page's number form, in the same words
  for (const x of [{ error: "x", status: 503 }, { height: 61820 }, { ...at, time: 8.64e15 + 1 }, { ...at, time: 1e300 }]) {
    assert.match(textOf(draw(ctx(), { ...from, from: x })), /Ratings you received before block 61,820 may be missing here\./, JSON.stringify(x));
    assert.match(textOf(draw(ctx({ mine: false }), { ...from, from: x })), /Ratings it received before block 61,820 may be missing here\./, JSON.stringify(x));
  }
  assert.equal(Tx.blockTimeOf({ time: 8.64e15 }), 8.64e15);
  assert.equal(Tx.blockTimeOf({ time: 8.64e15 + 1 }), null);
  assert.equal(Tx.mayBeMissing(61820, null), "Ratings it received before block 61,820 may be missing here.");
  assert.equal(Tx.mayBeMissing(61820, at.time), "Ratings it received up to Mon 7 Dec 2026 may be missing here.");
  assert.equal(Tx.mayBeMissing(61820, at.time, "you"), "Ratings you received up to Mon 7 Dec 2026 may be missing here.");
  // the words claim nothing more: no definite "aren't", no "it" on your own page
  assert.doesNotMatch(textOf(draw(ctx(), { ...from, from: at })), /doesn't show|No transactions yet|aren't listed|Ratings it/);
  assert.doesNotMatch(textOf(draw(ctx({ mine: false }), { ...from, from: at })), /aren't listed|Ratings you/);
  // no one rated it, by REP or by NIC: no line, and no read
  const none = { ...X.IDENTITY, rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 } };
  assert.doesNotMatch(textOf(draw(ctx({ identity: none }), { ...from, from: at })), LINE);
  assert.ok(!Hs.reads(ctx({ identity: none }), from).some((r) => r.key === "from"));
  // rated by NIC alone, or by REP alone, or not known: the line
  for (const id of [{ ...none, nic: { total: "500", raters: 1 } }, { ...none, rep: { total: "500", raters: 1 } }, { ...none, rep: undefined }, X.IDENTITY]) {
    assert.match(textOf(draw(ctx({ identity: id }), { ...from, from: at })), /Ratings you received up to Mon 7 Dec 2026 may be missing here\./);
  }
  // with rows too, and the latest block where lists give more than one
  const rows = { ...lists({ complete: false, ratings_received_from: 61800 }), [`txs:${X.W1}`]: { ...page([tx(9)]), complete: true, ratings_received_from: 61820 } };
  assert.deepEqual(Hs.reads(ctx(), rows).filter((r) => r.key === "from").map((r) => r.url), [BLOCK]);
  const t = textOf(draw(ctx(), { ...rows, from: at }));
  assert.match(t, /Ratings you received up to Mon 7 Dec 2026 may be missing here\./);
  assert.doesNotMatch(t, /61,800|No transactions yet|lists no transactions/);
  assert.equal(Hs.mergedRows(ctx(), rows).from, 61820);
  // a block that isn't one: no line, and no read
  for (const n of [0, -1, "x", null, 1.5]) {
    assert.doesNotMatch(textOf(draw(ctx(), { ...lists({ complete: false, ratings_received_from: n }), from: at })), LINE);
    assert.ok(!Hs.reads(ctx(), lists({ complete: false, ratings_received_from: n })).some((r) => r.key === "from"));
  }
  // the route's own spelling only (snake case, as its as_of)
  assert.doesNotMatch(textOf(draw(ctx(), { ...lists({ complete: false, ratingsReceivedFrom: 61820 }), from: at })), LINE);
  // the section's fixture, gathered as the page does: the line by its block's day
  assert.match(textOf(draw(ctx())), /Ratings you received up to Thu 26 Nov 2026 may be missing here\./);
  assert.match(textOf(draw(ctx({ mine: false }))), /Ratings it received up to Thu 26 Nov 2026 may be missing here\./);
});

test("reads that fail say so plainly; an account with nothing yet is no error", () => {
  const all500 = {};
  for (const { key } of Hs.reads(ctx())) all500[key] = { error: { status: 500 } };
  assert.equal(textOf(draw(ctx(), all500)), "This validator didn't answer for these transactions. Try again in a minute.");
  const d = data();
  d[`txs:${X.W1}`] = { error: { status: 503 } };
  d[`txs:${X.W2}`] = { error: { status: 404 } };
  const t = textOf(draw(ctx(), d));
  assert.match(t, /Some of your wallets' transactions couldn't be read\./);
  assert.equal((t.match(/couldn't be read/g) || []).length, 1);
  assert.equal(textOf(draw(ctx(), {})), "Reading transactions…");
});
