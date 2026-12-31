// Transactions' two lists (plan 1.2, 3.10): All your transactions
// (txhistory.js), this computer's own transactions from the node's account
// history, merged across its accounts; and Waiting for you (waiting.js),
// the families' items, one action each, with their reads asked there too.
// Transactions' top draws the newest of the first (recentRecords).
//
//   node --test crates/node-ui/tools/txlists312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const L = await import("../assets/lib.js");
const H = await import("../assets/txhistory.js");
const W = await import("../assets/waiting.js");
const T = await import("../assets/transactions.js");
const F = await import("../assets/txfamilies.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const APP = src("../assets/app.js");
const ROUTE = APP.slice(APP.indexOf("function route("), APP.indexOf("// The page for an address the validator doesn't know."));

const E = 10n ** 18n;
const u = (x) => (BigInt(Math.round(x * 100)) * E / 100n).toString();
const ME = "0x7a3f00000000000000000000000000000000c91e";
const PK = "0x6a6a00000000000000000000000000000000beef";
const P = "0x" + "1d".repeat(32);
const SH = "0x" + "5e".repeat(32);
const OTHER = "0x91c2000000000000000000000000000000004b2e";
const NOW = 1797000000000;
const CHAIN = { state: "live", currency: { symbol: "$fake6529" }, network_id: "0x" + "4e".repeat(32) };
const id = (n) => "0x" + n.toString(16).padStart(64, "0");
// A transaction as the node lists it (node-api ChainTx).
const tx = (n, o = {}) => ({ id: id(n), kind: "0x0103", from: P, to: null, amount: null, asset: null, fee: u(0.02), max_fee: u(0.5), computation: 100, nonce: n, result: { ok: true, code: "0x0000" }, state: "final", block: { height: n, root: "0x" + "ab".repeat(32), time: NOW - (1000 - n) * 60000, position: 0, of: 1, final: true, safe: true }, final_time: null, final_eta: null, own: null, ...o });
const sent = (n, o = {}) => tx(n, { kind: "transfer", from: ME, to: OTHER, amount: u(5), own: "out", ...o });
const state = (o = {}) => ({ path: "/transactions/history", session: { admin: true, mode: "node" }, chain: CHAIN, chainMe: { wallet: ME }, hold: { for: ME, principal: P }, wl: { mem: { wallets: [{ address: PK, signers: [{ keyType: 6, keyAddress: PK }] }] } }, ...o });
// A get as app.js's, answered from `answers` by path: a value, an error,
// or nothing yet (undefined: still asked).
function fakeGet(answers) {
  const asked = [];
  const get = (name, path, ms, apply, onErr) => { asked.push([name, path, ms]); const a = answers[path]; if (a === undefined) return; if (a instanceof Error) onErr && onErr(a); else apply(a); };
  return { get, asked };
}
const page = (path, txs, more = false) => ({ [path]: { transactions: txs, more, as_of: { height: 1000, time: NOW, final: false } } });
const ACCT = (a) => `/api/v1/chain/account/${a}/txs?limit=${H.HISTORY_PAGE}`;
const BY_MEMBER = `/api/v1/chain/id/policy/by-member/${ME}?at=head`;
const shared = { [BY_MEMBER]: { data: { accounts: [{ account: SH, kind: "shared", member: true, classes: ["money"] }, { account: "0x" + "77".repeat(32), kind: "shared", member: false }, { account: "0x" + "66".repeat(32), kind: "identity", member: true }] } } };
const rows = (v) => { const ul = all(v.main, "ul.txh-list")[0]; return ul ? ul.children : []; };
const words = (li) => textOf(all(li, ".txh-w")[0]).replace(/ ([,.])/g, "$1");

test("this computer's accounts: its wallet, its identity, the shared wallets it is a member of and the 6529 wallets kept here, each read once", () => {
  const S = state();
  // before the shared wallets are read: the wallet, the identity, the 6529 wallet
  assert.deepEqual(H.accountsOf(S).map((x) => [x.acct, x.kind]), [[ME, "wallet"], [P, "identity"], [PK, "wallet"]]);
  const G = fakeGet({ ...shared });
  let drawn = 0;
  H.historyReads(S, G.get, () => { drawn++; });
  // the scan once a minute; each account's newest page, every 15 s here,
  // the shared wallet's as soon as the scan has named it
  assert.deepEqual(G.asked[0], ["txh:shared", BY_MEMBER, 60000]);
  assert.deepEqual(S.txh.shared, [SH], "a member's shared wallets only");
  assert.deepEqual(G.asked.slice(1).map(([n, p, ms]) => [n, p, ms]), [ME, P, SH, PK].map((a) => [`txh:${a}`, ACCT(a), H.HISTORY_READ_MS]));
  assert.equal(drawn, 1);
  // with them: each account once, the shared wallet beside the rest
  assert.deepEqual(H.accountsOf(S).map((x) => x.acct), [ME, P, SH, PK]);
  // on Transactions the same reads, less often, for its top: the lists
  // once a minute, as every family read there, the shared wallets' scan
  // every five minutes
  const G2 = fakeGet({ ...shared });
  H.historyReads(state(), G2.get, () => {}, H.RECENT_READ_MS, H.SHARED_RECENT_MS);
  assert.deepEqual(G2.asked[0], ["txh:shared", BY_MEMBER, 300000]);
  assert.ok(G2.asked.slice(1).every(([, , ms]) => ms === 60000));
  // a 6529 wallet's own identity, made at its sign-up, counts too
  const PK_ID = "0x" + "3c".repeat(32);
  const withId = state({ wl: { mem: { wallets: [{ address: PK, identity: PK_ID, signers: [] }] } } });
  assert.deepEqual(H.accountsOf(withId).map((x) => [x.acct, x.kind]), [[ME, "wallet"], [P, "identity"], [PK, "wallet"], [PK_ID, "identity"]]);
  // no wallet on this computer: nothing to read
  const none = state({ chainMe: null, hold: undefined, wl: { mem: { wallets: [] } } });
  const G3 = fakeGet({});
  H.historyReads(none, G3.get);
  assert.deepEqual(G3.asked, []);
  assert.deepEqual(H.accountsOf(none), []);
  // the 6529 wallets are read without making the wallet pages' state
  const bare = state({ wl: undefined });
  H.accountsOf(bare);
  assert.equal(bare.wl, undefined);
});

test("one list: every account's transactions newest first, each once; an account with more holds back what may sit between", async () => {
  const S = state();
  // the identity's handle claim is also in the wallet's list (its signer's)
  const answers = { ...shared, ...page(ACCT(ME), [sent(120), tx(118, { from: ME }), sent(100)], true), ...page(ACCT(P), [tx(119), tx(118, { from: ME }), tx(90)]), ...page(ACCT(SH), [tx(95, { from: SH, kind: "0x0108" })]), ...page(ACCT(PK), []) };
  H.historyReads(S, fakeGet(answers).get);
  let m = H.merged(S);
  // newest first, 118 once; the wallet has more past 100, so 95 and 90 wait
  assert.deepEqual(m.rows.map((t) => t.block.height), [120, 119, 118, 100]);
  assert.equal(m.more, true);
  // Older: the wallet's next page; then all of them, and no more
  const next = { [`/api/v1/chain/account/${ME}/txs?limit=${H.HISTORY_PAGE}&before=${id(100)}`]: { transactions: [sent(92), sent(80)], more: false, ratings_received_from: 61820 } };
  let redrawn = 0;
  await H.older(S, { rerender() { redrawn++; } }, async (p) => { if (!next[p]) throw new Error(`asked ${p}`); return next[p]; });
  assert.equal(redrawn, 2, "as it starts and as it ends");
  m = H.merged(S);
  assert.deepEqual(m.rows.map((t) => t.block.height), [120, 119, 118, 100, 95, 92, 90, 80]);
  assert.equal(m.more, false);
  // an older page that gives the block up to whose day received ratings may be missing
  assert.equal(m.from, 61820);
  // a transfer this computer sent that no block holds yet comes first
  const S2 = state();
  H.historyReads(S2, fakeGet({ ...shared, ...page(ACCT(ME), [sent(0, { block: null, state: "waiting_for_block", result: null, fee: null }), sent(50)]), ...page(ACCT(P), [tx(60)]), ...page(ACCT(SH), []), ...page(ACCT(PK), []) }).get);
  assert.deepEqual(H.merged(S2).rows.map((t) => (t.block ? t.block.height : "waiting")), ["waiting", 60, 50]);
  // a newer first page keeps the older pages already read
  H.historyReads(S, fakeGet({ ...shared, ...page(ACCT(ME), [sent(130), sent(120), tx(118, { from: ME })], true), ...page(ACCT(P), [tx(119), tx(118, { from: ME }), tx(90)]), ...page(ACCT(SH), [tx(95, { from: SH, kind: "0x0108" })]), ...page(ACCT(PK), []) }).get);
  assert.deepEqual(H.merged(S).rows.map((t) => t.block.height), [130, 120, 119, 118, 100, 95, 92, 90, 80]);
  // the block is the newest page's: one the node no longer gives (its
  // index filled) goes with the next answer, Older's included
  assert.equal(H.merged(S).from, null);
  const S5 = state();
  const withFrom = { ...shared, ...page(ACCT(ME), []), ...page(ACCT(P), [tx(10)]), ...page(ACCT(SH), []), ...page(ACCT(PK), []) };
  H.historyReads(S5, fakeGet({ ...withFrom, [ACCT(P)]: { ...withFrom[ACCT(P)], ratings_received_from: 61820 } }).get);
  assert.equal(H.merged(S5).from, 61820);
  H.historyReads(S5, fakeGet(withFrom).get);
  assert.equal(H.merged(S5).from, null);
});

test("the page: what each did in a sentence, when and where it is, its record; Older; and where others' things show", async () => {
  const S = state();
  H.historyReads(S, fakeGet({ ...shared, ...page(ACCT(ME), [sent(120), tx(118, { from: ME, kind: "0x0701" })], true), ...page(ACCT(P), [tx(119)]), ...page(ACCT(SH), []), ...page(ACCT(PK), []) }).get);
  const v = H.historyPage(S, null);
  assert.equal(v.top.on, "transactions");
  assert.equal(v.tab, "transactions");
  assert.equal(v.title, "All your transactions");
  assert.equal(textOf(all(v.main, "h1")[0]), "All your transactions");
  assert.equal(textOf(all(v.main, "p.lede")[0]), "What your wallets, your identity and your shared wallets signed, and what was sent to your wallets, newest first.");
  const r = rows(v);
  // this computer's identity signs as "you", as the records say
  assert.deepEqual(r.map(words), ["You sent 5.00 $fake6529 to 0x91c2…4b2e.", "You claimed a handle.", "You gave a rating."]);
  // when and where, and the record's own page
  assert.match(textOf(all(r[0], ".sub")[0]), / · Done$/);
  const open = all(r[0], "a.txh-open")[0];
  assert.equal(open.getAttribute("href"), `/chain/tx/${id(120)}`);
  assert.equal(open.getAttribute("data-nav"), "");
  assert.equal(open.getAttribute("aria-label"), "Its record: You sent 5.00 $fake6529 to 0x91c2…4b2e.");
  assert.equal(textOf(open), "Record");
  // Older, while there is more
  const btn = all(v.main, "button").find((b) => textOf(b) === "Older");
  assert.ok(btn);
  // what names you only in its body shows elsewhere, said once
  const note = all(v.main, "p.cap").map((x) => textOf(x).replace(/ ([,.])/g, "$1")).find((t) => t.startsWith("Things others did"));
  assert.equal(note, "Things others did that name you show where they apply, such as Waiting for you.");
  assert.equal(all(v.main, "a").find((a) => textOf(a) === "Waiting for you").getAttribute("href"), W.WAITING_PATH);
  // the page's words: plain, no spec terms, no style
  const t = textOf(v.main);
  assert.doesNotMatch(t, /\b(seamless(ly)?|effortless(ly)?|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily)\b|!|\bnonce\b|\bprincipal\b|\bbody\b|op code|0x0[0-9a-f]{3}\b/i);
  assert.equal(all(v.main, "[style]").length, 0);
});

test("the page's other states: no chain, reading, no wallet, nothing yet, an account that didn't answer", () => {
  const draw = (S) => textOf(H.historyPage(S, null).main);
  assert.match(draw(state({ chain: null })), /This release of the validator doesn't run the 6529 chain\./);
  assert.match(draw(state({ chain: { ...CHAIN, state: "off" } })), /The 6529 chain isn't running on this computer now\./);
  assert.match(draw(state({ chain: undefined })), /Reading your transactions…/);
  assert.match(draw(state({ chainMe: undefined })), /Reading your transactions…/);
  // the wallet is known, its shared wallets not yet
  assert.match(draw(state()), /Reading your transactions…/);
  assert.match(draw(state({ chainMe: null, hold: undefined, wl: { mem: { wallets: [] } } })), /This validator has no wallet on the 6529 chain yet\./);
  // read, and nothing on the chain yet: only where every list says it is
  // complete (a 404 is nothing for a wallet, which no rating names)
  const S = state();
  const gone = Object.assign(new Error("404"), { status: 404 });
  const done = (path, txs, o = {}) => { const v = page(path, txs); v[path] = { ...v[path], complete: true, ...o }; return v; };
  H.historyReads(S, fakeGet({ ...shared, [ACCT(ME)]: gone, ...done(ACCT(P), []), ...done(ACCT(SH), []), ...done(ACCT(PK), []) }).get);
  const empty = draw(S);
  assert.match(empty, /No transactions yet\./);
  assert.doesNotMatch(empty, /Reading|didn't answer|Older|Ratings (you|it) received/);
  // a 404 for the identity could hide the ratings it received: no claim
  const S0 = state();
  H.historyReads(S0, fakeGet({ ...shared, ...done(ACCT(ME), []), [ACCT(P)]: gone, ...done(ACCT(SH), []), ...done(ACCT(PK), []) }).get);
  assert.doesNotMatch(draw(S0), /No transactions yet/);
  // complete only where the read says so and there is no next page: a
  // list that says complete with more, or complete as anything but true,
  // makes no claim
  for (const o of [{ more: true }, { complete: "true" }, { complete: 1 }]) {
    for (const a of [ACCT(P), ACCT(SH)]) {
      const Sx = state();
      H.historyReads(Sx, fakeGet({ ...shared, [ACCT(ME)]: gone, ...done(ACCT(P), []), ...done(ACCT(SH), []), ...done(ACCT(PK), []), ...done(a, [], o) }).get);
      assert.equal(H.merged(Sx).complete, false, `${a} ${JSON.stringify(o)}`);
      assert.doesNotMatch(draw(Sx), /No transactions yet/, `${a} ${JSON.stringify(o)}`);
    }
  }
  // a list that doesn't say complete, or says it isn't: no claim, only
  // that this validator lists none
  const S1 = state();
  const fromLists = { ...shared, ...page(ACCT(ME), []), ...done(ACCT(P), [], { complete: false, ratings_received_from: 61820 }), ...done(ACCT(SH), []), ...done(ACCT(PK), []) };
  H.historyReads(S1, fakeGet(fromLists).get);
  assert.doesNotMatch(draw(S1), /No transactions yet/);
  assert.match(draw(S1), /This validator lists no transactions for you\./);
  assert.equal(H.merged(S1).from, 61820);
  assert.equal(H.merged(S1).complete, false);
  // the block a list gives: nothing until its time reads, then the
  // block's own day (by the block where the read fails); the
  // read is asked once an hour, by All your transactions alone (app.js)
  assert.doesNotMatch(draw(S1), /Ratings (you|it) received/);
  const BLOCK = "/api/v1/chain/block/61820";
  const at = { height: 61820, time: Date.UTC(2026, 11, 7, 9, 12, 40), state: "final" };
  const G1 = fakeGet({ [BLOCK]: at });
  let redrawn = 0;
  H.fromRead(S1, G1.get, () => { redrawn++; });
  assert.deepEqual(G1.asked, [["txh:block:61820", BLOCK, 3600000]]);
  assert.equal(redrawn, 1);
  // "you": All your transactions is yours
  assert.match(draw(S1), /Ratings you received up to Mon 7 Dec 2026 may be missing here\./);
  assert.doesNotMatch(draw(S1), /block 61,820|doesn't show|aren't listed|Ratings it/);
  const S1b = state();
  H.historyReads(S1b, fakeGet(fromLists).get);
  H.fromRead(S1b, fakeGet({ [BLOCK]: Object.assign(new Error("503"), { status: 503 }) }).get);
  assert.match(draw(S1b), /Ratings you received before block 61,820 may be missing here\./);
  // an identity no one rated, by REP or NIC (as Identity or Transactions
  // read it): no line, and no read; rated by either: the line
  const zero = { total: "0", raters: 0 }, one = { total: "500", raters: 1 };
  const where = (rep, nic) => [{ idv: { mine: { principalId: P, rep, nic } } }, { hold: { for: ME, principal: P, identity: { principalId: P, rep, nic } } }];
  for (const [rep, nic, shown] of [[zero, zero, false], [one, zero, true], [zero, one, true]]) for (const o of where(rep, nic)) {
    const S4 = state(o);
    H.historyReads(S4, fakeGet(fromLists).get);
    const G4 = fakeGet({ [BLOCK]: at });
    H.fromRead(S4, G4.get);
    assert.equal(G4.asked.length, shown ? 1 : 0);
    assert[shown ? "match" : "doesNotMatch"](draw(S4), /Ratings you received up to Mon 7 Dec 2026/);
  }
  // one account still on its way: what is read shows, and it says it reads
  const S2 = state();
  H.historyReads(S2, fakeGet({ ...shared, ...page(ACCT(ME), [sent(10)]), ...page(ACCT(P), []), ...page(ACCT(SH), []) }).get);
  assert.equal(rows(H.historyPage(S2, null)).length, 1);
  assert.match(draw(S2), /Reading your transactions…/);
  // one that failed: said once, what was read kept
  const S3 = state();
  H.historyReads(S3, fakeGet({ ...shared, ...page(ACCT(ME), [sent(10)]), [ACCT(P)]: Object.assign(new Error("503"), { status: 503 }), ...page(ACCT(SH), []), ...page(ACCT(PK), []) }).get);
  assert.match(draw(S3), /This validator didn't answer for some of your accounts\. It asks again in a few seconds\./);
  assert.doesNotMatch(draw(S3), /Reading/, "a failed account isn't still being read");
  assert.equal(rows(H.historyPage(S3, null)).length, 1);
});

test("Transactions' top: the newest few as records, null until every account is known, [] when there is nothing", () => {
  assert.equal(H.recentRecords(state({ chainMe: undefined })), null);
  const S = state();
  assert.equal(H.recentRecords(S), null, "the shared wallets and the lists not read");
  H.historyReads(S, fakeGet({ ...shared, ...page(ACCT(ME), [sent(120), sent(0, { block: null, state: "waiting_for_block", result: null, fee: null })]), ...page(ACCT(P), [tx(119)]), ...page(ACCT(SH), []) }).get);
  assert.equal(H.recentRecords(S), null, "one account's list still out");
  H.historyReads(S, fakeGet({ ...shared, ...page(ACCT(ME), [sent(0, { block: null, state: "waiting_for_block", result: null, fee: null }), sent(120)]), ...page(ACCT(P), [tx(119), tx(30), tx(20), tx(10)]), ...page(ACCT(SH), []), ...page(ACCT(PK), []) }).get);
  const r = H.recentRecords(S, 3);
  assert.deepEqual(r.map((x) => [x.txId, x.at, x.href, x.own]), [[id(0), null, `/chain/tx/${id(0)}`, "out"], [id(120), NOW - 880 * 60000, `/chain/tx/${id(120)}`, "out"], [id(119), NOW - 881 * 60000, `/chain/tx/${id(119)}`, null]]);
  assert.equal(r[0].rec.state.key, "waiting_for_block");
  assert.equal(L.short(r[1].rec.words[0].acct), L.short(ME));
  assert.equal(H.recentRecords(S).length, 5);
  // an account that keeps failing doesn't hide what the others read
  const S3 = state();
  H.historyReads(S3, fakeGet({ ...shared, ...page(ACCT(ME), [sent(120)]), [ACCT(P)]: Object.assign(new Error("503"), { status: 503 }), ...page(ACCT(SH), []), ...page(ACCT(PK), []) }).get);
  assert.deepEqual(H.recentRecords(S3).map((x) => x.txId), [id(120)]);
  // nothing anywhere: []
  const S2 = state();
  H.historyReads(S2, fakeGet({ ...shared, ...page(ACCT(ME), []), ...page(ACCT(P), []), ...page(ACCT(SH), []), ...page(ACCT(PK), []) }).get);
  assert.deepEqual(H.recentRecords(S2), []);
  assert.deepEqual(H.recentRecords(state({ chainMe: null, hold: undefined, wl: { mem: { wallets: [] } } })), []);
  // the words' context: every one of this computer's accounts is "you",
  // its identity and shared wallet named so
  const C = H.recordCtx(S);
  for (const a of [ME, P, SH, PK]) assert.equal(C.mine(a, null), true, a);
  assert.equal(C.mine(OTHER, null), false);
  assert.deepEqual([C.name(P), C.name(SH)], [{ handle: null, kind: "identity" }, { handle: null, kind: "shared" }]);
  assert.equal(C.href(OTHER), `/chain/account/${OTHER}`);
});

test("Waiting for you: the families' items, one action each; nothing waiting says so; its reads asked there as on Transactions", () => {
  assert.equal(W.WAITING_PATH, "/transactions/waiting");
  const S = { path: W.WAITING_PATH, session: { admin: true, mode: "node" }, chain: CHAIN, idv: { ops: { ops: [] } } };
  // the line's families have no items: one line, nothing else
  const v = W.waitingPage(S, null);
  assert.equal(v.top.on, "transactions");
  assert.equal(v.title, "Waiting for you");
  assert.equal(textOf(all(v.main, "h1")[0]), "Waiting for you");
  assert.equal(textOf(all(v.main, "p.lede")[0]), "What needs you on the 6529 chain, one action each.");
  assert.match(textOf(v.main), /Nothing waits for you\.$/);
  // a family's items, each to its one place to act
  const fam = {
    txReads: () => [{ key: "probe.claims", url: "/api/v1/chain/probe/claims" }],
    txWaiting: (s, reads) => (reads["probe.claims"] ? [{ key: "claims", count: reads["probe.claims"].n, words: "Payments to claim", route: "/transactions/send" }, { key: "none", count: 0, words: "Nothing here", route: "/transactions" },
      // never a link out of this app
      { key: "out1", count: 1, words: "Elsewhere", route: "https://elsewhere.example/claim" }, { key: "out2", count: 1, words: "Elsewhere", route: "//elsewhere.example/claim" }, { key: "out3", count: 1, words: "Elsewhere", route: "/claim?x=1" }] : []),
  };
  const fams = [...F.FAMILIES, fam];
  // its read not answered yet: it says it reads, never "nothing"
  let p = W.waitingPage(S, null, fams);
  assert.match(textOf(p.main), /Reading what waits for you…/);
  assert.doesNotMatch(textOf(p.main), /Nothing waits for you/);
  // answered: the item, its count, its link
  S.txReads = { "probe.claims": { n: 2 } };
  p = W.waitingPage(S, null, fams);
  const rowsW = all(p.main, "a.txp-row");
  assert.equal(rowsW.length, 1);
  assert.equal(rowsW[0].getAttribute("href"), "/transactions/send");
  assert.equal(textOf(rowsW[0]), "Payments to claim 2 waiting");
  // failed: said, and nothing invented, not even "nothing"
  S.txReads = {};
  S.txReadsFailed = { "probe.claims": true };
  const failed = textOf(W.waitingPage(S, null, fams).main);
  assert.match(failed, /This validator didn't answer for some of these\. It asks again in a minute\.$/);
  assert.doesNotMatch(failed, /Nothing waits for you|Reading/);
  // no chain here
  assert.match(textOf(W.waitingPage({ ...S, chain: null }, null).main), /This release of the validator doesn't run the 6529 chain\./);
  // app.js: Waiting for you reads the families' reads, GET ops and the
  // identity, as Transactions does
  assert.ok(APP.includes("const txPage = S.path === \"/transactions\" || S.path === HISTORY_PATH || S.path === WAITING_PATH || S.path === CANCEL_PATH;"));
  const block = APP.slice(APP.indexOf("  if (node && txPage) {\n    const was = opsKey("), APP.indexOf("familyReads(S, get, () => { lastKey = \"\"; });") + 60);
  assert.ok(block.includes("familyReads(S, get"), "the families' reads inside the txPage block");
  assert.ok(APP.includes("if (node && (txPage || ((S.path === \"/account\" || S.path === \"/awards\") && identityHolds(S)))) holdingsReads("));
});

test("route() draws both lists; the history reads run there and on Transactions; Back goes to Transactions", () => {
  assert.equal(H.HISTORY_PATH, "/transactions/history");
  assert.ok(ROUTE.includes("if (p === HISTORY_PATH) return yourTransactionsPage(S, A);"));
  // not the History tab's own page (pages.js history, imported as historyPage)
  assert.match(APP, /import \{ historyPage as yourTransactionsPage, historyReads, fromRead, HISTORY_PATH,/);
  assert.ok(ROUTE.includes("if (p === WAITING_PATH) return waitingPage(S, A);"));
  assert.ok(APP.includes('if (node && S.path === HISTORY_PATH) { historyReads(S, get, () => { lastKey = ""; }, HISTORY_READ_MS, SHARED_READ_MS); fromRead(S, get, () => { lastKey = ""; }); }'));
  assert.ok(APP.includes('if (node && S.path === "/transactions") historyReads(S, get, () => { lastKey = ""; }, RECENT_READ_MS, SHARED_RECENT_MS);'));
  assert.deepEqual([H.HISTORY_READ_MS, H.RECENT_READ_MS, H.SHARED_READ_MS, H.SHARED_RECENT_MS], [15000, 60000, 60000, 300000]);
  // Transactions asks nothing more often than once a minute (interface v2's floor)
  assert.ok(H.RECENT_READ_MS >= T.FAMILY_READ_MS && H.SHARED_RECENT_MS >= T.FAMILY_READ_MS);
  assert.equal(L.backParent(H.HISTORY_PATH), "/transactions");
  assert.equal(L.backParent(W.WAITING_PATH), "/transactions");
  // neither imports the other's chain of modules: the top draws from both
  assert.doesNotMatch(src("../assets/txhistory.js"), /from "\.\/(waiting|transactions|txfamilies)\.js"/);
});

test("the History tab links All your transactions, beside the validator's own history", async () => {
  const FX = await import("./fixtures.mjs");
  const P = await import("../assets/pages.js");
  const V = await import("../assets/views.js");
  const T0 = V.MAINNET_FIRST_DAY + 3;
  const st = FX.status({ today: T0, grantedFor: FX.ACCOUNT, cycles: [FX.rec(T0, "OPEN")] });
  const S = FX.state(st, { grants: [FX.grant({ from: T0 - 3, state: "EFFECTIVE" })], cycles: [FX.rec(T0, "OPEN")] });
  const v = P.history(S, FX.actions());
  const link = all(v.main, "a").find((a) => textOf(a) === "All your transactions");
  assert.ok(link, "the link");
  assert.equal(link.getAttribute("href"), H.HISTORY_PATH);
  assert.equal(link.getAttribute("data-nav"), "");
  assert.equal(textOf(link.parentNode).replace(/ ([,.])/g, "$1"), "What your wallets and your identity sent and signed on the 6529 chain is in All your transactions.");
  // in the page's head, under its headline
  assert.ok(all(all(v.main, ".pagehead")[0], "a").includes(link));
  const PAGES = src("../assets/pages.js");
  const at = PAGES.indexOf("export function history(S, A)");
  const body = PAGES.slice(at, PAGES.indexOf("\n}\n", at));
  assert.ok(body.includes('h("p.cap.mt8", tr("What your wallets and your identity sent and signed on the 6529 chain is in "), h("a", { href: "/transactions/history", "data-nav": "" }, tr("All your transactions")), ".")'));
  assert.equal("/transactions/history", H.HISTORY_PATH);
  // in the page's head, under its headline
  assert.ok(body.indexOf("All your transactions") < body.indexOf('h("section.split"'));
});
