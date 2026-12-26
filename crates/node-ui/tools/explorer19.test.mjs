// rc.19, the block explorer (assets/explorer.js; 14 Nov 2026: "the
// chain page is the natural page for the block by block table — and block
// explorer etc"): search in Chain's Blocks heading and its own page, and a
// page for a block, a transaction and an account, each from the node's
// routes as the fake node answers them (tools/fakechain.json's
// stories.awards.explorer, which tests/fake_chain.rs keeps equal to the
// fake). What the node didn't record the pages say it didn't record, never
// done or failed, never a time it doesn't have.
//
//   node --test crates/node-ui/tools/explorer19.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { actions } from "./fixtures.mjs";

installDom();
const E = await import("../assets/explorer.js");
const P = await import("../assets/chainpage.js");
const L = await import("../assets/lib.js");
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
const SRC = readFileSync(new URL("../assets/explorer.js", import.meta.url), "utf8");
const C = await import("../assets/chain.js");
const ROUTES = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");

// ---------------------------------------------------------------- the fake's answers
const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const STORY = FAKE.stories.awards, X = STORY.explorer;
const CHAIN = STORY.chain, YOU = STORY.awards.account;
const TODAY = Math.floor(CHAIN.head.time / 86400000);
const clone = (x) => JSON.parse(JSON.stringify(x));
const BLOCK = 57693, HEAD = CHAIN.head.height, OLD = 13, NOVOTES = 100;
const blocks = [...Object.values(X.blocks), X.off_chain];
const txs = [...Object.values(X.tx), ...X.off_chain.transactions.map((t) => ({ ...t, as_of: X.off_chain.as_of }))];
const accounts = Object.values(X.account);
const finds = Object.values(X.find).map((f) => (Array.isArray(f) ? { q: f[0].root.slice(0, 6), matches: f } : f));
const asOf = X.blocks[String(HEAD)].as_of;
// several matches at once, as a prefix shared by many would find
const SEVERAL = { q: "0x7a3f", matches: [...X.find.account.matches, ...X.find.prefix.matches, ...X.find.date.matches, { kind: "key", key_id: X.account.own.keys[0].key_id, key_code: X.account.own.keys[0].key_code, account: YOU, own: true }, { kind: "tx", id: X.tx.own.id, height: X.tx.own.block.height, state: "final" }], as_of: asOf };

// One GET as the fake answers it; route 6's proposer filter over the day's rows.
function answer(url) {
  const u = new URL(url, "http://x"), p = u.pathname;
  const ok = (v) => (v == null ? [404, { error: "not here" }] : [200, clone(v)]);
  let m;
  if (p === "/api/v1/chain") return ok(CHAIN);
  if (p === "/api/v1/awards") return ok(STORY.awards);
  if (p === "/api/v1/chain/me") return ok(STORY.me);
  if (p === "/api/v1/awards/network/days") return ok(STORY.network.days);
  if (p === "/api/v1/chain/find") {
    const q = u.searchParams.get("q");
    return ok(q === SEVERAL.q ? SEVERAL : finds.find((f) => f.q === q) || { q, matches: [], as_of: asOf });
  }
  if ((m = /^\/api\/v1\/chain\/block\/(\d+|0x[0-9a-f]{64})$/.exec(p))) return ok(/^0x/.test(m[1]) ? blocks.find((b) => b.root === m[1]) : X.blocks[m[1]]);
  if ((m = /^\/api\/v1\/chain\/tx\/(0x[0-9a-f]{64})$/.exec(p))) return ok(txs.find((t) => t.id === m[1]));
  if ((m = /^\/api\/v1\/chain\/account\/(0x[0-9a-f]+)\/transfers$/.exec(p))) return ok(m[1] === X.account.validator.account ? X.account_transfers : { transfers: [], more: false });
  if ((m = /^\/api\/v1\/chain\/account\/(0x[0-9a-f]+)$/.exec(p))) return ok(accounts.find((a) => a.account === m[1]));
  if ((m = /^\/api\/v1\/awards\/network\/day\/(\d+)\/blocks$/.exec(p))) {
    const v = STORY.network.blocks[m[1]];
    if (!v) return [404, { error: "no such day" }];
    // as a node that doesn't filter would: the page's own guard keeps the account's rows
    return ok(u.searchParams.get("proposer") ? { ...v, next_after_slot: null } : v);
  }
  return [404, { error: "not here" }];
}

// The page's state after app.js's reads for a path (twice, as app.js reads
// again while the page shows).
function read(path, o = {}) {
  const [p, q] = path.split("?");
  const S = { path: p, search: q ? `?${q}` : "", ...(o.S || {}) };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push([url, ms]);
    const [code, body] = (o.answer || answer)(url);
    if (code === 200) ok(body); else if (bad) bad({ status: code });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  return { S, asked };
}
const view = (path, o) => E.explorerPage(read(path, o).S, actions());
const text = (v) => textOf(v.main);
const hero = (v) => all(v.main, "section.exhero")[0];
const answerOf = (v) => textOf(all(v.main, "[data-answer]")[0]);
const hrefs = (n) => all(n, "a").map((a) => [textOf(a), a.getAttribute("href")]);
const body = (n) => all(all(n, "tbody")[0], "tr");
const tags = (v) => all(all(hero(v), "div.eyebrow1")[0], "span.tag,a.tag").map(textOf);
const facts = (v) => textOf(all(all(v.main, "figure")[0], "dl.chfacts")[0]);
const sections = (v) => all(v.main, "section.exsec");
const short = (x, a, b) => L.short(x, a, b);
const re = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const n = (x) => Number(x).toLocaleString("en-US");
const day = (ms) => L.dayDate(Math.floor(ms / 86400000));
const hms = (ms) => new Date(ms).toISOString().slice(11, 19);
const coins = (u) => { const c = BigInt(u) / 10n ** 16n; return `${n(c / 100n)}.${String(c % 100n).padStart(2, "0")}`; };
const with_ = (path, v) => (url) => (new URL(url, "http://x").pathname === path ? [200, clone(v)] : answer(url));

// ---------------------------------------------------------------- addresses
test("the explorer's addresses: a block by height or root, a transaction, an account, search; all under Chain", () => {
  assert.deepEqual(E.explorerOf(`/chain/block/${BLOCK}`), { page: "block", id: String(BLOCK) });
  assert.deepEqual(E.explorerOf("/chain/block/007"), { page: "block", id: "7" }, "a height reads as its number");
  const root = "0x" + "AB".repeat(32);
  assert.deepEqual(E.explorerOf(`/chain/block/${root}`), { page: "block", id: root.toLowerCase() });
  assert.deepEqual(E.explorerOf(`/chain/tx/${X.tx.own.id}`), { page: "tx", id: X.tx.own.id });
  assert.deepEqual(E.explorerOf(`/chain/account/${YOU}`), { page: "account", id: YOU });
  assert.deepEqual(E.explorerOf(`/chain/account/0x${"44".repeat(32)}`), { page: "account", id: `0x${"44".repeat(32)}` }, "an identity account");
  assert.deepEqual(E.explorerOf("/chain/find"), { page: "find", id: null });
  for (const p of ["/chain", "/chain/day/20797", "/chain/block/", "/chain/block/0x12", "/chain/tx/123", "/chain/account/0x33", "/chain/find/x", "/chain/block/1234567890123456"]) assert.equal(E.explorerOf(p), null, p);
  // Chain's table links its rows here (rc.18 left them null)
  assert.equal(P.blockHref(57861), "/chain/block/57861");
  assert.equal(P.accountHref(YOU.toUpperCase().replace("0X", "0x")), `/chain/account/${YOU}`);
  assert.equal(P.blockHref(null), null);
  assert.equal(E.txHref(X.tx.own.id), `/chain/tx/${X.tx.own.id}`);
  assert.equal(E.findHref("14 Nov"), "/chain/find?q=14%20Nov");
  // Back goes to Chain, which keeps the Chain tab marked
  for (const p of ["/chain/find", `/chain/block/${BLOCK}`, `/chain/tx/${X.tx.own.id}`, `/chain/account/${YOU}`]) assert.equal(L.backParent(p), "/chain", p);
  const v = view(`/chain/block/${BLOCK}`);
  assert.equal(v.top.on, "chain");
  assert.equal(v.tab, "chain");
  assert.equal(v.title, `Block ${n(BLOCK)}`);
  // app.js routes them and reads for them; the server serves the page
  assert.match(APP, /import \{ explorerPage, explorerReads, isExplorerPath, leaveTransaction \} from "\.\/explorer\.js";/);
  assert.match(APP, /if \(isExplorerPath\(p\)\) return explorerPage\(S, A\);/);
  assert.match(APP, /if \(node && isExplorerPath\(S\.path\)\) explorerReads\(S, get\);/);
  assert.match(APP, /const chainNow = isChainPath\(S\.path\) \|\| isExplorerPath\(S\.path\) \? \{ c: S\.chain, a: S\.awards, v: S\.chainAuth, b: S\.chainSeq, q: S\.search \} : null;/);
  assert.match(ROUTES, /if path == "\/chain\/find" \{\n        return true;\n    \}/);
  assert.match(readFileSync(new URL("../src/assets.rs", import.meta.url), "utf8"), /"explorer\.js" => "text\/javascript; charset=utf-8",/);
  // Send's receipt names its transaction's page, in a block or still waiting (0.29.0)
  assert.match(readFileSync(new URL("../assets/send.js", import.meta.url), "utf8"), /h\("dd", h\("a\.mono", \{ href: `\/chain\/tx\/\$\{String\(t\.id\)\.toLowerCase\(\)\}`, "data-nav": "" \}, short\(t\.id\)\)\)/);
});

test("a query stays only where the page reads it: search's q and Chain's proposer", () => {
  for (const [p, q, keep] of [["/chain/find", "?q=0x9d46", true], ["/chain/find", "?x=1", false], ["/chain", `?proposer=${YOU}`, true], [`/chain/day/${TODAY - 1}`, `?proposer=${YOU}`, true], ["/chain", "?q=1", false], ["/account", `?proposer=${YOU}`, false], [`/chain/block/${BLOCK}`, "?q=1", false]]) assert.equal(P.keepsQuery(p, q), keep, `${p}${q}`);
  // a link opens another page: another path, or the same with another query
  const on = { path: "/chain", search: `?proposer=${YOU}` };
  const url = (u) => new URL(u, "http://x");
  assert.equal(P.opensPage(url("/chain#blocks"), on), true, "All of the day's blocks clears the filter");
  assert.equal(P.opensPage(url(`/chain?proposer=${YOU}#blocks`), on), false, "the same page: only its hash");
  assert.equal(P.opensPage(url("/chain#blocks"), { path: "/chain", search: "" }), false);
  assert.equal(P.opensPage(url("/chain/find?q=1"), { path: "/chain/find", search: "?q=2" }), true);
  assert.equal(P.opensPage(url("/grant"), { path: "/grant", search: "" }), true, "the grant page always starts again");
  assert.match(APP, /if \(opensPage\(url, S\)\) \{/);
  assert.match(APP, /S\.search = q && keepsQuery\(S\.path, `\?\$\{q\}`\) \? `\?\$\{q\}` : "";/);
  assert.match(APP, /window\.addEventListener\("popstate", \(\) => go\(location\.pathname \+ location\.search, false\)\);/);
  assert.match(APP, /&& !keepsQuery\(location\.pathname, location\.search\)\) history\.replaceState\(null, "", location\.pathname\);/);
  assert.equal(E.queryOf({ search: "?q=0x5eed" }, "q"), "0x5eed");
  assert.equal(E.queryOf({ search: "" }, "q"), null);
});

// ---------------------------------------------------------------- what the box takes
test("search reads digits, IDs and prefixes for the node, and dates itself", () => {
  assert.deepEqual(E.asked("58431", TODAY), { kind: "ask", q: "58431" });
  assert.deepEqual(E.asked("58,431", TODAY), { kind: "ask", q: "58431" }, "a height with commas");
  assert.deepEqual(E.asked(" 0x9D46 ", TODAY), { kind: "ask", q: "0x9d46" });
  assert.deepEqual(E.asked("4ffdbfe1", TODAY), { kind: "ask", q: "4ffdbfe1" }, "a key code");
  assert.deepEqual(E.asked(YOU, TODAY), { kind: "ask", q: YOU });
  assert.deepEqual(E.asked("", TODAY), { kind: "empty" });
  for (const bad of ["abc", "0x12", "hello", "58,43", "0x" + "1".repeat(65)]) assert.equal(E.asked(bad, TODAY).kind, "bad", bad);
  // dates as the node reads them (node_api::chain::FindText), and a weekday before one
  const d = (y, m, dd) => Math.floor(Date.UTC(y, m - 1, dd) / 86400000);
  const ty = new Date(TODAY * 86400000).getUTCFullYear();
  assert.deepEqual(E.asked("2026-11-14", TODAY), { kind: "day", day: d(2026, 11, 14) });
  assert.equal(E.dateOf("14 Nov", TODAY), d(ty, 11, 14));
  assert.equal(E.dateOf("Nov 14", TODAY), d(ty, 11, 14));
  assert.equal(E.dateOf("Sat 14 Nov", TODAY), d(ty, 11, 14));
  assert.equal(E.dateOf("14 November 2025", TODAY), d(2025, 11, 14));
  assert.equal(E.dateOf("31 Dec", TODAY), d(ty - 1, 12, 31), "a date after today is last year's");
  assert.equal(E.dateOf("31 Feb", TODAY), null);
  // the fake's own date search names the same day
  assert.equal(E.dateOf(X.find.date.q, TODAY), X.find.date.matches[0].day);
});

test("Enter: one match opens its page, several or none list on /chain/find, a date its day's blocks", () => {
  const S = { chain: CHAIN, awards: STORY.awards };
  assert.equal(E.enterTo(S, X.find.height.q, X.find.height.matches), `/chain/block/${BLOCK}`);
  assert.equal(E.enterTo(S, X.find.account.q, X.find.account.matches), `/chain/account/${YOU}`);
  assert.equal(E.enterTo(S, "0x7a3f", SEVERAL.matches), "/chain/find?q=0x7a3f");
  assert.equal(E.enterTo(S, X.find.nothing.q, []), `/chain/find?q=${X.find.nothing.q}`);
  assert.equal(E.enterTo(S, "zz", null), "/chain/find?q=zz");
  assert.equal(E.enterTo(S, "", null), null);
  const iso = (dd) => new Date(dd * 86400000).toISOString().slice(0, 10);
  assert.equal(E.enterTo(S, iso(TODAY), null), "/chain#blocks", "today's blocks are Chain's");
  assert.equal(E.enterTo(S, iso(TODAY - 1), null), `/chain/day/${TODAY - 1}#blocks`);
  assert.equal(E.enterTo(S, "1999-01-01", null), "/chain/find?q=1999-01-01", "a day the chain doesn't have");
  // a match opens where it is: an off-chain block by its root, a key on its account
  const M = (m) => E.matchOf(S, m);
  assert.equal(M(X.find.off_chain[0]).href, `/chain/block/${X.off_chain.root}`);
  assert.equal(M(SEVERAL.matches[3]).href, `/chain/account/${YOU}#keys`);
  assert.equal(M(X.find.date.matches[0]).href, `/chain/day/${X.find.date.matches[0].day}#blocks`);
  assert.equal(M({ kind: "unknown" }), null, "a kind this release doesn't know shows nothing");
});

test("each match in words: what it is, its value, and a line that says what is final", () => {
  const S = { chain: CHAIN, awards: STORY.awards };
  const w = (m) => { const x = E.matchOf(S, m); return [x.k, textOf(L.h("span", x.v)), textOf(L.h("span", x.sub))]; };
  const b = X.find.height.matches[0];
  assert.deepEqual(w(b), ["Block", n(BLOCK), `${short(b.root, 6, 4)} · Final`]);
  assert.match(w({ ...b, state: "not_final" })[2], / · Not final yet$/);
  assert.match(w(X.find.off_chain[0])[2], / · Not on the chain$/);
  assert.deepEqual(w({ kind: "tx", id: X.tx.own.id, height: null, state: "waiting_for_block" }), ["Transaction", short(X.tx.own.id, 6, 4), "Not in a block yet"]);
  assert.equal(w(SEVERAL.matches[4])[2], `Block ${n(X.tx.own.block.height)} · Final`);
  assert.equal(w({ kind: "tx", id: X.tx.failed.id, height: 5, state: "failed" })[2], "Block 5 · Failed");
  assert.deepEqual(w(X.find.account.matches[0]), ["Wallet", "You", `${short(YOU)} · Validator, 2 keys`], "this computer's wallet is You, the address typed under it");
  assert.deepEqual(w({ kind: "account", account: X.account.holder.account, own: false, validator: false, keys: 0 }), ["Wallet", short(X.account.holder.account), "Not a validator"]);
  // a 64-digit account is what the node's identity route says it is
  // (29 Nov: never "account"): an identity, a shared wallet, or an ID
  // while it doesn't say
  const P64 = "0x" + "1d".repeat(32), Q64 = "0x" + "2e".repeat(32);
  assert.equal(w({ kind: "account", account: P64, own: false, validator: false, keys: 0 })[0], "ID");
  S.ex.names[P64] = { handle: null, kind: "identity" };
  S.ex.names[Q64] = { handle: null, kind: "shared" };
  assert.equal(w({ kind: "account", account: P64, own: false, validator: false, keys: 0 })[0], "Identity");
  assert.equal(w({ kind: "account", account: Q64, own: false, validator: false, keys: 0 })[0], "Shared wallet");
  // and the account's own page names it the same way, in its title
  for (const [id, word] of [[P64, "Identity"], [Q64, "Shared wallet"], ["0x" + "3f".repeat(32), "ID"]]) {
    S.ex.account[id] = null;
    const v = E.explorerPage({ ...S, path: `/chain/account/${id}` }, { rerender() {}, go() {} });
    assert.equal(v.title, `${word} ${short(id)}`);
    assert.match(textOf(v.main), new RegExp(`This validator knows no ${word === "ID" ? "ID" : word.toLowerCase()} `));
  }
  assert.deepEqual(w(SEVERAL.matches[3]), ["Key", X.account.own.keys[0].key_code, "Yours"]);
  assert.deepEqual(w({ kind: "key", key_id: "0x1", key_code: "ae1db5b9", account: X.account.validator.account, own: false }), ["Key", "ae1db5b9", `Of ${short(X.account.validator.account)}`]);
  assert.deepEqual(w({ kind: "key", key_id: "0x1", key_code: "ae1db5b9", account: null, own: false }), ["Key", "ae1db5b9", "Its wallet isn't known"]);
});

// ---------------------------------------------------------------- the box on Chain
test("the box in Chain's Blocks heading, before the day picker, and what it found under it", () => {
  const S = { path: "/chain", search: "", chain: CHAIN, awards: STORY.awards, find: { q: "0x7a3f", res: { "0x7a3f": SEVERAL }, sel: 1, open: true } };
  const box = E.searchBox(S, actions());
  const input = all(box, "input")[0];
  assert.equal(input.getAttribute("id"), "exq");
  assert.equal(input.getAttribute("role"), "combobox");
  assert.equal(input.getAttribute("aria-label"), "Search the chain");
  assert.equal(input.getAttribute("aria-controls"), "exlist");
  assert.equal(input.getAttribute("aria-expanded"), "true");
  assert.equal(input.getAttribute("aria-activedescendant"), "exopt1", "the option the arrows chose");
  assert.equal(input.getAttribute("enterkeyhint"), "search");
  assert.equal(input.getAttribute("placeholder"), "Block, transaction, wallet, key or date");
  const drop = all(box, "div.exdrop")[0];
  const listbox = all(drop, "div#exlist")[0];
  assert.equal(listbox.getAttribute("role"), "listbox");
  const live = all(document.body, "div#exlive");
  assert.equal(live.length, 1, "one live region, outside the page the app redraws");
  assert.equal(live[0].getAttribute("role"), "status");
  assert.equal(live[0].textContent, "5 found", "the count, said as it changes");
  const opts = all(listbox, "a");
  assert.equal(opts.length, SEVERAL.matches.length);
  assert.ok(opts.every((a) => a.getAttribute("role") === "option" && a.hasAttribute("data-nav") && a.getAttribute("tabindex") === "-1"), "options, out of the tab order");
  assert.equal(opts[1].getAttribute("aria-selected"), "true");
  assert.match(textOf(drop), new RegExp(`^5 found Starts with 7a3f Wallet You ${re(short(YOU))} · Validator, 2 keys Block `));
  // a press on the list keeps the focus in the box, so the click lands (WebKit)
  let kept = false;
  for (const f of drop.listeners.mousedown) f({ preventDefault() { kept = true; } });
  assert.ok(kept);
  // none found, a text it can't search, and while the node answers
  S.find = { q: "0xffffffff", res: { "0xffffffff": X.find.nothing }, sel: -1, open: true };
  assert.equal(textOf(all(E.searchBox(S, null), "div.exdrop")[0]), "Not on this chain");
  assert.equal(all(document.body, "div#exlive")[0].textContent, "Not on this chain");
  assert.equal(all(document.body, "div#exlive").length, 1);
  assert.equal(all(E.searchBox(S, null), "input")[0].getAttribute("aria-controls"), null, "no list to name");
  S.find = { q: "0xbeef", res: { "0xbeef": { error: true } }, sel: -1, open: true };
  assert.equal(textOf(all(E.searchBox(S, null), "div.exdrop")[0]), "This validator didn't answer. Try again.");
  S.find = { q: "zz top", res: {}, sel: -1, open: true };
  assert.equal(textOf(all(E.searchBox(S, null), "div.exdrop")[0]), "A block number, an ID, a wallet, a key code or a date");
  S.find = { q: "0xbeef", res: {}, sel: -1, open: true };
  assert.equal(textOf(all(E.searchBox(S, null), "div.exdrop")[0]), "Searching…");
  // closed: no list
  S.find.open = false;
  assert.equal(all(E.searchBox(S, null), "div.exdrop").length, 0);
  assert.equal(all(E.searchBox(S, null), "input")[0].getAttribute("aria-expanded"), "false");
  // a date: that day's blocks, the one match, read here, not asked of the node
  const iso = new Date((TODAY - 1) * 86400000).toISOString().slice(0, 10);
  S.find = { q: iso, res: {}, sel: -1, open: true };
  assert.deepEqual(hrefs(all(E.searchBox(S, null), "div.exdrop")[0]), [[`Day ${L.dayDate(TODAY - 1)} Its blocks`, `/chain/day/${TODAY - 1}#blocks`]]);
});

test("typing asks the node once the holder pauses; Enter opens the one match; the arrows choose", async () => {
  const S = { path: "/chain", search: "", chain: CHAIN, awards: STORY.awards };
  const went = [];
  let redraws = 0;
  const A = { rerender() { redraws++; }, go: (p) => went.push(p) };
  const was = globalThis.fetch;
  const fetched = [];
  globalThis.fetch = async (url) => { fetched.push(String(url)); const [code, b] = answer(String(url)); return { ok: code === 200, status: code, json: async () => b }; };
  const keys = async (k, value) => { for (const f of all(E.searchBox(S, A), "input")[0].listeners.keydown) await f({ key: k, preventDefault() {}, target: { value } }); };
  try {
    for (const f of all(E.searchBox(S, A), "input")[0].listeners.input) f({ target: { value: String(BLOCK) } });
    assert.equal(S.find.q, String(BLOCK));
    assert.equal(S.find.open, true);
    assert.ok(redraws >= 1);
    await new Promise((r) => setTimeout(r, 300));
    assert.deepEqual(fetched, [`/api/v1/chain/find?q=${BLOCK}`]);
    assert.equal(S.find.res[String(BLOCK)].matches.length, 1);
    await keys("Enter", String(BLOCK));
    assert.deepEqual(went, [`/chain/block/${BLOCK}`]);
    assert.equal(S.find.q, "", "the box empties once a match opens");
    // several: Enter lists them on /chain/find
    S.find = { q: "0x7a3f", res: {}, sel: -1, open: true };
    await keys("Enter", "0x7a3f");
    assert.equal(went[1], "/chain/find?q=0x7a3f");
    // the arrows choose, Enter opens the chosen one, Escape closes
    S.find = { q: "0x7a3f", res: { "0x7a3f": SEVERAL }, sel: -1, open: true };
    await keys("ArrowDown");
    assert.equal(S.find.sel, 0);
    await keys("ArrowUp");
    assert.equal(S.find.sel, SEVERAL.matches.length - 1, "up from the first wraps to the last");
    await keys("Enter", "0x7a3f");
    assert.equal(went[2], E.matchOf(S, SEVERAL.matches[SEVERAL.matches.length - 1]).href);
    S.find = { q: "0x7a3f", res: {}, sel: -1, open: true };
    await keys("Escape");
    assert.equal(S.find.open, false);
    // a key's match goes to its account's keys
    S.find = { q: "0x7a3f", res: { "0x7a3f": SEVERAL }, sel: 3, open: true };
    await keys("Enter", "0x7a3f");
    assert.equal(went[3], `/chain/account/${YOU}#keys`);
    assert.equal(S.wantHash, "keys", "the page scrolls to the keys once it shows");
  } finally { globalThis.fetch = was; }
});

test("Chain's Blocks heading holds the box; its rows link each block and account", () => {
  // the fake's page of a day's blocks, its newest the head, as Chain reads it
  const D = 20796, page = STORY.network.blocks[String(D)], last = page.rows[page.rows.length - 1];
  const S = { path: "/chain", search: "", chain: { ...CHAIN, head: { height: last.height, slot: last.slot, time: last.time, root: last.root } }, awards: STORY.awards, chainMe: STORY.me };
  P.chainBlockReads(S, (name, url, ms, ok) => { const [code, b] = answer(url); if (code === 200) ok(b); });
  const sec = P.blocksSection(S, actions());
  const tools = all(sec, "div.chblocks-tools")[0];
  assert.deepEqual(tools.children.map((x) => x.getAttribute("class")), ["exsearch", "chday"], "the search first, then the day picker");
  const rows = all(sec, "details.na-blk");
  assert.ok(rows.length >= 10);
  const r = rows.find((x) => !x.classList.contains("me"));
  const links = hrefs(all(r, "summary")[0]);
  assert.match(links[0][1], /^\/chain\/block\/\d+$/);
  assert.match(links[1][1], /^\/chain\/account\/0x[0-9a-f]{40}$/);
  // the links look like links in the table (rc.18's cells were text)
  assert.match(CSS, /\.chblocks \.na-brow a \{ color: var\(--you-ink\); \}/);
});

// ---------------------------------------------------------------- a block
test("a final block: its height, who made it, what it holds and the votes it carried", () => {
  const b = X.blocks[String(BLOCK)], v = view(`/chain/block/${BLOCK}`);
  const H = hero(v);
  assert.deepEqual(H.children.map((x) => x.getAttribute("class")), ["htext exhead", "figure chfig hfig"], "the words, then the graphic");
  assert.deepEqual(tags(v), ["Final"]);
  assert.equal(all(H, "span.tag.final").length, 1);
  assert.equal(answerOf(v), `${n(BLOCK)} Made by you . It holds 2 transfers and carried 1 vote, yours.`);
  // the block before and after, and its day's blocks on Chain
  assert.deepEqual(hrefs(all(H, "div.exsteps")[0]), [[n(b.parent.height), `/chain/block/${b.parent.height}`], [n(b.next.height), `/chain/block/${b.next.height}`], [`All blocks of ${L.dayDate(b.day)}`, b.day === TODAY ? "/chain#blocks" : `/chain/day/${b.day}#blocks`]]);
  assert.equal(all(H, "div.exsteps")[0].children[0].getAttribute("aria-label"), `The block before, ${n(b.parent.height)}`);
  // the graphic: the slots around it, made and final at the chain's times
  const fig = all(H, "figure")[0];
  assert.equal(textOf(all(fig, "div.rfhead")[0]), "Slots around it A slot every 30 seconds");
  assert.equal(textOf(all(fig, "ul.chlegend")[0]), "This block Your block");
  assert.equal(facts(v), `Made ${hms(b.time)} UTC ${day(b.time)} Final ${hms(b.final_time)} UTC ${E.span(b.final_time - b.time)} later`);
  assert.deepEqual(all(fig, "svg.exfig").map((x) => x.getAttribute("class")), ["exfig fig-w", "exfig fig-m", "exfig fig-n"]);
  const svg = all(fig, "svg.exfig")[0];
  assert.equal(all(svg, "rect.ch-slot.this").length, 1);
  assert.equal(all(svg, "rect.ch-slot").filter((x) => !x.classList.contains("this")).length, 2 * E.AROUND + 1);
  const slots = E.aroundSlots({ chain: CHAIN, awards: STORY.awards }, b);
  assert.deepEqual(slots.map((x) => [x.slot, x.height]), b.around.map((x) => [x.slot, x.height]), "the node's slots, in order");
  assert.equal(all(svg, "rect.ch-slot.mine.made").length, b.around.filter((x) => x.own).length);
  assert.equal(svg.getAttribute("aria-label"), `Slots ${n(b.slot - 8)} to ${n(b.slot + 8)}. Block ${n(BLOCK)} is in slot ${n(b.slot)}, final. ${b.around.filter((x) => x.own && x.slot !== b.slot).length} blocks of yours.`);
});

test("a block's transactions and votes, and its header", () => {
  const b = X.blocks[String(BLOCK)], v = view(`/chain/block/${BLOCK}`);
  const [tx, votes, head] = sections(v);
  assert.equal(textOf(all(tx, "h2")[0]), "Transactions 2");
  const rows = body(tx);
  assert.equal(rows.length, 2);
  const t0 = b.transactions[0];
  // each row its record: who sent what to whom
  assert.equal(textOf(all(tx, "thead")[0]), "Transaction What happened Fee Result");
  assert.equal(textOf(rows[0]), `${short(t0.id, 6, 4)} ${short(t0.from)} sent ${coins(t0.amount)} $fake6529 to ${short(t0.to)} . 0.22 Done`);
  assert.deepEqual(hrefs(rows[0]).map((x) => x[1]), [`/chain/tx/${t0.id}`, `/chain/account/${t0.from}`, `/chain/account/${t0.to}`]);
  // votes: counted in the heading, yours marked, each the block it was for
  assert.equal(textOf(all(votes, "h2")[0]), "Votes carried 1");
  const vr = body(votes);
  assert.equal(textOf(vr[0]), `You ${b.votes[0].key_code} ${n(b.votes[0].height)} ${n(b.votes[0].w)}`);
  assert.ok(vr[0].classList.contains("mine"));
  assert.equal(all(vr[0], "span.keycode").length, 1, "a key by its stripes and 8-digit code");
  assert.equal(hrefs(vr[0])[1][1], `/chain/block/${b.votes[0].height}`);
  // the header: roots to copy, size, what it used, the fees the node summed
  const t = textOf(head);
  assert.match(t, new RegExp(`^Block Slot ${n(b.slot)} Day ${re(L.dayDate(b.day))} Paid with the day's awards Made with key ${b.proposer.key_code} Parent ${n(b.parent.height)} ${re(short(b.parent.root))} Root ${re(short(b.root))} Copy State ${re(short(b.roots.state))} Copy Body ${re(short(b.roots.body))} Copy Results ${re(short(b.roots.results))} Copy`));
  assert.match(t, new RegExp(`Size ${n(b.body_bytes)} bytes Base fee 0\\.00016 a byte Computation ${n(b.resources[1].used)} units Base fee 0\\.0000016 a unit Fees ${re(C.feeAmount(b.fees))} \\$fake6529 Rules Version 1$`));
  assert.equal(all(head, "button.copy").length, 4);
  assert.equal(all(head, "button.copy")[0].getAttribute("aria-label"), "Copy the block's root");
  assert.deepEqual(hrefs(head).slice(0, 2), [[L.dayDate(b.day), `/awards/network/${b.day}`], [n(b.parent.height), `/chain/block/${b.parent.height}`]]);
  // a word and its unit never part at the end of a line
  assert.match(head.textContent, /a\u00a0unit/);
});

test("many votes: heaviest first, eight and then all, one for another block last", () => {
  const b = clone(X.blocks[String(HEAD)]);
  const base = b.votes[0];
  b.votes = Array.from({ length: 11 }, (_, i) => ({ ...base, key_code: `0000000${i}`.slice(-8), w: String(1000 + i * 10), account: i === 4 ? YOU : base.account, own: i === 4 }));
  b.votes.push({ ...base, key_code: "ffffffff", w: "0" });
  const S = read(`/chain/block/${HEAD}`, { answer: with_(`/api/v1/chain/block/${HEAD}`, b) }).S;
  let redrawn = 0;
  const v = E.explorerPage(S, { rerender() { redrawn++; } });
  const votes = sections(v)[1];
  assert.equal(textOf(all(votes, "h2")[0]), "Votes carried 11", "the ones that count");
  assert.equal(body(votes).length, 8);
  const w = body(votes).map((r) => Number(textOf(r.children[3]).replace(/,/g, "")));
  assert.deepEqual(w, w.slice().sort((x, y) => y - x));
  assert.match(answerOf(v), /carried 11 votes, yours among them\.$/);
  const more = all(votes, "button")[0];
  assert.equal(textOf(more), "Show all votes");
  more.click();
  assert.equal(redrawn, 1);
  const rows = body(sections(E.explorerPage(S, actions()))[1]);
  assert.equal(rows.length, 12);
  assert.match(textOf(rows[11]), /ffffffff Another block 0$/, "a vote of weight 0 is for another block, last");
  // part of them recorded: said
  b.votes_recorded = "part";
  const p = view(`/chain/block/${HEAD}`, { answer: with_(`/api/v1/chain/block/${HEAD}`, b) });
  assert.match(textOf(sections(p)[1]), /Some of its votes weren't recorded: these are the ones this validator could place\.$/);
});

test("a block from before this validator's records: no votes, no results, no final time, and it says so", () => {
  const b = X.blocks[String(OLD)], v = view(`/chain/block/${OLD}`);
  assert.equal(b.votes, null);
  assert.equal(b.proposer.recorded, false);
  assert.equal(answerOf(v), `${OLD} Made by key ${b.proposer.key_code}, held today by you . It holds 1 transfer. This validator didn't record its votes.`);
  assert.match(facts(v), /Final Yes Its time wasn't recorded$/, "final, with no time");
  const t = text(v);
  assert.match(t, /Votes carried Not recorded\. This validator records votes from the day it was updated to rc\.18\./);
  const row = body(sections(v)[0])[0];
  assert.match(textOf(row), / – Not recorded$/, "no fee, no result: neither done nor failed");
  assert.doesNotMatch(textOf(row), /Done|Failed/);
  assert.match(t, /Fees Not recorded/);
  // the slots around it weren't recorded either: hatched, never "No block"
  const svg = all(v.main, "svg.exfig")[0];
  assert.equal(all(svg, "rect.ch-slot.none").length, 0);
  assert.equal(all(svg, "rect.ch-slot.unrec").length, Math.min(b.slot, E.AROUND) + E.AROUND);
  assert.equal(textOf(all(v.main, "ul.chlegend")[0]), "This block Not recorded", "its account is today's: not painted as yours then");
  assert.equal(all(svg, "rect.ch-slot.mine").length, 0);
  // another account's block of then: the account its key has today
  const nb = X.blocks[String(NOVOTES)];
  assert.equal(answerOf(view(`/chain/block/${NOVOTES}`)), `${NOVOTES} Made by key ${nb.proposer.key_code}, held today by ${short(nb.proposer.account)} . It holds no transactions. This validator didn't record its votes.`);
});

test("the newest block, one off the chain, the first, and one the node doesn't hold", () => {
  const hb = X.blocks[String(HEAD)], hv = view(`/chain/block/${HEAD}`);
  assert.deepEqual(tags(hv), ["Not final yet"]);
  assert.equal(facts(hv), `Made ${hms(hb.time)} UTC ${day(hb.time)} Final Not yet About ${hms(hb.time + CHAIN.final_after_ms).slice(0, 5)} UTC`, "its time and the chain's usual wait");
  const late = E.explorerPage({ ...read(`/chain/block/${HEAD}`).S, chain: { ...CHAIN, head: { ...CHAIN.head, time: hb.time + 2 * CHAIN.final_after_ms } } }, actions());
  assert.match(facts(late), /Final Not yet Later than the usual 10 min$/);
  assert.equal(hrefs(all(hero(hv), "div.exsteps")[0]).length, 2, "no block after the newest");
  const hs = E.aroundSlots({ chain: CHAIN }, hb);
  assert.deepEqual(hs.filter((x) => x.has === "ahead").map((x) => x.slot), Array.from({ length: E.AROUND }, (_, i) => hb.slot + 1 + i), "to come after the head");
  assert.match(textOf(all(hv.main, "svg.exfig")[0]), /To come/);
  assert.match(text(hv), /Transactions 0 This block holds no transactions\./);
  // off the chain: said, and the chain's block at its height a link away
  const b = X.off_chain, off = view(`/chain/block/${b.root}`);
  assert.deepEqual(tags(off), ["Not on the chain"]);
  assert.match(answerOf(off), /The chain has another block at its height\./);
  assert.ok(hrefs(hero(off)).some(([w, href]) => w === `The chain's block ${n(b.chain_block.height)}` && href === `/chain/block/${b.chain_block.height}`));
  assert.match(textOf(all(off.main, "ul.chlegend")[0]), /^This block, not on the chain/);
  assert.match(textOf(all(off.main, "ul.chlegend")[0]), /No block/, "the chain's empty slot beside it");
  assert.match(facts(off), /On the chain No Another block has its height$/);
  assert.equal(all(off.main, "rect.ch-slot.this.off").length, 3, "dashed, at each width");
  // the chain's first block: no key made it
  const first = { ...clone(X.blocks[String(OLD)]), height: 0, parent: null, proposer: null, transactions: [], fees: "0" };
  const fv = view("/chain/block/0", { answer: with_("/api/v1/chain/block/0", first) });
  assert.match(answerOf(fv), /^0 The chain's first block, which no key made\. It holds no transactions\./);
  assert.match(text(fv), /Parent None, the first block/);
  assert.doesNotMatch(text(fv), /Made with key/);
  // above the head, and a root the store doesn't hold
  const none = view("/chain/block/99999999");
  assert.equal(answerOf(none), `Block 99,999,999 isn't made yet. The newest block is ${n(HEAD)} .`);
  assert.deepEqual(hrefs(none.main), [[n(HEAD), `/chain/block/${HEAD}`]], "the newest a link away; Back is the page's own");
  assert.equal(answerOf(view(`/chain/block/0x${"77".repeat(32)}`)), "Not on this chain. This validator holds no block with root 0x777777…7777.");
  // and while it reads
  assert.equal(text(E.explorerPage({ path: `/chain/block/${BLOCK}`, chain: CHAIN }, actions())), "Reading the block…");
});

// ---------------------------------------------------------------- a transaction
test("your transfer: the amount, to whom, its block and when it became final", () => {
  const t = X.tx.own, v = view(`/chain/tx/${t.id}`);
  assert.equal(v.title, "Transfer");
  assert.deepEqual(tags(v), ["Done"]);
  // the amount, then its record: who sent it to whom, and when
  assert.equal(answerOf(v), `${coins(t.amount)} $fake6529 You sent ${coins(t.amount)} $fake6529 to ${short(t.to)} , on ${day(t.block.time)} at ${hms(t.block.time).slice(0, 5)} UTC.`);
  assert.equal(textOf(all(hero(v), "div.eyebrow1")[0]), "Transfer Done");
  assert.equal(textOf(all(hero(v), "div.exid")[0]), `ID ${short(t.id, 8, 6)} ${short(t.id, 6, 4)} Copy`, "a shorter one on a phone");
  const fig = all(v.main, "figure")[0];
  assert.equal(textOf(all(fig, "div.rfhead")[0]), "Transfer of $fake6529");
  assert.equal(facts(v), `In block ${n(t.block.height)} ${hms(t.block.time)} UTC Final ${hms(t.final_time)} UTC ${E.span(t.final_time - t.block.time)} later`);
  const svg = all(fig, "svg.exfig")[0];
  assert.equal(svg.getAttribute("aria-label"), `${coins(t.amount)} $fake6529 from you to ${short(t.to)}. Fee 0.22.`);
  assert.equal(all(svg, "rect.exf-box.you").length, 1, "your side marked");
  assert.equal(all(svg, "path.exf-arrow").length, 1);
  assert.equal(textOf(sections(v)[0]), `Details Result Done ${t.result.words} Signed by you ${t.from} ID ${t.id} Fee 0.22 $fake6529 Signed for at most 0.80 Computation 145,300 units To ${t.to} Block ${n(t.block.height)} Its only transaction`);
  assert.doesNotMatch(text(v), /Nonce|nonce/, "no jargon on the page");
});

test("another's transfer, one that failed, one whose result wasn't recorded", () => {
  const d = X.tx.done, v = view(`/chain/tx/${d.id}`);
  assert.match(answerOf(v), new RegExp(`^${re(coins(d.amount))} \\$fake6529 ${re(short(d.from))} sent ${re(coins(d.amount))} \\$fake6529 to ${re(short(d.to))} , on `));
  assert.equal(all(all(v.main, "svg.exfig")[0], "rect.exf-box.you").length, 0);
  assert.match(text(v), new RegExp(`Block ${n(d.block.height)} The first of its 2 transactions`));
  // failed: the amount didn't move, the fee was paid, in the chain's words
  const f = X.tx.failed, fv = view(`/chain/tx/${f.id}`);
  assert.deepEqual(tags(fv), ["Failed"]);
  assert.equal(all(hero(fv), "span.tag.urgent").length, 1);
  assert.match(answerOf(fv), new RegExp(` ${re(short(f.from))} tried to send ${re(coins(f.amount))} \\$fake6529 to ${re(short(f.to))} , on .+ UTC\\. It failed: the amount didn't move and its fee was charged\\.$`), "never said sent");
  assert.match(text(fv), new RegExp(`Result Failed ${re(f.result.words)} Signed by ${re(f.from)} ID `));
  const svg = all(fv.main, "svg.exfig")[0];
  assert.equal(all(svg, "path.exf-arrow.failed").length, 1);
  assert.match(textOf(svg), /Not moved/);
  assert.match(facts(fv), new RegExp(`Final ${hms(f.final_time)} UTC ${re(E.span(f.final_time - f.block.time))} later$`), "a failed transfer's block is final too");
  // rebuilt from bytes: final, its result and fee not recorded
  const o = X.tx.not_recorded, ov = view(`/chain/tx/${o.id}`);
  assert.deepEqual(tags(ov), ["Final"]);
  assert.match(answerOf(ov), new RegExp(` ${re(short(o.from))} asked to send ${re(coins(o.amount))} \\$fake6529 to .+ UTC\\. Its result wasn't recorded here\\.$`), "never said sent: its result isn't known");
  assert.match(text(ov), /Result Not recorded This validator read the block from its stored bytes, which hold no results\. Signed by /);
  assert.match(text(ov), /Fee Not recorded Signed for at most 0\.80/);
  assert.match(facts(ov), /Final Yes Its time wasn't recorded$/);
  assert.doesNotMatch(text(ov), /Done|Failed|moved/);
  assert.equal(all(ov.main, "path.exf-arrow.wait").length, 3, "an arrow that claims nothing, at each width");
});

test("your transfer waiting for a block, and an ID the node doesn't know", () => {
  const t = { ...clone(X.tx.own), state: "waiting_for_block", block: null, fee: null, computation: null, result: null, final_time: null, final_eta: null };
  const w = view(`/chain/tx/${t.id}`, { answer: with_(`/api/v1/chain/tx/${t.id}`, t) });
  assert.deepEqual(tags(w), ["Waiting for a block"]);
  assert.equal(answerOf(w), `${coins(t.amount)} $fake6529 You asked to send ${coins(t.amount)} $fake6529 to ${short(t.to)} . It isn't in a block yet.`);
  assert.equal(facts(w), "In block Not yet Waiting for a block");
  assert.match(text(w), /Result Not in a block yet Signed by you 0x[0-9a-f]{40} ID/);
  assert.match(text(w), /Fee Not paid yet Signed for at most 0\.80/);
  assert.match(text(w), /Block Not yet$/);
  assert.equal(answerOf(view(`/chain/tx/0x${"ee".repeat(32)}`)), "Not on this chain. No transaction here has ID 0xeeeeee…eeee. Transfers waiting to go into a block show only on the computer that sent them.");
});

// ---------------------------------------------------------------- an account
test("a validator's account: what it holds, what it earned, its days, transfers, keys and a fault", () => {
  const a = X.account.validator, v = view(`/chain/account/${a.account}`);
  assert.equal(v.title, `Wallet ${short(a.account)}`);
  assert.deepEqual(tags(v), ["Validator", "1 fault"], "a fault said above the fold");
  assert.equal(all(all(hero(v), "div.eyebrow1")[0], "a.tag.urgent")[0].getAttribute("href"), "#faults");
  const total = (BigInt(a.available) + BigInt(a.vesting)).toString();
  assert.equal(answerOf(v), `${coins(total)} $fake6529 Validating since ${L.dayDate(a.validator.since_day)}, with 1 key on today's list.`);
  assert.equal(textOf(all(hero(v), "div.exid")[0]), `${a.account} ${short(a.account, 8, 8)} Copy`);
  // the graphic: Balance (15 Nov: not "Available") and Vesting, the head's, not final
  const fig = all(v.main, "figure")[0];
  assert.equal(textOf(all(fig, "div.rfhead")[0]), "What it holds Not final $fake6529");
  assert.equal(textOf(all(fig, "svg.exfig")[0]), `Balance ${coins(a.available)} Vesting ${coins(a.vesting)}`);
  assert.match(textOf(fig), /Earned each day Paid the day after/);
  // the node's sums from the first day of its ledger; every day's where it covers them all
  assert.ok(a.totals.from_day != null, "the fake's ledger begins after the chain's first days");
  assert.equal(facts(v), `Earned since ${L.dayDate(a.totals.from_day)} Earned since ${L.dayDate(a.totals.from_day).slice(4)} ${coins(a.totals.earned)} Blocks made ${n(a.totals.blocks)} ${a.days[0].blocks} today`, "the day without its weekday on a phone");
  const every = clone(a); every.totals.from_day = null;
  assert.match(facts(view(`/chain/account/${a.account}`, { answer: with_(`/api/v1/chain/account/${a.account}`, every) })), /^Earned in all /);
  // the days before the ledger: not recorded, never nothing
  const before = a.days.filter((x) => x.awards_recorded === false);
  assert.ok(before.length);
  assert.doesNotMatch(text(v), /Available/);
  // awards by day: each day's network awards, and its blocks on Chain, this account's only
  const [days, keys, faults, tr] = sections(v);
  assert.match(textOf(days), /^Awards by day Network awards Day Blocks For blocks For votes Earned /);
  const r0 = body(days)[0], r1 = body(days)[1];
  assert.match(textOf(r0), /Not paid yet$/);
  assert.equal(hrefs(r0)[1][1], `/chain?proposer=${a.account}#blocks`, "today's on Chain itself");
  assert.deepEqual(hrefs(r1), [[L.dayDate(a.days[1].day), `/awards/network/${a.days[1].day}`], [String(a.days[1].blocks), `/chain/day/${a.days[1].day}?proposer=${a.account}#blocks`]]);
  // transfers, from this account's side, more to read
  assert.match(textOf(tr), /^Transfers When \(UTC\) What happened Block Fee State /, "no count while there are more");
  // each row its record, in words: who sent what to whom
  const t0 = X.account_transfers.transfers[0];
  assert.equal(t0.dir, "in");
  assert.match(textOf(body(tr)[0]), new RegExp(` ${re(short(t0.counterparty))} sent ${re(coins(t0.amount))} \\$fake6529 to ${re(short(a.account))} \\. ${n(t0.height)} – Done$`), "received: its fee isn't this account's");
  assert.deepEqual(hrefs(all(body(tr)[0], "span.exrec")[0]).map((x) => x[1]), [`/chain/account/${t0.counterparty}`, `/chain/account/${a.account}`]);
  assert.equal(textOf(all(tr, "button")[0]), "Show more");
  // keys, by their codes, and the days on the list the chain keeps
  assert.equal(keys.getAttribute("id"), "keys");
  assert.equal(textOf(keys), `Keys 1 Key On today's list Share Blocks today Votes today ${a.keys[0].key_code} Yes 100% ${a.keys[0].blocks} ${a.keys[0].votes} On the list of validators every day from ${L.dayDate(a.validator.days[0].day)}. The chain keeps its lists for about a week.`);
  // the fault the chain recorded
  assert.equal(faults.getAttribute("id"), "faults");
  assert.equal(textOf(faults), `Faults 1 Day Key Fault Evidence ${L.dayDate(a.faults[0].day)} ${a.faults[0].key} Two different votes for one epoch ${n(a.faults[0].evidence_height)} A copy of a key on a second computer can sign twice. The chain's current rules record it but don't exclude the wallet.`);
});

test("your own account: You, the computer each key is on, a day paid with a later one", () => {
  // a day paid with the day after it, as the walk pays after a gap (P61 7.4)
  const a = clone(X.account.own);
  const paid = a.days.findIndex((x, i) => i >= 2 && x.award && a.days[i + 1] && a.days[i + 1].award);
  a.days[paid + 1] = { ...a.days[paid + 1], award: null, released: null, paid_for: null };
  a.days[paid] = { ...a.days[paid], paid_for: { first_day: a.days[paid + 1].day, last_day: a.days[paid].day } };
  const v = view(`/chain/account/${a.account}`, { answer: with_(`/api/v1/chain/account/${a.account}`, a) });
  assert.equal(v.title, "Your wallet");
  assert.deepEqual(tags(v), ["Validator", "You"]);
  assert.match(answerOf(v), new RegExp(`Your wallet, validating since ${re(L.dayDate(a.validator.since_day))}, with 2 keys on today's list\\.$`));
  const [days, keys] = sections(v);
  // a lump: the days it paid for say so
  const lump = a.days.find((x) => x.paid_for && x.paid_for.first_day != null && x.paid_for.first_day < x.paid_for.last_day);
  assert.ok(lump);
  // a week at first, every day a press away
  assert.equal(body(days).length, 7);
  let redrawn = 0;
  const S = read(`/chain/account/${a.account}`, { answer: with_(`/api/v1/chain/account/${a.account}`, a) }).S;
  const btn = all(sections(E.explorerPage(S, { rerender() { redrawn++; } }))[0], "button")[0];
  assert.equal(textOf(btn), `Show all ${a.days.length} days`);
  btn.click();
  assert.equal(redrawn, 1);
  const every = sections(E.explorerPage(S, actions()))[0];
  assert.equal(body(every).length, a.days.length);
  assert.equal(all(every, "button").length, 0);
  for (let d = lump.paid_for.first_day; d < lump.paid_for.last_day; d++) assert.ok(body(every).some((r) => textOf(r).startsWith(L.dayDate(d)) && textOf(r).endsWith(`Paid with ${L.dayDate(lump.day)}`)), String(d));
  // this computer's key by its name; your other one on another computer
  const where = (k) => (k.own ? k.name || "This computer" : "Another computer");
  const pct = (k) => E.share(k.share);
  assert.match(textOf(keys), new RegExp(`${a.keys[0].key_code} ${where(a.keys[0])} Yes ${pct(a.keys[0])} ${a.keys[0].blocks} ${a.keys[0].votes} ${a.keys[1].key_code} ${where(a.keys[1])} Yes ${pct(a.keys[1])}`));
  assert.equal(where(a.keys[0]), "Mac mini");
  assert.equal(where(a.keys[1]), "Another computer", "the account's key on its other computer");
  assert.deepEqual(body(keys).map((r) => r.classList.contains("mine")), a.keys.map((k) => k.own), "this computer's key marked");
});

test("an account that only holds, and since when without the node's day", () => {
  const a = X.account.holder, p = view(`/chain/account/${a.account}`);
  assert.deepEqual(tags(p), []);
  assert.equal(answerOf(p), `${coins(a.available)} $fake6529 It isn't a validator.`);
  const fig = all(p.main, "figure")[0];
  assert.doesNotMatch(textOf(fig), /Earned/, "no earnings to draw");
  assert.equal(textOf(all(fig, "svg.exfig")[0]), `Balance ${coins(a.available)}`, "nothing vesting: its balance alone");
  assert.equal(all(all(fig, "svg.exfig")[0], "rect").length, 0, "no bar that compares nothing");
  assert.equal(all(fig, "dl.chfacts").length, 0);
  assert.deepEqual(sections(p).map((x) => textOf(all(x, "h2")[0])), ["Transfers 0"], "no table of noughts");
  // since when, where the node's index doesn't reach the run's start
  const T = 100, on = (d, o) => ({ day: d, on: o });
  const paid = (d) => ({ day: d, award: { total: "1" } });
  const unpaid = (d, recorded = true) => ({ day: d, award: null, awards_recorded: recorded });
  assert.deepEqual(E.validatingSince({ validator: { days: [on(98, true), on(99, true), on(100, true)] }, days: [unpaid(94), paid(95), paid(96), paid(97)] }, T), { day: 95, days: 6, atLeast: false });
  assert.deepEqual(E.validatingSince({ validator: { days: [on(98, true), on(99, true), on(100, true)] }, days: [unpaid(94, false), paid(95), paid(96), paid(97)] }, T), { day: 95, days: 6, atLeast: true }, "a day before the ledger: at least, never a start");
  assert.deepEqual(E.validatingSince({ validator: { days: [on(99, true), on(100, true)] }, days: [unpaid(96), { day: 97, award: null, awards_recorded: true }, { day: 98, award: { total: "2" }, paid_for: { first_day: 97, last_day: 98 } }] }, T), { day: 97, days: 4, atLeast: false }, "a day paid with a later one counts");
  assert.deepEqual(E.validatingSince({ validator: { days: [on(98, false), on(99, true), on(100, true)] }, days: [paid(97), paid(98)] }, T), { day: 99, days: 2, atLeast: false }, "a day off the list ends the run, whatever was paid");
  assert.equal(E.validatingSince({ validator: { days: [on(100, false)] }, days: [] }, T), null);
  assert.deepEqual(E.validatingSince({ validator: { days: [on(100, true)] }, days: Array.from({ length: 30 }, (_, i) => paid(T - 1 - i)) }, T), { day: 70, days: 31, atLeast: true }, "back to the first day read");
  const v = clone(X.account.validator);
  v.validator.since_day = null;
  v.days = Array.from({ length: 30 }, (_, i) => ({ ...v.days[1], day: TODAY - i, award: i ? v.days[1].award : null }));
  assert.match(answerOf(view(`/chain/account/${v.account}`, { answer: with_(`/api/v1/chain/account/${v.account}`, v) })), /Validating for 30 days or more, with 1 key on today's list\.$/);
});

// ---------------------------------------------------------------- search's page
test("search's own page: several matches, none, one, a date, nothing typed", () => {
  const s = view("/chain/find?q=0x7a3f");
  assert.equal(s.title, "Search");
  assert.equal(answerOf(s), "5 matches for “0x7a3f”.");
  assert.equal(all(s.main, "input")[0].getAttribute("value"), "0x7a3f", "the box holds what was searched");
  const rows = all(all(s.main, "div.exfound")[0], "a");
  assert.deepEqual(rows.map((a) => a.getAttribute("href")), SEVERAL.matches.map((m) => E.matchOf({ chain: CHAIN, awards: STORY.awards }, m).href));
  const none = view(`/chain/find?q=${X.find.nothing.q}`);
  assert.equal(answerOf(none), `Not on this chain. Nothing on it matches “${X.find.nothing.q}”. Search by a block number, a transaction or block ID, a wallet, a key code or a date.`);
  assert.equal(all(none.main, "div.exfound").length, 0);
  assert.equal(answerOf(view(`/chain/find?q=${BLOCK}`)), `1 match for “${BLOCK}”.`);
  const d = view(`/chain/find?q=${new Date((TODAY - 1) * 86400000).toISOString().slice(0, 10)}`);
  assert.equal(all(all(d.main, "div.exfound")[0], "a")[0].getAttribute("href"), `/chain/day/${TODAY - 1}#blocks`);
  assert.match(answerOf(view("/chain/find")), /^Search the chain\. Search by a block number/);
  // the node is asked for what was typed, never for a date or junk
  const asks = (q) => [...new Set(read(`/chain/find?q=${q}`).asked.map(([u]) => u).filter((u) => u.includes("/find")))];
  assert.deepEqual(asks("0x7a3f"), ["/api/v1/chain/find?q=0x7a3f"]);
  assert.deepEqual(asks("14 Nov"), []);
  assert.deepEqual(asks("hello"), []);
});

// ---------------------------------------------------------------- the reads
test("each page's reads: its own route, again while it can change, and only the node", () => {
  const urls = (p) => [...new Set(read(p).asked.map(([u]) => u))];
  assert.deepEqual(urls(`/chain/block/${BLOCK}`), ["/api/v1/chain", "/api/v1/awards", "/api/v1/chain/me", `/api/v1/chain/block/${BLOCK}`], "the chain, for what is final; whose account is this computer's; the block, with its slots");
  // a block whose slots around it are all final is read seldom, a newer one every 10 s
  const ms = (p) => { const S = read(p).S; const again = []; E.explorerReads(S, (nm, u, m) => again.push([u, m])); return again.find(([u]) => u.includes("/chain/block/"))[1]; };
  assert.equal(ms(`/chain/block/${BLOCK}`), 300000);
  assert.equal(ms(`/chain/block/${HEAD}`), 10000);
  assert.deepEqual(urls(`/chain/tx/${X.tx.own.id}`).slice(-1), [`/api/v1/chain/tx/${X.tx.own.id}`]);
  assert.deepEqual(urls(`/chain/account/${YOU}`).slice(-2), [`/api/v1/chain/account/${YOU}`, `/api/v1/chain/account/${YOU}/transfers?limit=20`]);
  // never 6529.io or any other host
  assert.doesNotMatch(SRC, /6529\.io|https?:\/\//);
});

// ---------------------------------------------------------------- one account's blocks on Chain
test("blocks made on a day: Chain's table, one account's rows only (route 6's proposer)", () => {
  const D = 20796;
  const S = { path: `/chain/day/${D}`, search: `?proposer=${YOU}`, chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  P.chainBlockReads(S, (name, url, ms, ok) => { asked.push(url); const [code, b] = answer(url); if (code === 200) ok(b); });
  assert.equal(P.proposerOf(S), YOU);
  assert.equal(P.proposerOf({ search: "?proposer=0x12" }), null);
  assert.deepEqual(asked.filter((u) => u.includes("/blocks")), [P.byUrl(D, YOU, null)]);
  assert.equal(P.byUrl(D, YOU, 5), `/api/v1/awards/network/day/${D}/blocks?proposer=${YOU}&limit=240&after_slot=5`);
  const sec = P.blocksSection(S, actions());
  const mine = STORY.network.blocks[String(D)].rows.filter((r) => r.proposer.account === YOU);
  const rows = all(sec, "details.na-blk");
  assert.equal(rows.length, mine.length);
  assert.ok(rows.every((r) => r.classList.contains("me")));
  assert.equal(all(sec, ".chempty").length, 0, "no empty slots: others' blocks are there");
  assert.equal(textOf(all(sec, "p.chblocks-sub")[0]), `${mine.length} blocks made by you · All of the day's blocks`);
  assert.equal(hrefs(all(sec, "p.chblocks-sub")[0])[0][1], `/chain/day/${D}#blocks`);
  const heights = rows.map((r) => Number(textOf(all(r, ".na-h")[0]).replace(/,/g, "")));
  assert.deepEqual(heights, mine.map((r) => r.height).reverse(), "newest first");
  // the day picker keeps the filter
  assert.deepEqual(hrefs(all(sec, ".chday")[0]).map((x) => x[1]), [`/chain/day/${D - 1}?proposer=${YOU}#blocks`, `/chain?proposer=${YOU}#blocks`]);
  // forty at a time
  const many = { ...STORY.network.blocks[String(D)], rows: Array.from({ length: 50 }, (_, i) => ({ ...mine[0], slot: mine[0].slot + i, height: mine[0].height + i })), next_after_slot: null };
  const S2 = { ...S, chainBlocks: null };
  P.chainBlockReads(S2, (name, url, ms, ok) => ok(clone(many)));
  let redraws = 0;
  assert.equal(all(P.blocksSection(S2, actions()), "details.na-blk").length, 40);
  all(P.blocksSection(S2, { rerender() { redraws++; } }), "button.showall")[0].click();
  assert.equal(all(P.blocksSection(S2, actions()), "details.na-blk").length, 50);
  assert.equal(redraws, 1);
});

// ---------------------------------------------------------------- the reviews' cases (15 Nov 2026)
test("the list closes when the focus leaves the box, and stays through a redraw", async () => {
  const S = { path: "/chain", search: "", chain: CHAIN, awards: STORY.awards, find: { q: "0x7a3f", res: { "0x7a3f": SEVERAL }, sel: 2, open: true } };
  const box = E.searchBox(S, actions());
  const was = document.activeElement;
  try {
    // a redraw puts the focus back on the box: still open
    document.activeElement = { closest: (sel) => (sel === ".exsearch" ? {} : null) };
    for (const f of box.listeners.focusout) f();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(S.find.open, true);
    // the focus elsewhere: closed, the choice forgotten
    document.activeElement = document.body;
    for (const f of box.listeners.focusout) f();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(S.find.open, false);
    assert.equal(S.find.sel, -1);
    assert.equal(all(E.searchBox(S, null), "div.exdrop").length, 0);
  } finally { document.activeElement = was; }
});

test("typing fast asks once, for the last text; an answer for an older text never shows; Enter after leaving opens nothing", async () => {
  const S = { path: "/chain", search: "", chain: CHAIN, awards: STORY.awards };
  const went = [];
  const A = { rerender() {}, go: (p) => went.push(p) };
  const was = globalThis.fetch;
  const fetched = [];
  let release;
  const slow = new Promise((r) => { release = r; });
  globalThis.fetch = async (url) => { fetched.push(String(url)); if (String(url).includes("0x7a3f")) await slow; const [code, b] = answer(String(url)); return { ok: code === 200, status: code, json: async () => b }; };
  const input = (v) => { for (const f of all(E.searchBox(S, A), "input")[0].listeners.input) f({ target: { value: v } }); };
  try {
    input("0x9d");
    input("0x9d46");
    input(String(BLOCK));
    await new Promise((r) => setTimeout(r, 300));
    assert.deepEqual(fetched, [`/api/v1/chain/find?q=${BLOCK}`], "only the text the holder paused on");
    // the box's text decides what shows: another text's answer doesn't
    S.find.res["0x9d46"] = X.find.prefix;
    assert.match(textOf(all(E.searchBox(S, null), "div.exdrop")[0]), new RegExp(`^1 found Block ${n(BLOCK)} `));
    // Enter, then the holder leaves before the node answers: nothing opens
    S.find = { q: "0x7a3f", res: {}, sel: -1, open: true };
    const pending = (async () => { for (const f of all(E.searchBox(S, A), "input")[0].listeners.keydown) await f({ key: "Enter", preventDefault() {}, target: { value: "0x7a3f" } }); })();
    await new Promise((r) => setTimeout(r, 5));
    S.path = `/chain/block/${BLOCK}`;
    release();
    await pending;
    assert.deepEqual(went, [], "the answer came back on another page");
    // the node didn't answer: said, and asked again next time
    globalThis.fetch = async () => ({ ok: false, status: 503, json: async () => ({}) });
    S.path = "/chain";
    S.find = { q: "0xbeef", res: {}, sel: -1, open: true };
    for (const f of all(E.searchBox(S, A), "input")[0].listeners.keydown) await f({ key: "Enter", preventDefault() {}, target: { value: "0xbeef" } });
    assert.deepEqual(went, []);
    assert.equal(textOf(all(E.searchBox(S, null), "div.exdrop")[0]), "This validator didn't answer. Try again.");
    globalThis.fetch = async (url) => { const [code, b] = answer(String(url)); return { ok: code === 200, status: code, json: async () => b }; };
    for (const f of all(E.searchBox(S, A), "input")[0].listeners.keydown) await f({ key: "Enter", preventDefault() {}, target: { value: "0xbeef" } });
    assert.deepEqual(went, ["/chain/find?q=0xbeef"], "asked again");
    // ArrowDown opens a closed list
    S.find = { q: "0x7a3f", res: { "0x7a3f": SEVERAL }, sel: -1, open: false };
    for (const f of all(E.searchBox(S, A), "input")[0].listeners.keydown) await f({ key: "ArrowDown", preventDefault() {}, target: {} });
    assert.equal(S.find.open, true);
  } finally { globalThis.fetch = was; }
});

test("obsolete Enter answers cannot navigate or reopen a changed or dismissed search", async () => {
  const was = globalThis.fetch;
  try {
    for (const cancel of ["type", "Escape"]) for (const ok of [true, false]) {
      const S = { path: "/chain", search: "", chain: CHAIN, awards: STORY.awards, find: { q: "0xbeef", res: {}, sel: -1, open: true } };
      const went = [];
      const A = { rerender() {}, go: (p) => went.push(p) };
      let release;
      const delayed = new Promise((r) => { release = r; });
      globalThis.fetch = async () => { await delayed; return { ok, status: ok ? 200 : 503, json: async () => ({ q: "0xbeef", matches: [] }) }; };
      const field = () => all(E.searchBox(S, A), "input")[0];
      const key = (k, value = S.find.q) => field().listeners.keydown[0]({ key: k, target: { value }, preventDefault() {} });
      const pending = key("Enter");
      if (cancel === "type") field().listeners.input[0]({ target: { value: "new query" } });
      else await key("Escape");
      release();
      await pending;
      assert.deepEqual(went, [], `${cancel}, response ok=${ok}`);
      assert.equal(S.find.q, cancel === "type" ? "new query" : "0xbeef");
      assert.equal(S.find.open, cancel === "type", "a late error cannot reopen Escape's list");
      if (ok) assert.deepEqual(S.find.res["0xbeef"].matches, [], "the read answer is still cached");
      globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ q: "0xbeef", matches: [] }) });
      await key("Enter", "0xbeef");
      assert.deepEqual(went, ["/chain/find?q=0xbeef"], "a new Enter still works");
    }
  } finally { globalThis.fetch = was; }
});

test("choosing a search result supersedes a pending Enter for the same text", async () => {
  const was = globalThis.fetch;
  try {
    for (const method of ["keyboard", "click"]) {
      const S = { path: "/chain", search: "", chain: CHAIN, awards: STORY.awards, find: { q: "0x7a3f", res: {}, sel: -1, open: true } };
      const went = [];
      const A = { rerender() {}, go: (p) => went.push(p) };
      let release;
      const delayed = new Promise((r) => { release = r; });
      globalThis.fetch = async () => { await delayed; return { ok: true, status: 200, json: async () => ({ q: "0x7a3f", matches: [] }) }; };
      const key = (k) => all(E.searchBox(S, A), "input")[0].listeners.keydown[0]({ key: k, target: { value: "0x7a3f" }, preventDefault() {} });
      const pending = key("Enter");
      // A separately completed read populates the list while Enter is waiting.
      S.find.res["0x7a3f"] = SEVERAL;
      const first = all(E.searchBox(S, A), "div.exdrop")[0].querySelector("a");
      const href = first.getAttribute("href");
      if (method === "keyboard") { await key("ArrowDown"); await key("Enter"); }
      else first.listeners.click[0]();
      release();
      await pending;
      assert.deepEqual(went, method === "keyboard" ? [href] : [], "no second navigation from the old response");
      assert.equal(S.find.q, "");
      assert.equal(S.find.open, false);
    }
  } finally { globalThis.fetch = was; }
});

test("the search text goes to the node as typed: leading zeros, 0X, commas", () => {
  assert.deepEqual(E.asked("00451234", TODAY), { kind: "ask", q: "00451234" }, "an all-digit key code keeps its zeros");
  assert.deepEqual(E.asked("0X9D46", TODAY), { kind: "ask", q: "0x9d46" });
  assert.deepEqual(E.asked("57,693", TODAY), { kind: "ask", q: "57693" });
  // "Starts with" only where the node reads a prefix (FindText): 0x, or a letter a-f
  const S = { chain: CHAIN, awards: STORY.awards };
  const head = (q) => { const B0 = E.searchBox({ ...S, find: { q, res: { [E.asked(q, TODAY).q]: SEVERAL }, sel: -1, open: true } }, null); return textOf(all(all(B0, "div.exdhead")[0], "span")[1] || L.h("span")); };
  assert.equal(head("0x7a3f"), "Starts with 7a3f");
  assert.equal(head("7a3f"), "Starts with 7a3f");
  assert.equal(head("5843"), "", "digits alone are a height");
  assert.equal(head("4ffdbfe1"), "Starts with 4ffdbfe1", "8 hex digits are a key code and a prefix both");
  assert.equal(head(YOU), "", "a whole address");
});

test("each answer redraws the page only when it differs", () => {
  const { S } = read(`/chain/block/${BLOCK}`);
  const seq = S.chainSeq;
  E.explorerReads(S, (name, url, ms, ok) => { const [code, b] = answer(url); if (code === 200) ok(b); });
  assert.equal(S.chainSeq, seq, "the same answers: no redraw");
  E.explorerReads(S, (name, url, ms, ok) => { const [code, b] = answer(url); if (code === 200) ok(url.includes("/chain/block/") ? { ...b, final_time: b.final_time + 1 } : b); });
  assert.equal(S.chainSeq, seq + 1);
});

test("a key is on today's list by its weight, not because its authorization names it", () => {
  const a = clone(X.account.validator);
  a.keys.push({ ...a.keys[0], key_id: "0x" + "ab".repeat(32), key_code: "abababab", weight: "0", named: true, share: 0, blocks: 0, votes: 0 });
  const v = view(`/chain/account/${a.account}`, { answer: with_(`/api/v1/chain/account/${a.account}`, a) });
  assert.match(answerOf(v), /with 1 key on today's list\.$/);
  assert.match(textOf(body(sections(v)[1])[1]), /^abababab No 0% 0 0$/);
  assert.equal(E.share(9999), "99.9%");
  assert.equal(E.share(1), "0.01%");
  assert.equal(E.share(5000), "50%");
});

test("an account's transfers: each row its record; failed, unrecorded, waiting and never sent said, never shown as sent", () => {
  const a = X.account.validator.account;
  const base = X.account_transfers.transfers;
  const rows = [
    { ...base[0], id: "0x" + "01".repeat(32), state: "failed", error: { code: "0x1007", detail: 0, words: "x" } },
    { ...base[0], id: "0x" + "02".repeat(32), result_recorded: false, fee: null },
    { ...base[1], id: "0x" + "03".repeat(32), state: "waiting_for_block", height: null, fee: null },
    { ...base[1], id: "0x" + "04".repeat(32), state: "expired", height: null, fee: null },
    base[1],
  ];
  const v = view(`/chain/account/${a}`, { answer: (url) => (url.includes("/transfers") ? [200, { transfers: rows, more: false }] : answer(url)) });
  const tr = sections(v).find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
  const r = body(tr).map((x) => all(x, "td").slice(1).map(textOf).join(" | "));
  const them = short(base[0].counterparty), to = short(base[1].counterparty), it = short(a);
  const amt0 = `${coins(rows[0].amount)} $fake6529`, amt1 = `${coins(rows[3].amount)} $fake6529`;
  assert.equal(r[0], `${them} tried to send ${amt0} to ${it} . x | ${n(rows[0].height)} | – | Failed`, "failed: tried, with the node's words under it");
  assert.equal(r[1], `${them} asked to send ${amt0} to ${it} . This validator didn't record its result. | ${n(rows[1].height)} | – | Final`, "its result not recorded: never said sent");
  assert.equal(r[2], `${it} asked to send ${amt1} to ${to} . | Not yet | – | Waiting for a block`);
  assert.equal(r[3], `${it} asked to send ${amt1} to ${to} . No block took it before it expired. | Never | – | Expired, not sent`);
  assert.equal(r[4], `${it} sent ${amt1} to ${to} . | ${n(rows[4].height)} | 0.22 | Done`);
  assert.equal(all(body(tr)[0], "span.exbad").length, 1, "failed marked");
  assert.equal(all(body(tr)[4], "span.exok").length, 1, "final marked");
  assert.equal(textOf(all(tr, "h2")[0]), "Transfers 5");
});

test("Show more keeps every transfer read, the first page refreshing beside the older ones", async () => {
  const a = X.account.validator.account;
  const T = X.account_transfers.transfers;
  let first = { transfers: T.slice(0, 2), more: true };
  const older = { transfers: T.slice(2, 4), more: false };
  const ans = (url) => (url.includes("/transfers?limit=20&before=") ? [200, older] : url.includes("/transfers") ? [200, first] : answer(url));
  const { S } = read(`/chain/account/${a}`, { answer: ans });
  const was = globalThis.fetch;
  globalThis.fetch = async (url) => { const [code, b] = ans(String(url)); return { ok: code === 200, status: code, json: async () => b }; };
  try {
    let redrawn = 0;
    const tr = (A) => sections(E.explorerPage(S, A)).find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
    await all(tr({ rerender() { redrawn++; } }), "button")[0].listeners.click[0]({});
    assert.equal(redrawn, 1);
    assert.equal(body(tr(actions())).length, 4);
    // a new transfer arrives: the first page lets its last row go, which stays listed
    first = { transfers: [{ ...T[0], id: "0x" + "05".repeat(32), time: T[0].time + 1000 }, T[0]], more: true };
    E.explorerReads(S, (name, url, ms, ok) => { const [code, b] = ans(url); if (code === 200) ok(b); });
    assert.deepEqual(body(tr(actions())).map((x) => all(x, "a")[0].getAttribute("href").slice(-4)), ["0505", ...T.slice(0, 4).map((t) => t.id.slice(-4))]);
  } finally { globalThis.fetch = was; }
});

test("a first page of none, other assets' transfers on top: Show more pages on from where the node says", async () => {
  const a = X.account.validator.account;
  const T = X.account_transfers.transfers;
  const NEXT = "0x" + "4e".repeat(32);
  const first = { transfers: [], more: true, next: NEXT };
  const older = { transfers: T.slice(0, 2), more: false };
  const asked = [];
  const ans = (url) => (url.includes("/transfers?limit=20&before=") ? [200, older] : url.includes("/transfers") ? [200, first] : answer(url));
  const { S } = read(`/chain/account/${a}`, { answer: ans });
  const was = globalThis.fetch;
  globalThis.fetch = async (url) => { asked.push(String(url)); const [code, b] = ans(String(url)); return { ok: code === 200, status: code, json: async () => b }; };
  try {
    const tr = (A) => sections(E.explorerPage(S, A)).find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
    const none = tr(actions());
    assert.match(textOf(none), /No \$fake6529 transfers among the newest\. Older ones may follow\./);
    assert.doesNotMatch(textOf(none), /No transfers sent or received/);
    await all(none, "button")[0].listeners.click[0]({});
    assert.ok(asked.some((u) => u.endsWith(`&before=${NEXT}`)), "from the node's cursor, not a row");
    assert.equal(body(tr(actions())).length, 2, "the older ones reached");
    assert.equal(all(tr(actions()), "button").length, 0, "nothing more");
  } finally { globalThis.fetch = was; }
});

test("earned each day: paid, today's not paid yet, paid with a later day, not recorded, nothing", () => {
  const T = 100, row = (d, o) => ({ day: d, date: "", award: null, awards_recorded: true, paid_for: null, blocks: 3, ...o });
  const v = { days: [row(100), row(99, { award: { total: "5000000000000000000", blocks_part: "2000000000000000000", votes_part: "3000000000000000000" }, paid_for: { first_day: 97, last_day: 99 } }), row(98), row(97), row(96, { awards_recorded: false }), row(95, { award: { total: "4000000000000000000", blocks_part: "1000000000000000000", votes_part: "3000000000000000000" } })] };
  assert.deepEqual(E.earnedDays(v, T, 90).map((x) => x.state), ["unrecorded", "paid", "unrecorded", "lump", "lump", "paid", "open"]);
  assert.deepEqual(E.earnedDays({ days: [row(100), row(99), row(98, { award: { total: "1" } })] }, T, 97).map((x) => x.state), ["before", "before", "before", "unrecorded", "paid", "unsettled", "open"], "before the chain: nothing drawn; yesterday not settled yet");
  const S = { chain: { ...CHAIN, start_day: 90, head: { ...CHAIN.head, time: T * 86400000 + 1000 } }, awards: STORY.awards };
  const a = { ...clone(X.account.validator), days: v.days };
  const p = E.explorerPage({ ...read(`/chain/account/${a.account}`, { answer: with_(`/api/v1/chain/account/${a.account}`, a) }).S, chain: S.chain }, actions());
  const svg = all(all(p.main, "figure")[0], "svg.exfig")[3];
  assert.equal(svg.getAttribute("aria-label"), `Earned each day from ${L.dayDate(94)}: not recorded, 4.00, not recorded, paid with ${L.dayDate(99)}, paid with ${L.dayDate(99)}, 5.00, today not paid yet.`);
  assert.equal(all(svg, "path.exd-lump").length, 2);
  assert.equal(all(svg, "rect.exd-open.unrec").length, 2);
});

test("a holder's graphic: its balance, then what moved in and out each of its last seven days", () => {
  const a = X.account.holder, today = 20000, at = (d, hr) => d * 86400000 + hr * 3600000;
  const rows = [
    { id: "0x1", dir: "in", amount: "3000000000000000000", state: "final", result_recorded: true, time: at(today, 2) },
    { id: "0x2", dir: "out", amount: "1000000000000000000", state: "final", result_recorded: true, time: at(today - 2, 5) },
    { id: "0x3", dir: "out", amount: "9000000000000000000", state: "failed", result_recorded: true, time: at(today - 2, 6) },
    { id: "0x4", dir: "in", amount: "7000000000000000000", state: "final", result_recorded: false, time: at(today - 3, 6) },
    { id: "0x5", dir: "in", amount: "2000000000000000000", state: "final", result_recorded: true, time: at(today - 9, 6) },
  ];
  const m = E.movedDays(rows, false, today);
  assert.deepEqual(m.map((x) => [x.day - today, String(x.in), String(x.out)]), [[-6, "0", "0"], [-5, "0", "0"], [-4, "0", "0"], [-3, "0", "0"], [-2, "0", "1000000000000000000"], [-1, "0", "0"], [0, "3000000000000000000", "0"]], "a failed or unrecorded one moved nothing known");
  assert.deepEqual(E.movedDays(rows.slice(0, 2), true, today).map((x) => x.day - today), [-1, 0], "more to read: the days after the oldest row's, which it may share");
  assert.equal(E.movedDays(rows.slice(0, 1), true, today), null, "not two whole days: not drawn");
  assert.equal(E.movedDays([], false, today), null);
  // drawn under its balance, from the transfers read
  const ans = (url) => (url.includes(`/account/${a.account}/transfers`) ? [200, { transfers: rows.map((t) => ({ ...t, time: t.time - today * 86400000 + TODAY * 86400000, id: t.id.padEnd(66, "0"), counterparty: YOU, fee: null, height: 1 })), more: false }] : answer(url));
  const fig = all(view(`/chain/account/${a.account}`, { answer: ans }).main, "figure")[0];
  assert.match(textOf(all(fig, "div.rfhead")[1]), /^In and out each day In Out$/);
  assert.equal(all(all(fig, "svg.exfig")[3], "rect.exm-in").length, 1);
  assert.equal(all(all(fig, "svg.exfig")[3], "rect.exm-out").length, 1);
});

test("a transaction never in a block: said so, no fee, read seldom", () => {
  const t = { ...clone(X.tx.own), state: "expired", block: null, fee: null, computation: null, result: null, final_time: null, final_eta: null };
  const path = `/chain/tx/${t.id}`;
  const v = view(path, { answer: with_(`/api/v1/chain/tx/${t.id}`, t) });
  assert.deepEqual(tags(v), ["Expired, not sent"]);
  assert.equal(answerOf(v), `${coins(t.amount)} $fake6529 You asked to send ${coins(t.amount)} $fake6529 to ${short(t.to)} . It was never in a block.`);
  assert.equal(facts(v), "In block Never Expired, not sent");
  assert.match(text(v), /Result Expired, not sent No block took it before it expired\. Signed by you 0x[0-9a-f]{40} ID/);
  assert.match(text(v), /Fee None Signed for at most/);
  assert.match(text(v), /Block Never$/);
  assert.match(all(all(v.main, "svg.exfig")[0], "text").map(textOf).join(" "), /No fee/);
  const { S } = read(path, { answer: with_(`/api/v1/chain/tx/${t.id}`, t) });
  const again = [];
  E.explorerReads(S, (name, url, ms) => again.push([url, ms]));
  assert.equal(again.find(([u]) => u.includes("/chain/tx/"))[1], 300000);
});

test("a block's rows: a non-transfer in its record's words; a key the node can't place; a proposer named only by today's keys", () => {
  const b = clone(X.blocks[String(BLOCK)]);
  b.transactions[1] = { ...b.transactions[1], kind: "0x0101", to: null, amount: null };
  b.proposer = { ...b.proposer, recorded: false, key_code: null };
  const v = view(`/chain/block/${BLOCK}`, { answer: with_(`/api/v1/chain/block/${BLOCK}`, b) });
  assert.equal(textOf(body(sections(v)[0])[1]), `${short(b.transactions[1].id, 6, 4)} ${short(b.transactions[1].from)} created an identity. 0.22 Done`);
  assert.doesNotMatch(textOf(sections(v)[0]), /0x0101/, "never its code");
  assert.match(answerOf(v), /^57,693 Made by a key held today by you \. It holds 2 transactions/);
  assert.match(textOf(sections(v)[2]), /Made with key Not recorded/);
});

test("blocks made on a day, over several pages: every page read at once, the newest first", () => {
  const D = 20796, page = STORY.network.blocks[String(D)];
  const mine = (i) => ({ ...page.rows[0], slot: 1000 + i, height: 500 + i, proposer: { ...page.rows[0].proposer, account: YOU } });
  const pages = [
    { ...page, rows: Array.from({ length: 3 }, (_, i) => mine(i)), next_after_slot: 1002 },
    { ...page, rows: [...Array.from({ length: 3 }, (_, i) => mine(3 + i)), { ...mine(9), proposer: { ...page.rows[0].proposer, account: X.account.validator.account } }], next_after_slot: null },
  ];
  const S = { path: `/chain/day/${D}`, search: `?proposer=${YOU}`, chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok) => { asked.push(url); ok(clone(new URL(url, "http://x").searchParams.get("after_slot") === "1002" ? pages[1] : pages[0])); };
  P.chainBlockReads(S, get);
  P.chainBlockReads(S, get);
  assert.deepEqual([...new Set(asked.filter((u) => u.includes("/blocks")))], [P.byUrl(D, YOU, null), P.byUrl(D, YOU, 1002)], "the next page as soon as the first names where it ends");
  const sec = P.blocksSection(S, actions());
  assert.deepEqual(all(sec, "details.na-blk").map((r) => Number(textOf(all(r, ".na-h")[0]).replace(/,/g, ""))), [505, 504, 503, 502, 501, 500], "newest first, another account's row left out");
  assert.equal(textOf(all(sec, "p.chblocks-sub")[0]), "6 blocks made by you · All of the day's blocks");
  // another account: its address, linked
  const S2 = { ...S, search: `?proposer=${X.account.validator.account}`, chainBlocks: null };
  P.chainBlockReads(S2, get);
  const sub = all(P.blocksSection(S2, actions()), "p.chblocks-sub")[0];
  assert.deepEqual(hrefs(sub)[0], [short(X.account.validator.account), `/chain/account/${X.account.validator.account}`]);
});


test("the reviews' second round: a gap in an account's transfers, the slots from the block's own read, the phone's last column, Enter on the same search", async () => {
  // a first page that shares nothing with the rows held, with more after it: the list starts again
  const X0 = { seen: {}, olderDone: {} }, id = YOU;
  const T = X.account_transfers.transfers;
  E.firstTransfers(X0, id, { transfers: T.slice(2, 4), more: true });
  X0.olderDone[id] = false;
  E.firstTransfers(X0, id, { transfers: T.slice(1, 3), more: true });
  assert.equal(X0.seen[id].size, 3, "an overlap: the rows held stay");
  E.firstTransfers(X0, id, { transfers: [{ ...T[0], id: "0x" + "06".repeat(32) }], more: true });
  assert.deepEqual([...X0.seen[id].keys()], ["0x" + "06".repeat(32)], "no overlap: a gap, so only the new page");
  assert.equal(X0.olderDone[id], undefined, "and nothing older read yet");
  // the slots around a block end where its own read ends, whatever the chain read says
  const hb = X.blocks[String(HEAD)];
  const stale = { chain: { ...CHAIN, head: { ...CHAIN.head, slot: hb.slot - 3 } } };
  assert.deepEqual(E.aroundSlots(stale, hb).filter((x) => x.has === "ahead").map((x) => x.slot), Array.from({ length: E.AROUND }, (_, i) => hb.slot + 1 + i));
  assert.equal(E.aroundSlots(stale, hb).filter((x) => x.slot <= hb.slot && x.has !== "block").length, 0, "every slot it read has its block");
  assert.equal(E.aroundSlots({}, hb).filter((x) => x.has === "ahead").length, E.AROUND, "before the chain read arrives too");
  // the last column a phone shows keeps the card's right padding
  const v = view(`/chain/account/${X.account.validator.account}`);
  const tr = sections(v).find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
  assert.deepEqual(all(tr, "th").map((x) => x.getAttribute("class")), [null, null, "ph-hide", "num ph-hide", "num"], "its state is a phone's last column too");
  assert.match(CSS, /\.extable \.table \.ph-last \{ padding-right: 16px; \}/);
  // Enter on search's page with the text it shows: no new step back
  const S = { path: "/chain/find", search: "?q=0x7a3f", chain: CHAIN, awards: STORY.awards, find: { q: "0x7a3f", res: { "0x7a3f": SEVERAL }, sel: -1, open: true, page: "0x7a3f" } };
  const went = [];
  for (const f of all(E.searchBox(S, { rerender() {}, go: (p) => went.push(p) }), "input")[0].listeners.keydown) await f({ key: "Enter", preventDefault() {}, target: { value: "0x7a3f" } });
  assert.deepEqual(went, []);
  assert.equal(S.find.q, "0x7a3f", "the box keeps the search");
});


test("a transaction only a block off the chain holds: that block by its root, its run not counted, no fee", () => {
  const t = X.off_chain.transactions[0];
  assert.equal(t.state, "waiting_for_block");
  const v = view(`/chain/tx/${t.id}`);
  assert.deepEqual(tags(v), ["Not on the chain"], "another's: whether it waits in a pool isn't known here");
  assert.match(answerOf(v), new RegExp(`^${re(coins(t.amount))} \\$fake6529 ${re(short(t.from))} asked to send .+ Only a block off the chain holds it\\.$`), "another's: no claim it is still waiting, or that it was sent");
  assert.equal(facts(v), `In a block off the chain ${n(t.block.height)} ${hms(t.block.time)} UTC On the chain No`);
  // this computer's own, which the send book follows: waiting for a block
  const own = view(`/chain/tx/${t.id}`, { answer: with_(`/api/v1/chain/tx/${t.id}`, { ...clone(t), own: "out", as_of: X.off_chain.as_of }) });
  assert.deepEqual(tags(own), ["Waiting for a block"]);
  assert.match(answerOf(own), /The block it was in wasn't kept\. It can still go into a later block\.$/);
  assert.match(facts(own), /On the chain Not yet Waiting for a block$/);
  assert.match(text(own), /Fee Not paid yet Signed for at most/);
  assert.equal(hrefs(all(v.main, "dl.chfacts")[0])[0][1], `/chain/block/${X.off_chain.root}`, "the block that holds it, by its root");
  assert.match(text(v), /Result Not counted The block that holds it isn't on the chain, so its run there didn't count\. Signed by /);
  assert.match(text(v), /Fee None paid Signed for at most/);
  assert.match(text(v), new RegExp(`Block ${n(t.block.height)} Off the chain$`));
  assert.doesNotMatch(text(v), /Done|Failed|Not recorded/);
  // on its block's page, and as search finds it
  const b = view(`/chain/block/${X.off_chain.root}`);
  assert.match(textOf(body(sections(b)[0])[0]), / – Not counted$/);
  assert.match(textOf(sections(b)[2]), /Fees Not counted/, "its fees didn't count, not unrecorded");
  assert.equal(textOf(L.h("span", E.matchOf({ chain: CHAIN }, { kind: "tx", id: t.id, height: t.block.height, state: "waiting_for_block" }).sub)), `Block ${n(t.block.height)} · Not on the chain`);
});

test("search's several: the fake's two accounts that start 5eed", () => {
  const f = X.find.several;
  const v = view(`/chain/find?q=${f.q}`);
  assert.equal(answerOf(v), `2 matches for “${f.q}”.`);
  assert.deepEqual(all(all(v.main, "div.exfound")[0], "a").map((a) => textOf(a)), f.matches.map((m) => `Wallet ${short(m.account)} ${m.validator ? `Validator, ${m.keys === 1 ? "1 key" : `${m.keys} keys`}` : "Not a validator"}`));
});


test("rc.26: a transaction in a safe block not final yet says Safe and when it is expected final", () => {
  const block = { ...X.tx.own.block, final: false, safe: true };
  const t = { ...clone(X.tx.own), state: "in_block", final_time: null, final_eta: block.time + CHAIN.final_after_ms, block };
  const at = (tx) => E.explorerPage({ ...read(`/chain/tx/${tx.id}`, { answer: with_(`/api/v1/chain/tx/${tx.id}`, tx) }).S, chain: { ...CHAIN, head: { ...CHAIN.head, time: block.time + 60000 } } }, actions());
  const v = at(t);
  assert.match(facts(v), new RegExp(`Safe Yes Final about ${hms(t.final_eta).slice(0, 5)} UTC$`));
  assert.match(text(v), new RegExp(`In block ${n(block.height)}, safe, not final yet\\.`));
  // its block not safe yet: Final, not yet, as before
  const o = at({ ...t, block: { ...block, safe: false } });
  assert.match(facts(o), new RegExp(`Final Not yet About ${hms(t.final_eta).slice(0, 5)} UTC$`));
  assert.doesNotMatch(text(o), /safe, not final yet/);
  // a safe block's own page: its tag and the same fact
  const b = { ...clone(X.blocks[String(HEAD)]), state: "safe" };
  const bv = E.explorerPage({ ...read(`/chain/block/${HEAD}`, { answer: with_(`/api/v1/chain/block/${HEAD}`, b) }).S, chain: { ...CHAIN, head: { ...CHAIN.head, time: b.time + 60000 } } }, actions());
  assert.deepEqual(tags(bv), ["Safe"]);
  assert.match(facts(bv), /Safe Yes Final about \d\d:\d\d UTC$/);
});

test("rc.26: on a phone the block's slot strip keeps each run's words, a line lower where they would meet", () => {
  // the newest block's slots, one safe slot between the final ones and
  // those not final yet: Final, Safe, Not final yet, To come
  const hb = clone(X.blocks[String(HEAD)]);
  const fin = hb.slot - 3, safe = hb.slot - 2;
  hb.around = hb.around.map((x) => ({ ...x, final: x.slot <= fin, safe: x.slot <= safe }));
  const v = E.explorerPage({ ...read(`/chain/block/${HEAD}`, { answer: with_(`/api/v1/chain/block/${HEAD}`, hb) }).S, chain: CHAIN }, actions());
  const [wide, , phone] = all(all(v.main, "figure")[0], "svg.exfig");
  const words = (x) => all(x, "text.ch-t").filter((t) => !/strong/.test(t.getAttribute("class"))).map((t) => [textOf(t), Number(t.getAttribute("y"))]);
  assert.deepEqual(words(phone).map((w) => w[0]), words(wide).map((w) => w[0]), "no run's words left out on a phone");
  assert.ok(words(phone).map((w) => w[0]).includes("Not final yet"));
  // the phone's drawing takes a second line, and is taller by it
  const ys = [...new Set(words(phone).map((w) => w[1]))];
  assert.equal(ys.length, 2, JSON.stringify(words(phone)));
  assert.equal(ys[1] - ys[0], 16);
  const height = (x) => Number(x.getAttribute("viewBox").split(" ")[3]);
  assert.equal(height(phone), 30 + 32 + 8 + 26 + 16);
});

test("the reviews' third round: the phone's fee label, later only once late, no bar for nothing, the list the first page says, a holder's last transfers", () => {
  // the fee label on a phone ends at the drawing's edge
  const v = view(`/chain/tx/${X.tx.not_recorded.id}`);
  const phone = all(all(v.main, "figure")[0], "svg.exfig")[2];
  const label = all(phone, "text").find((x) => /^Fee/.test(textOf(x)));
  assert.equal(label.getAttribute("text-anchor"), "end");
  assert.equal(label.getAttribute("x"), "300");
  // "later than the usual" only once the usual wait has passed
  const t = { ...clone(X.tx.own), state: "in_block", final_eta: null, final_time: null, block: { ...X.tx.own.block, final: false, safe: false } };
  const at = (head) => facts(E.explorerPage({ ...read(`/chain/tx/${t.id}`, { answer: with_(`/api/v1/chain/tx/${t.id}`, t) }).S, chain: { ...CHAIN, head: { ...CHAIN.head, time: head } } }, actions()));
  assert.match(at(t.block.time + 60000), /Final Not yet$/, "no estimate, not late yet: nothing claimed");
  assert.match(at(t.block.time + 2 * CHAIN.final_after_ms), /Final Not yet Later than the usual 10 min$/);
  // nothing to spend, something vesting: no balance bar
  const a = { ...clone(X.account.validator), available: "0" };
  const fig = all(view(`/chain/account/${a.account}`, { answer: with_(`/api/v1/chain/account/${a.account}`, a) }).main, "figure")[0];
  assert.equal(all(all(fig, "svg.exfig")[0], "rect.exb-av").length, 0);
  assert.equal(all(all(fig, "svg.exfig")[0], "rect.exb-vest").length, 1);
  // a first page with nothing after it is the whole list
  const X0 = { seen: {}, olderDone: {} };
  const T = X.account_transfers.transfers;
  E.firstTransfers(X0, YOU, { transfers: T.slice(0, 3), more: true });
  E.firstTransfers(X0, YOU, { transfers: T.slice(1, 2), more: false });
  assert.deepEqual([...X0.seen[YOU].keys()], [T[1].id], "a row a reorg dropped is gone");
  // a holder whose transfers read don't cover whole days: its last transfers, in and out
  const h0 = X.account.holder, now = CHAIN.head.time;
  const rows = Array.from({ length: 5 }, (_, i) => ({ ...T[0], id: `0x${String(i).padStart(64, "0")}`, dir: i % 2 ? "out" : "in", time: now - i * 60000, state: i === 3 ? "failed" : "final" }));
  const hv = view(`/chain/account/${h0.account}`, { answer: (u) => (u.includes(`/account/${h0.account}/transfers`) ? [200, { transfers: rows, more: true }] : answer(u)) });
  const hf = all(hv.main, "figure")[0];
  assert.match(textOf(all(hf, "div.rfhead")[1]), /^Its last 5 transfers In Out$/);
  const svg = all(hf, "svg.exfig")[3];
  assert.equal(all(svg, "rect.exm-in").length, 3);
  assert.equal(all(svg, "rect.exm-out").length, 1, "the failed one moved nothing: a mark on the line");
  assert.match(svg.getAttribute("aria-label"), /^Its last 5 transfers, oldest first: in /);
  // which way time runs: the oldest's time at the left end, the newest's at the right
  const ends = all(svg, "text").map((x) => [textOf(x), x.getAttribute("text-anchor")]);
  assert.deepEqual(ends, [[`${hms(now - 4 * 60000).slice(0, 5)} UTC`, null], [`${hms(now).slice(0, 5)} UTC`, "end"]]);
  // each row's record says which way it went, and the failed one that it only tried
  const tr = sections(hv).find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
  const said = body(tr).map((r) => textOf(all(r, "span.exrec")[0]));
  const them = short(T[0].counterparty), it = short(h0.account), amt = `${coins(T[0].amount)} $fake6529`;
  assert.deepEqual(said, rows.map((t) => (t.dir === "in" ? `${them} ${t.state === "failed" ? "tried to send" : "sent"} ${amt} to ${it} .` : `${it} ${t.state === "failed" ? "tried to send" : "sent"} ${amt} to ${them} .`)
    + (t.state === "failed" ? ` ${t.error ? t.error.words : "The chain refused it in its block. Its fee was charged and the amount didn't move."}` : "")));
  // the live region says nothing once a page without the box shows
  E.say("5 found");
  view(`/chain/block/${BLOCK}`);
  assert.equal(all(document.body, "div#exlive")[0].textContent, "");
});

// ---------------------------------------------------------------- words and look
test("plain words and the page's own look: no filler, no style attribute, no spend call, the tokens", () => {
  const pages = [`/chain/block/${BLOCK}`, `/chain/block/${OLD}`, `/chain/block/${X.off_chain.root}`, `/chain/tx/${X.tx.own.id}`, `/chain/tx/${X.tx.failed.id}`, `/chain/account/${X.account.validator.account}`, `/chain/account/${YOU}`, `/chain/account/${X.account.holder.account}`, "/chain/find?q=0x7a3f"];
  for (const p of pages) {
    const v = view(p);
    assert.equal(all(v.main, "[style]").length, 0, p);
    const t = text(v);
    assert.doesNotMatch(t, /\b(Send|Buy|Spend|Withdraw|Swap)\b/, `${p}: no spend call`);
    assert.doesNotMatch(t, /\b(simply|just|easily|seamless|effortless|powerful|robust|leverage|unlock|dive|journey|delve|crucial)\b/i, `${p}: no filler`);
    assert.doesNotMatch(t, /\broster\b|\bnull\b|undefined|NaN|\[object/i, p);
    assert.equal(all(v.main, "h1").length, 1, `${p}: one headline`);
  }
  // headings are plain names
  const heads = [`/chain/block/${BLOCK}`, `/chain/tx/${X.tx.own.id}`, `/chain/account/${X.account.validator.account}`].flatMap((p) => all(view(p).main, "h2").map((x) => textOf(x).replace(/ \d+$/, "")));
  assert.deepEqual([...new Set(heads)], ["Transactions", "Votes carried", "Block", "Details", "Awards by day", "Keys", "Faults", "Transfers"]);
  // the explorer's rules take the page's tokens: no colour of their own
  const ex = CSS.slice(CSS.indexOf("the 6529 chain: the block explorer (rc.19)"), CSS.indexOf("the 6529 chain: Send (rc.16"));
  assert.ok(ex.length > 1000);
  assert.doesNotMatch(ex, /#[0-9a-f]{3,6}\b/i, "no hex colour");
  assert.doesNotMatch(ex.replace(/box-shadow: [^;]+;/g, ""), /rgba?\(/, "colours from tokens; only the list's shadow is its own, as the menu's");
  assert.doesNotMatch(ex, /font-size: 13px|font-size: 1[01]px/);
  // the three widths of every drawing, as Chain's strip
  assert.match(ex, /@media \(max-width: 1180px\) \{[^}]*\}\n  svg\.exfig\.fig-w \{ display: none; \}\n  svg\.exfig\.fig-m \{ display: block; \}/);
  // on a phone: Blocks and the day picker on one line, the search under them
  assert.match(ex, /\.chblocks-tools \{ display: contents; \}/);
  assert.match(ex, /\.exsearch input \{ font-size: 16px; \}/, "16 px on a phone, so it doesn't zoom");
});

test("a transfer a sponsor paid for, held for its recipient's claim: who paid the fee, and where the transfer is", () => {
  const SP = "0x5e8400000000000000000000000000000000f134";
  const t = { ...clone(X.tx.own), fee_paid_by: { mode: 1, sponsor: SP, allowance_id: "0x" + "a1".repeat(32) }, held: { until: X.tx.own.block.time + 30 * 86400000, state: "waiting", at: null } };
  const v = view(`/chain/tx/${t.id}`, { answer: with_(`/api/v1/chain/tx/${t.id}`, t) });
  assert.match(text(v), new RegExp(`Fee paid by ${re(SP)} From a sponsorship it set up\.`));
  assert.match(text(v), /Held Waiting to be claimed until .+\./);
  // the sender's side paid (null), or the node doesn't know (left out): no row
  for (const f of [{ fee_paid_by: null }, {}]) {
    const u = { ...clone(X.tx.own), ...f };
    assert.ok(!/Fee paid by|Held /.test(text(view(`/chain/tx/${u.id}`, { answer: with_(`/api/v1/chain/tx/${u.id}`, u) }))));
  }
});

test("held transfers that came back unclaimed: their own section on an address's page from rule version 11, older ones on asking", async () => {
  const a = X.account.validator.account;
  const back = (id, amt, at, height) => ({ kind: "held_return", tx_id: "0x" + id.repeat(32), amount: amt, recipient: "0x91c2000000000000000000000000000000004b2e", at, height });
  const t0 = X.tx.own.block.time;
  const first = { transactions: [{ id: "0x" + "c1".repeat(32) }], more: true, returns: [back("b1", "2000000000000000000", t0, 70)], as_of: X.account_transfers.as_of || {} };
  const older = { transactions: [], more: false, returns: [back("b2", "1500000000000000000", t0 - 86400000, 60)], as_of: {} };
  const asked = [];
  const answerTxs = (url) => {
    if (new URL(url, "http://x").pathname === "/api/v1/chain") return [200, { ...clone(CHAIN), rule_version: 11 }];
    if (url.includes("/txs")) { asked.push(url); return [200, clone(url.includes("before=") ? older : first)]; }
    return answer(url);
  };
  const { S } = read(`/chain/account/${a}`, { answer: answerTxs });
  assert.ok(asked.some((u) => u === `/api/v1/chain/account/${a}/txs?limit=100`), asked.join(" "));
  let v = E.explorerPage(S, actions());
  let sec = sections(v).find((x) => /^Came back/.test(textOf(all(x, "h2")[0])));
  assert.ok(sec, "the section");
  assert.match(textOf(sec), /2\.00 \$fake6529 came back: 0x91c2…4b2e didn't claim it in time\. ?The transfer it was/);
  assert.ok(hrefs(sec).some(([, href]) => href === `/chain/tx/0x${"b1".repeat(32)}`));
  // older ones, from the page before the last transaction read
  const prev = globalThis.fetch;
  globalThis.fetch = async (url) => { const [, body] = answerTxs(String(url)); return { ok: true, status: 200, json: async () => body }; };
  all(sec, "button").find((b) => /Show older/.test(textOf(b))).click();
  await new Promise((r) => setTimeout(r, 5));
  globalThis.fetch = prev;
  v = E.explorerPage(S, actions());
  sec = sections(v).find((x) => /^Came back/.test(textOf(all(x, "h2")[0])));
  assert.match(textOf(sec), /1\.50 \$fake6529 came back/);
  assert.ok(!all(sec, "button").length, "no older page");
  // before rule version 11, or a 64-digit account: no section, nothing asked
  const before = read(`/chain/account/${a}`);
  assert.ok(!sections(E.explorerPage(before.S, actions())).some((x) => /^Came back/.test(textOf(all(x, "h2")[0]))));
  assert.ok(!before.asked.some(([u]) => u.includes("/txs")));
  // a node with no /txs: said plainly
  const none = read(`/chain/account/${a}`, { answer: (url) => (url.includes("/txs") ? [404, {}] : answerTxs(url)) });
  assert.match(textOf(sections(E.explorerPage(none.S, actions())).find((x) => /^Came back/.test(textOf(all(x, "h2")[0])))), /This validator doesn't say which held transfers came back/);
});
