// The Transactions page's core (plan 1.1 and 1.2): its groups in the
// plan's order under the page's own headings, six entries and "More" in a
// longer group, and Send at /transactions/send, with its old addresses
// still opening it and each new screen's Back under Transactions.
//
//   node --test crates/node-ui/tools/txpage312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const L = await import("../assets/lib.js");
const T = await import("../assets/transactions.js");
const F = await import("../assets/txfamilies.js");
const X = await import("../assets/send.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const APP = src("../assets/app.js");
const ROUTE = APP.slice(APP.indexOf("function route("), APP.indexOf("// The page for an address the validator doesn't know."));
const ROUTES_RS = src("../src/routes.rs");
const SCHEMA = src("../../chain-tx/src/schema.rs");
const NAMES = [...SCHEMA.matchAll(/\(\s*0x[0-9A-Fa-f]{4},\s*"([A-Z][A-Z0-9_]*)"/g)].map((m) => m[1]);
const OPS = (names) => ({ ops: names.map((name) => ({ name })) });
const ME = "0x7a3f00000000000000000000000000000000c91e";
const P = "0x" + "1d".repeat(32);
const CHAIN = { state: "live", currency: { symbol: "$fake6529" }, network_id: "0x" + "4e".repeat(32) };
const WA = "0x" + "6a".repeat(20);
const state = (o = {}) => ({ path: "/transactions", session: { admin: true }, chain: CHAIN, chainMe: { wallet: ME }, hold: { for: ME, principal: P }, idv: { ops: OPS(NAMES), tx: {} }, ...o });
const every = () => true;
const headings = (v) => all(v.main, "section.txp-group").map((g) => textOf(all(g, "h2")[0]));
const groupNamed = (v, name) => all(v.main, "section.txp-group").find((g) => textOf(all(g, "h2")[0]) === name);

test("the groups in the plan's order, under the page's own headings", () => {
  assert.deepEqual(T.GROUP_ORDER, ["money", "identity", "tdh", "rules", "wallet", "assets", "market", "ethereum", "ai", "waves"]);
  assert.deepEqual(T.GROUP_LABELS, { money: "Money", identity: "Identity", rules: "Shared wallets and signing rules", wallet: "Your 6529 wallet", assets: "Assets and NFTs", market: "Market and pools", ethereum: "Ethereum", ai: "6529 AI", waves: "Waves and decisions" });
  // the line's families, with a 6529 wallet on this computer: created
  // assets' and the 6529 NFT's group in GROUP_ORDER's place, the market's
  // after it, before 6529 AI
  const S = state({ wl: { mem: { wallets: [{ address: WA, signers: [{ keyType: 6, keyAddress: "0x" + "6b".repeat(20) }] }] } } });
  assert.deepEqual(headings(T.transactionsPage(S, null, every)), ["Money", "Identity", "Proxy TDH", "Shared wallets and signing rules", "Your 6529 wallet", "Assets and NFTs", "Market and pools", "6529 AI"]);
  // a family's group of a known key takes its place and the page's heading;
  // one of a new key comes last, under its own
  const row = (name, op) => ({ route: "/shared", glyph: "out", name, line: "Does it. Your wallet signs.", op });
  const bridge = { txEntries: () => ({ key: "ethereum", label: "Bridge things", entries: [row("Probe bridge", "BALANCE_TRANSFER")] }) };
  const odd = { txEntries: () => ({ key: "zzz", label: "Probe odd", entries: [row("Probe odd", "BALANCE_TRANSFER")] }) };
  const nft = { txEntries: () => ({ key: "assets", label: "NFTs", entries: [row("Probe nft", "BALANCE_TRANSFER")] }) };
  assert.deepEqual(headings(T.transactionsPage(S, null, every, [odd, bridge, ...F.FAMILIES, nft])), ["Money", "Identity", "Proxy TDH", "Shared wallets and signing rules", "Your 6529 wallet", "Assets and NFTs", "Market and pools", "Ethereum", "6529 AI", "Probe odd"]);
  // no group without an entry
  assert.deepEqual(headings(T.transactionsPage(state({ idv: { ops: OPS(["BALANCE_TRANSFER"]), tx: {} } }), null, every)), ["Money", "Identity"]);
});

test("a group of more than six shows six and More; More shows the rest, Fewer puts them away", () => {
  assert.equal(T.GROUP_SHOWN, 6);
  const S = state();
  let drawn = 0;
  const A = { rerender() { drawn++; } };
  const view = () => T.transactionsPage(S, A, every);
  const parts = (v, name) => {
    const g = groupNamed(v, name), list = all(g, "ul.txp-list")[0];
    const rows = all(list, "li").filter((li) => all(li, ".txp-row").length);
    return { list, rows, shown: rows.filter((li) => !li.hasAttribute("hidden")), button: all(g, "button.txp-more")[0] };
  };
  let p = parts(view(), "Identity");
  assert.ok(p.rows.length > 6, `${p.rows.length} entries in Identity`);
  assert.equal(p.shown.length, 6);
  assert.deepEqual(p.rows.slice(6).map((li) => li.getAttribute("hidden")), p.rows.slice(6).map(() => ""), "the rest in the list, hidden");
  assert.equal(textOf(p.button), "More");
  assert.equal(p.button.getAttribute("type"), "button");
  assert.equal(p.button.getAttribute("aria-expanded"), "false");
  assert.equal(p.button.getAttribute("aria-controls"), p.list.getAttribute("id"));
  assert.equal(p.list.getAttribute("id"), "txp-list-identity");
  assert.equal(p.button.getAttribute("aria-label"), `${p.rows.length - 6} more in Identity`);
  // every row a link to a served page, hidden or not
  for (const li of p.rows) assert.ok(all(li, "a.txp-row")[0].getAttribute("href").startsWith("/"));
  // More: all of them, and Fewer
  p.button.click();
  assert.equal(drawn, 1);
  assert.deepEqual(S.txpOpen, { identity: true });
  p = parts(view(), "Identity");
  assert.equal(p.shown.length, p.rows.length);
  assert.equal(textOf(p.button), "Fewer");
  assert.equal(p.button.getAttribute("aria-expanded"), "true");
  p.button.click();
  assert.deepEqual(S.txpOpen, { identity: false });
  assert.equal(parts(view(), "Identity").shown.length, 6);
  // six or fewer: no button
  const money = groupNamed(view(), "Money");
  assert.equal(all(money, "button").length, 0);
  // the button's words are the page's few, and it sets no style
  assert.equal(all(view().main, "[style]").length, 0);
  assert.match(src("../assets/app.css"), /\.txp-more \{[^}]*\}/);
});

test("Send opens at /transactions/send; /awards/send and a sent transfer's /awards/send/0x… still open it", () => {
  assert.equal(T.SEND_PATH, "/transactions/send");
  // route(): the new address and the old one draw the form; a sent
  // transfer's own page keeps its address
  assert.ok(ROUTE.includes('if (p === SEND_PATH || p === "/awards/send") return sendPage(S, A, null);'));
  assert.ok(ROUTE.includes("if ((m = /^\\/awards\\/send\\/(0x[0-9a-fA-F]{1,64})$/.exec(p))) return sendPage(S, A, m[1]);"));
  assert.match(APP, /import \{ transactionsPage, familyReads, SEND_PATH \} from "\.\/transactions\.js";/);
  // Send's reads (the chain, the awards, the wallet's authorization) at its new address too
  assert.ok(APP.includes('const awardsPath = (S.path.startsWith("/awards") && !netPath) || S.path === "/account" || S.path === SEND_PATH, keysPath'));
  // the server serves all three
  for (const p of ['"/transactions/send",', '"/awards/send",', 'strip_prefix("/awards/send/0x")']) assert.ok(ROUTES_RS.includes(p), p);
  // the form under Transactions, a sent transfer under Account
  assert.equal(X.sendPage({ chain: undefined }, null, null).top.on, "transactions");
  assert.equal(X.sendPage({ chain: undefined }, null, "0xa3d9").top.on, "account");
  // Transactions' entry and the balance's button open the new address
  const v = T.transactionsPage(state(), null, every);
  assert.equal(all(groupNamed(v, "Money"), "a.txp-row")[0].getAttribute("href"), "/transactions/send");
  assert.ok(src("../assets/account.js").includes('btn(tr`Send ${cur}`, { href: "/transactions/send", cls: "btn-sm btn-ghost", icon: "out" })'));
  assert.doesNotMatch(src("../assets/account.js") + src("../assets/transactions.js"), /"\/awards\/send"/);
});

test("Back: Send and each new screen under Transactions; devices and notes under Identity", () => {
  for (const p of ["/transactions/send", "/transactions/history", "/transactions/waiting", "/transactions/awards", "/transactions/cancel", "/transactions/sign"]) assert.equal(L.backParent(p), "/transactions", p);
  assert.equal(L.backParent("/transactions"), null, "a tab: no Back");
  assert.equal(L.backParent("/identity/devices"), "/identity");
  assert.equal(L.backParent("/notes"), "/identity");
  assert.equal(L.backParent("/notes/correct"), "/notes");
  // the old addresses as before
  assert.equal(L.backParent("/awards/send"), "/transactions");
  assert.equal(L.backParent("/awards/send/0xa3d9"), "/account");
});

test("Send's own links and Help's open /transactions/send; a sent transfer's page keeps its address", () => {
  const SEND = src("../assets/send.js");
  // its one-time links for another browser, Back to Send, Send more, after a cancel
  for (const x of ['sessionLink(S, A, "/transactions/send")', 'deviceLinks(S, A, "/transactions/send")', 'btn(tr("Back to Send"), { href: "/transactions/send" })', 'btn(tr("Send more"), { href: "/transactions/send", cls: "btn-quiet" })', 'A.go("/transactions/send");']) assert.ok(SEND.includes(x), x);
  assert.doesNotMatch(SEND, /"\/awards\/send"/);
  assert.ok(SEND.includes("A.go(`/awards/send/${r.id}`);"), "a sent transfer's own page");
  assert.ok(src("../assets/explain.js").includes('send: ["/transactions/send", "Send $fake6529"],'));
});

test("no link to /awards/send is left outside the old-route handling: every way to Send opens /transactions/send", () => {
  // the form's old address, not a sent transfer's /awards/send/0x…
  const OLD = /\/awards\/send(?![\/\w])/;
  const allowed = new Set([
    'app.js:  if (p === SEND_PATH || p === "/awards/send") return sendPage(S, A, null);',
    'lib.js:  if (p === "/awards/send" || p === "/waves" || /^\\/transactions\\/./.test(p)) return "/transactions";',
  ]);
  const left = [];
  for (const f of readdirSync(new URL("../assets/", import.meta.url)).filter((x) => x.endsWith(".js"))) {
    for (const line of src(`../assets/${f}`).split("\n")) {
      if (!OLD.test(line) || /^\s*\/\//.test(line)) continue;
      if (!allowed.has(`${f}:${line}`)) left.push(`${f}: ${line.trim()}`);
    }
  }
  assert.deepEqual(left, []);
  // the ways to Send, each at the new address: Help's link, the shared
  // wallets' and the 6529 wallet's buttons, Send's own links (its one-time
  // links for another browser, Back to Send, Send more, after a cancel)
  const EXPLAIN = src("../assets/explain.js"), RULES = src("../assets/rules.js"), WALLET = src("../assets/wallet.js"), SEND = src("../assets/send.js");
  assert.ok(EXPLAIN.includes('send: ["/transactions/send", "Send $fake6529"],'));
  assert.equal((RULES.match(/btn\(tr`Send \$\{cur\}`, \{ href: "\/transactions\/send", cls: "btn-sm btn-ghost", icon: "out" \}\)/g) || []).length, 2);
  assert.equal((WALLET.match(/href: "\/transactions\/send"/g) || []).length, 2);
  assert.ok(WALLET.includes("href: `/transactions/send?to=${lc(F.pk.keyAddress)}`"));
  for (const x of ['sessionLink(S, A, "/transactions/send")', 'deviceLinks(S, A, "/transactions/send")', 'btn(tr("Back to Send"), { href: "/transactions/send" })', 'btn(tr("Send more"), { href: "/transactions/send", cls: "btn-quiet" })', 'A.go("/transactions/send");']) assert.ok(SEND.includes(x), x);
  // a sent transfer's own page keeps its address
  assert.ok(SEND.includes("A.go(`/awards/send/${r.id}`);"));
});

test("?to= fills the recipient at /transactions/send, as at /awards/send for this release; the 6529 wallet's first-fee link carries it", () => {
  const TO = "0x" + "6b".repeat(20);
  // the 6529 wallet's first fee (wallet.js giftLine) links Send with its address
  assert.ok(src("../assets/wallet.js").includes("href: `/transactions/send?to=${lc(F.pk.keyAddress)}`"));
  const at = (pathname, search, id = null) => {
    const was = { pathname: location.pathname, search: location.search };
    Object.assign(location, { pathname, search });
    try { const S = { chain: undefined }; X.sendPage(S, null, id); return S.send ? S.send.to : undefined; } finally { Object.assign(location, was); }
  };
  assert.equal(at("/transactions/send", `?to=${TO}`), TO);
  assert.equal(at("/awards/send", `?to=${TO}`), TO, "the old address too");
  // only an address, and never on a sent transfer's own page
  assert.equal(at("/transactions/send", "?to=0x12"), undefined);
  assert.equal(at("/awards/send/0xa3d9", `?to=${TO}`, "0xa3d9"), undefined);
  // a recipient already typed isn't replaced
  const S = { chain: undefined, send: { to: "0x" + "77".repeat(20) } };
  Object.assign(location, { pathname: "/transactions/send", search: `?to=${TO}` });
  try { X.sendPage(S, null, null); } finally { Object.assign(location, { pathname: "/", search: "" }); }
  assert.equal(S.send.to, "0x" + "77".repeat(20));
});
