// Rule version 14, the 6529 NFT market (assets/market.js): its pages and
// routes, its entries on Transactions, the draft checked against what the
// holder asked for before any wallet sees it, the fee and who pays it, the
// check table frozen while the wallet is open, Sell, Buy, Cancel and Your
// open orders, a bid's outcome with the node's "since it last started"
// window, the refusals in words, and the records. The node's answers are
// the chain API's shapes (chain-api api_mode reads.rs), every wallet and
// figure made up.
//
//   node --test crates/node-ui/tools/market14.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

// the words as a reader sees them: no space before a comma or a full stop
const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

const { tab } = installDom();
const M = await import("../assets/market.js");
const C = await import("../assets/chain.js");
const I = await import("../assets/identity.js");
const R = await import("../assets/records.js");
const EX = await import("../assets/explorer.js");
const FX = await import("./fixtures.mjs");
const T = await import("../assets/transactions.js");
const FAM = await import("../assets/txfamilies.js");
const L = await import("../assets/lib.js");

const ROUTES_RS = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const SRC = readFileSync(new URL("../assets/market.js", import.meta.url), "utf8");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));

const E = 10n ** 18n;
const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const SELLER = "0x7a3f00000000000000000000000000000000c91e";
const BUYER = "0x5eed00000000000000000000000000000000a1b2";
const CREATOR = "0x3c9e0000000000000000000000000000000071d4";
const MAKER_P = "0x" + "1d".repeat(32);
const WORK = "0x" + "91".repeat(32);
const ORDER = "0x" + "93".repeat(32);
const ORDER2 = "0x" + "96".repeat(32);
const TX = "0x" + "7e".repeat(32);
const ASSET = "0x" + "80".repeat(32);
const BIND = "0x" + "92".repeat(32);
const UBIND = "0x" + "94".repeat(32);
const NOW = 1797000000000;
const DAY = 86400000;
const SIG = "0x" + "11".repeat(32) + "22".repeat(32) + "1b";
const settle = async () => { for (let i = 0; i < 4; i++) { await new Promise((r) => setTimeout(r, 2)); for (let j = 0; j < 10; j++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node's reads
const CHAIN = (rv = 14) => ({ state: "live", rule_version: rv, network_id: NET, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true } });
const RESALE = { base: "PRICE", rateBps: 750, priceRateBps: 0, minPerSale: "0", maxPerSale: "0", termEndMs: 0 };
const WORK_READ = (o = {}) => ({
  workId: WORK, status: "OPEN", retired: false, creators: [MAKER_P], bind: BIND,
  primarySplit: [{ recipient: CREATOR, bps: 10000 }], resaleSplit: [{ recipient: CREATOR, bps: 7000 }, { recipient: SELLER, bps: 3000 }],
  rights: { basis: "COPYRIGHT", licensor: null, fromMs: 0, toMs: 0, instrument: null, grants: 0, widenMask: 0 },
  classes: [
    { classIndex: 1, role: "ORIGINAL", cap: "1", numbering: "NUMBERED", binding: "FREE", resale: RESALE },
    { classIndex: 2, role: "EDITION", cap: "100", numbering: "POOLED", binding: "FREE", resale: null },
  ],
  ...o,
});
const UNIT = (o = {}) => ({ workId: WORK, classIndex: 1, serial: "7", holder: SELLER, status: "HELD", flags: 0, lockRef: null, basis: "0", bind: UBIND, ...o });
const LISTING = (o = {}) => ({
  order: ORDER, maker: SELLER, side: "sell", workId: WORK, classIndex: 2, serial: "0", quantity: "5", filled: "1", left: "4",
  unitPrice: (2n * E).toString(), endUnitPrice: (2n * E).toString(), priceNow: (2n * E).toString(), payAsset: ASSET,
  startMs: 0, expiresMs: NOW + DAY, taker: null, item: "0x" + "95".repeat(32), ...o,
});
const MAKER_ID = { principalId: "0x" + "1d".repeat(32), handle: "sample_maker", wallets: [CREATOR] };
const RICH = "3200000000000000000";

// ---------------------------------------------------------------- the node's draft, as POST /v1/draft builds it
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v, structs) {
  if (type.endsWith("[]")) return (v || []).map((x) => typedValue(type.slice(0, -2), x, structs));
  if (structs[type]) return Object.fromEntries(structs[type].map(([n, t]) => [n, typedValue(t, (v || {})[n], structs)]));
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  return String(v ?? "").toLowerCase();
}
const fields = (list) => list.map(([name, type]) => ({ name, type }));
function draftOf(req, change = () => {}, o = {}) {
  const spec = M.MARKET_OPS[req.opType];
  const now = o.now || NOW;
  const header = { ruleVersion: 14, principal: Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(now - 60000), expiresAt: String(now + Number(req.validForMs)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.maxFee || "900000000000000000", maxWork: "900000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n], spec.structs)]));
  const types = {
    EIP712Domain: fields([["name", "string"], ["version", "string"], ["salt", "bytes32"]]),
    [spec.primary]: fields([["header", "TxHeader"], ["body", `${spec.primary}Body`]]),
    TxHeader: fields(C.TX_HEADER),
    [`${spec.primary}Body`]: fields(spec.body),
    ...Object.fromEntries(Object.entries(spec.structs).map(([k, f]) => [k, fields(f)])),
  };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  const fee = o.noFee ? null : { maxWork: "900000", worst: "450000000000000000", maxFee: header.maxFee, sizeBytes: 300 };
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", fee, feePayer: { kind: "wallet", account: req.signer } };
}
const CREATE = () => M.createBody({ work: WORK, cls: 1, serial: "7", quantity: 1n, price: 3n * E, end: 3n * E, payAsset: ASSET, expiresMs: NOW + 30 * DAY, taker: null, bind: UBIND });
const FILL = () => M.fillBody({ order: ORDER, quantity: 2n, limit: 4n * E });
const CANCEL = () => M.cancelBody([ORDER]);
const check = (op, body, o = {}, change) => {
  const d = draftOf({ opType: op, signer: o.draftSigner || SELLER, body: o.draftBody || body, validForMs: I.VALID_MS }, change);
  return M.checkMarketDraft(d.typedData, { op, body, signer: o.signer || SELLER, networkId: o.networkId || NET, txId: "txId" in o ? o.txId : d.txId, maxFee: "maxFee" in o ? o.maxFee : d.fee.maxFee, shown: o.shown, now: o.now || NOW, mainnet: !!o.mainnet });
};

// ---------------------------------------------------------------- the page, as app.js draws it
function state(o = {}) {
  return {
    mkPreMs: 0, path: o.path || "/market", session: { admin: true, mode: "node", network: "devnet" }, chain: "chain" in o ? o.chain : CHAIN(),
    chainMe: { wallet: o.me || SELLER }, now: () => NOW / 1000,
    mk: { orders: {}, order: {}, work: { [WORK]: WORK_READ() }, unit: {}, tx: {}, op: {}, id: undefined, ...(o.mk || {}) },
    mkf: o.mkf,
    // nft.js names a work by its first creator: that identity's handle, read
    nft: { form: {}, ask: known({ [`n:${MAKER_P}`]: "sample_maker" }) },
  };
}
// a form's answers already in hand: holdings, balances, a creator's identity
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const ASKED = (o = {}) => known({ [`i:${CREATOR}`]: MAKER_ID, [`h:${SELLER}`]: { holdings: [] }, [`h:${BUYER}`]: { holdings: [] }, [`b:${SELLER}`]: RICH, [`b:${BUYER}`]: RICH, ...o });
const flowOf = (path, o = {}) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: ASKED(), path, draft: null, pre: null, signing: null, ...o });
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(t) { A.flashed = t; } }; return A; };
const view = (S, A = actions()) => M.marketPage(S, A);
const words = (S) => textOf(view(S).main);

function wallet(account, sign = async () => SIG) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return sign(params); } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
const DRAFT = "/api/v1/chain/id/draft";
const SUBMIT = "/api/v1/chain/id/submit";
const drafts = () => sent.filter(([p]) => p === DRAFT).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p === SUBMIT).map(([, b]) => b);
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
const buttonOf = (S, A, text) => all(view(S, A).main, "button").find((x) => textOf(x).includes(text));
const press = (S, A, text) => { const b = buttonOf(S, A, text); assert.ok(b && !b.hasAttribute("disabled"), `a button ${text}`); b.click(); };
const sellPage = (o = {}) => {
  const path = M.sellPath(WORK, 1, 7);
  return state({ path, mk: { unit: { [`${WORK}/1/7`]: UNIT() }, ...(o.mk || {}) }, mkf: flowOf(path, { wallet: wallet(SELLER, o.sign), account: SELLER, ...(o.flow || {}) }) });
};
const buyPage = (o = {}) => {
  const path = M.buyPath(ORDER);
  return state({ path, me: BUYER, mk: { order: { [ORDER]: LISTING(o.listing) } }, mkf: flowOf(path, { wallet: wallet(o.account || BUYER, o.sign), account: o.account || BUYER, ...(o.flow || {}) }) });
};
const cancelPage = (o = {}) => {
  const path = M.cancelPath(ORDER);
  return state({ path, mk: { order: { [ORDER]: LISTING(o.listing) } }, mkf: flowOf(path, { wallet: wallet(o.account || SELLER), account: o.account || SELLER }) });
};
const ready = (S) => { reply[DRAFT] = (b) => [200, { read: {}, data: draftOf(b) }]; reply[SUBMIT] = () => [200, { read: {}, data: { txId: TX, accepted: true } }]; return S; };

// ---------------------------------------------------------------- routes
test("the market's pages: each path's route, served by the node, routed by the page, under Transactions", () => {
  assert.deepEqual(M.routeOf("/market"), { kind: "/market" });
  assert.deepEqual(M.routeOf("/market/sell"), { kind: "/market/sell", target: null });
  assert.deepEqual(M.routeOf(M.sellPath(WORK, 1, 7)), { kind: "/market/sell", target: { work: WORK, cls: 1, serial: "7" } });
  assert.deepEqual(M.routeOf(M.sellPath(WORK.toUpperCase().replace("0X", "0x"), 2, 0)), { kind: "/market/sell", target: { work: WORK, cls: 2, serial: "0" } });
  assert.deepEqual(M.routeOf(M.buyPath(ORDER)), { kind: "/market/buy", order: ORDER });
  assert.deepEqual(M.routeOf("/market/buy"), { kind: "/market/buy", order: null });
  assert.deepEqual(M.routeOf(M.cancelPath(ORDER)), { kind: "/market/cancel", order: ORDER });
  assert.deepEqual(M.routeOf(`/market/tx/${TX}`), { kind: "tx", tx: TX });
  for (const bad of ["/market/sell/0x12/1/1", `/market/sell/${WORK}/0/1`, `/market/sell/${WORK}/256/1`, `/market/sell/${WORK}/1/18446744073709551616`, "/market/buy/0x93", "/market/orders", "/marketplace"]) assert.equal(M.routeOf(bad), null, bad);
  assert.ok(M.isMarketPath("/market") && M.isMarketPath(M.buyPath(ORDER)) && !M.isMarketPath("/marketplace"));
  for (const p of ["/market", "/market/sell", "/market/buy"]) assert.ok(PAGES.has(p), `${p} is served`);
  // the node serves the ones with an ID (routes.rs is_page)
  assert.match(ROUTES_RS, /for prefix in \["\/market\/buy\/", "\/market\/cancel\/", "\/market\/tx\/"\]/);
  assert.match(ROUTES_RS, /strip_prefix\("\/market\/sell\/"\)/);
  assert.match(APP, /if \(isMarketPath\(p\)\) return marketPage\(S, A\);/);
  assert.match(APP, /if \(node && isMarketPath\(S\.path\)\) marketReads\(S, get/);
  for (const p of ["/market", M.sellPath(WORK, 1, 7), M.buyPath(ORDER), M.cancelPath(ORDER)]) assert.equal(L.backParent(p), "/transactions", p);
  const v = view(state({ path: "/market/nowhere" }));
  assert.equal(v.tab, "transactions");
  assert.match(textOf(v.main), /^No such page\./);
});

test("Transactions lists the market only while the chain runs its operations, each entry a served screen", () => {
  assert.equal(M.marketOpen(CHAIN(13)), false);
  assert.equal(M.marketOpen(CHAIN(14)), true);
  assert.equal(M.marketOpen(null), false);
  // the market is a family of the page (txfamilies.js), after the line's own
  assert.ok(FAM.FAMILIES.includes(M), "market.js is in FAMILIES");
  const RUNS = ["ORDER_CREATE", "ORDER_FILL", "ORDER_CANCEL"];
  const ops = (names) => (names ? { ops: names.map((name) => ({ name })) } : undefined);
  const page = (names) => T.transactionsPage({ chain: CHAIN(14), chainMe: { wallet: SELLER }, idv: { ops: ops(names), tx: {} } }, null);
  const group = (v) => all(v.main, "section.txp-group").find((g) => textOf(all(g, "h2")[0]) === "Market and pools");
  const rows = (g) => all(g, "a.txp-row").map((a) => [textOf(all(a, "b")[0]), a.getAttribute("href")]);
  const open = group(page(RUNS));
  assert.deepEqual(rows(open), [["Sell an NFT", "/market/sell"], ["Buy an NFT", "/market/buy"], ["Your open orders", "/market"]]);
  // each entry's line, as the page draws it
  assert.deepEqual(Object.fromEntries(all(open, ".txp-row").map((r) => [textOf(all(r, "b")[0]), textOf(all(r, ".sub")[0])])), {
    "Sell an NFT": "Lists an NFT your wallet holds, at your price. Your wallet signs.",
    "Buy an NFT": "Bids on a listing. If it doesn't win, it all comes back. Your wallet signs.",
    "Your open orders": "Your listings, each with Cancel. The wallet that listed signs the cancel.",
  });
  for (const [name, href] of rows(open)) assert.ok(PAGES.has(href), `${name}: ${href}`);
  assert.equal(all(open, ".txp-row.off").length, 0);
  // each entry only while GET ops lists its operation, never by a rule version
  assert.equal(group(page(undefined)), undefined, "nothing while GET ops is unread");
  assert.equal(group(page(["BALANCE_TRANSFER"])), undefined, "nothing while the chain runs none of the three");
  assert.deepEqual(rows(group(page(["ORDER_FILL"]))), [["Buy an NFT", "/market/buy"]]);
  for (const e of M.txEntries({}, {}).entries) {
    assert.match(e.line, /\bsigns?\b/, e.line);
    assert.ok(e.line.length <= 110, e.line);
  }
  // before rule version 14 the market's own pages say so, and offer nothing to sign
  const t = words(state({ chain: CHAIN(13), path: M.sellPath(WORK, 1, 7) }));
  assert.match(t, /^The NFT market isn't open yet\. It opens with a chain update\.$/);
});

// ---------------------------------------------------------------- the draft check
test("a draft of each change passes the check when it is exactly what was asked", () => {
  assert.deepEqual(check("ORDER_CREATE", CREATE()), []);
  assert.deepEqual(check("ORDER_FILL", FILL()), []);
  assert.deepEqual(check("ORDER_CANCEL", CANCEL()), []);
  assert.deepEqual(check("ORDER_CANCEL", M.cancelBody([ORDER2, ORDER, ORDER2])), [], "a set: once each, ascending");
  assert.deepEqual(M.cancelBody([ORDER2, ORDER]).orders.map((x) => x.ref), [ORDER, ORDER2]);
  assert.deepEqual(check("ORDER_CREATE", CREATE(), { shown: "900000000000000000" }), [], "the limit shown");
  assert.deepEqual(check("ORDER_CREATE", CREATE(), { shown: "1000000000000000000" }), [], "below the limit shown");
});

test("the check refuses a draft that differs from what was asked, before any wallet sees it", () => {
  const first = (p) => p[0];
  const body = (o) => ({ ...CREATE(), ...o });
  assert.equal(first(check("ORDER_CREATE", CREATE(), { draftBody: body({ unitPrice: (30n * E).toString() }) })), "its unitPrice isn't the one you chose");
  assert.equal(first(check("ORDER_CREATE", CREATE(), { draftBody: body({ endUnitPrice: "1" }) })), "its endUnitPrice isn't the one you chose");
  assert.equal(first(check("ORDER_CREATE", CREATE(), { draftBody: body({ taker: C.addressWord(BUYER) }) })), "its taker isn't the one you chose");
  assert.equal(first(check("ORDER_CREATE", CREATE(), { draftBody: body({ expiresMs: String(NOW + 365 * DAY) }) })), "its expiresMs isn't the one you chose");
  assert.equal(first(check("ORDER_CREATE", CREATE(), {}, (d) => { d.message.body.makerFee = { recipient: "0x" + "77".repeat(32), bps: 100, flat: "0" }; })), "its makerFee isn't the one you chose");
  assert.equal(first(check("ORDER_FILL", FILL(), { draftBody: { ...FILL(), limit: (40n * E).toString() } })), "its limit isn't the one you chose");
  assert.equal(first(check("ORDER_FILL", FILL(), {}, (d) => { d.message.body.coSigs = [SIG]; })), "its coSigs aren't the ones you chose");
  assert.equal(first(check("ORDER_CANCEL", CANCEL(), { draftBody: M.cancelBody([ORDER, ORDER2]) })), "its orders aren't the ones you chose");
  assert.ok(check("ORDER_CREATE", CREATE(), {}, (d) => { d.message.body.extra = "1"; }).includes("it carries fields its types don't name"));
  assert.ok(check("ORDER_CREATE", CREATE(), {}, (d) => { d.message.header.principal = "0x" + "1d".repeat(32); }).includes("it is for an identity, not this wallet"));
  assert.ok(check("ORDER_CREATE", CREATE(), { draftSigner: BUYER }).includes("its signer isn't the connected wallet"));
  assert.ok(check("ORDER_CREATE", CREATE(), {}, (d) => { d.message.header.feeMode = 2; }).includes("its fee is paid by someone else"));
  assert.ok(check("ORDER_CREATE", CREATE(), {}, (d) => { d.message.header.tipPerRU = "1"; }).includes("it adds a tip"));
  assert.ok(check("ORDER_CREATE", CREATE(), {}, (d) => { d.message.header.authRef = "0x" + "aa".repeat(32); }).includes("it names a grant"));
  assert.ok(check("ORDER_CREATE", CREATE(), {}, (d) => { d.types.Fee = fields([["recipient", "bytes32"], ["bps", "uint16"]]); }).includes("its Fee type isn't the chain's"));
  assert.ok(check("ORDER_CREATE", CREATE(), {}, (d) => { d.types.Extra = []; }).includes("it defines other types: Extra"));
  assert.ok(check("ORDER_CREATE", CREATE(), { networkId: "0x" + "99".repeat(32) }).includes("its domain is for another network"));
  assert.ok(check("ORDER_CREATE", CREATE(), { mainnet: true }).includes("this validator names another network than the main one"));
  assert.ok(check("ORDER_CREATE", CREATE(), { now: NOW - 2 * 3600000 }).includes("it stays valid longer than asked"));
  // the fee limit: the draft's own figure, never above the one shown
  assert.ok(check("ORDER_CREATE", CREATE(), { maxFee: "1" }).includes("its fee limit isn't the one shown"));
  assert.ok(check("ORDER_CREATE", CREATE(), { shown: "899999999999999999" }).includes("its fee limit is above the one shown"));
  // the ID the node gives is the digest the wallet signs
  assert.ok(check("ORDER_CREATE", CREATE(), { txId: "0x" + "00".repeat(32) }).includes("its ID isn't the digest your wallet signs"));
  assert.deepEqual(M.checkMarketDraft({}, { op: "ASSET_CREATE" }), ["this page doesn't sign that kind of change"]);
});

// ---------------------------------------------------------------- Sell
test("Sell: the NFT named from the chain, Sign off until the price is right, the fee and who pays it", async () => {
  serve();
  const S = ready(sellPage());
  const A = actions();
  let t = textOf(view(S, A).main);
  assert.match(t, /^Sell an NFT\. It stays in your wallet, locked, until it sells, you cancel the listing, or it ends\./);
  // named from the chain: its first creator's handle, its kind, its number, the work's ID beside them
  assert.match(t, /Selling The original, #7, a work by @sample_maker · 0x9191…9191/);
  assert.match(t, /It holds this NFT, so it can list it\./);
  assert.ok(buttonOf(S, A, "Sign with MetaMask").hasAttribute("disabled"), "no price yet");
  assert.equal(drafts().length, 0);
  // a price: the page drafts in the background for the fee, and names the payer
  S.mkf.form.price = "3";
  view(S, A);
  await settle();
  t = textOf(view(S, A).main);
  assert.match(t, /Fee: about 0\.45 \$fake6529, at most 0\.90 \$fake6529\. Paid by this wallet, 0x7a3f…c91e \(3\.20 \$fake6529 in it\)\./);
  assert.match(t, /If it sells at your price 3\.00 \$fake6529 Resale share 0\.225 \$fake6529, to the work's resale split You get at least 2\.775 \$fake6529/);
  assert.match(t, /Lists the original, #7, a work by @sample_maker · 0x9191…9191 at 3\.00 \$fake6529\. It stays in 0x7a3f…c91e, locked, until it sells, you cancel, or it ends\./);
  assert.match(t, /A bid above your price raises what it sells for\. Offers to buy, marketplace fees and selling into an offer come with later chain updates\./);
  // what to check in the wallet: each line it shows, the fee's limit last
  assert.match(t, /Check this in MetaMask/);
  assert.match(t, /unitPrice 3000000000000000000 3\.00 \$fake6529, written with 18 decimal places/);
  assert.match(t, /maxFee 900000000000000000 at most 0\.90 \$fake6529, written with 18 decimal places/);
  assert.ok(!buttonOf(S, A, "Sign with MetaMask").hasAttribute("disabled"));
  // the price can't be more than the chain holds, and a falling price must fall
  S.mkf.form.price = "30000000000";
  assert.match(words(S), /That's more than the chain can hold\./);
  S.mkf.form.price = "3";
  Object.assign(S.mkf.form, { falls: true, end: "4" });
  assert.match(words(S), /The end price must be lower than the starting price\./);
  Object.assign(S.mkf.form, { falls: false, end: null, only: true, taker: SELLER });
  assert.match(words(S), /A listing can't be for the wallet that makes it\./);
  S.mkf.form.taker = "0x" + "1d".repeat(32);
  assert.match(words(S), /A listing is for a wallet, never an identity\. Enter one of its wallets\./);
  Object.assign(S.mkf.form, { only: false, taker: null });
});

test("Sell: the draft asked for is the listing shown, signed only after the check, then its own page", async () => {
  serve();
  const S = ready(sellPage());
  const A = actions();
  S.mkf.form.price = "3";
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  const d = drafts().at(-1);
  assert.equal(d.opType, "ORDER_CREATE");
  assert.equal(d.principal, null, "a wallet's own change");
  assert.equal(d.signer, SELLER);
  assert.equal(d.validForMs, I.VALID_MS);
  assert.deepEqual(d.body, M.createBody({ work: WORK, cls: 1, serial: "7", quantity: 1n, price: 3n * E, end: 3n * E, payAsset: ASSET, expiresMs: M.expiresFor(NOW, 30), taker: null, bind: UBIND }));
  assert.equal(signsOf(S.mkf.wallet).length, 1);
  assert.deepEqual(submits(), [{ unsigned: "0x01", signatures: [{ role: 0, keyType: 1, sig: SIG }] }]);
  assert.equal(A.went, `/market/tx/${TX}`);
  // the tab remembers what it was, for its page
  assert.equal(JSON.parse(tab.getItem("validator.market.sent"))[TX].op, "ORDER_CREATE");
});

test("while the wallet is open, the check table and the sentence are the listing as pressed", async () => {
  serve();
  let release;
  const S = ready(sellPage({ sign: () => new Promise((r) => { release = () => r(SIG); }) }));
  const A = actions();
  S.mkf.form.price = "3";
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(S.mkf.phase, "signing");
  // the form changes under the open wallet: what is shown stays what was pressed
  S.mkf.form.price = "9";
  const t = words(S);
  assert.match(t, /Waiting for MetaMask…/);
  assert.match(t, /unitPrice 3000000000000000000/);
  assert.doesNotMatch(t, /9000000000000000000/);
  assert.match(t, /Lists the original, #7, a work by @sample_maker · 0x9191…9191 at 3\.00 \$fake6529\./);
  assert.ok(all(view(S, A).main, "input").every((x) => x.hasAttribute("disabled")), "the fields are frozen");
  release();
  await settle();
  assert.equal(A.went, `/market/tx/${TX}`);
});

test("a draft with no fee limit, or a higher one than shown, never reaches the wallet", async () => {
  serve();
  const S = ready(sellPage());
  const A = actions();
  S.mkf.form.price = "3";
  view(S, A);
  await settle();
  // the node's draft at Sign gives no fee figure
  reply[DRAFT] = (b) => [200, { read: {}, data: draftOf(b, () => {}, { noFee: true }) }];
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(S.mkf.msg, "This validator prepared a different change from the one you asked for, so it never reached MetaMask: it gives no fee limit. Nothing was changed.");
  assert.equal(signsOf(S.mkf.wallet).length, 0);
  // fees rose since the page showed its limit: the new limit first, then Sign again
  reply[DRAFT] = (b) => [200, { read: {}, data: draftOf(b, () => {}, { maxFee: "1200000000000000000" }) }];
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.match(S.mkf.msg, /^Fees went up while you filled this in\. The fee can now be as much as 1\.20 \$fake6529\. Check it, then sign again\.$/);
  assert.equal(signsOf(S.mkf.wallet).length, 0);
  assert.match(words(S), /at most 1\.20 \$fake6529/);
  // a draft that differs is named in words, and never signed
  reply[DRAFT] = (b) => [200, { read: {}, data: draftOf(b, (d) => { d.message.body.unitPrice = "1"; }, { maxFee: "1200000000000000000" }) }];
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(S.mkf.msg, "This validator prepared a different change from the one you asked for, so it never reached MetaMask: its unitPrice isn't the one you chose. Nothing was changed.");
  assert.equal(signsOf(S.mkf.wallet).length, 0);
  assert.equal(submits().length, 0);
});

test("Sell: what can't be listed says why, and a wallet that doesn't hold it says which does", () => {
  const W = WORK_READ();
  const cls = (i) => W.classes.find((c) => c.classIndex === i);
  assert.equal(M.sellBlock({ ...W, status: "DRAFT" }, cls(1), "7"), "That work isn't open yet, so its NFTs can't be listed.");
  assert.match(M.sellBlock({ ...W, retired: true }, cls(1), "7"), /made while the network ran on \$fake6529/);
  assert.equal(M.sellBlock(W, undefined, "7"), "That work has no such kind of unit.");
  assert.equal(M.sellBlock(W, { ...cls(1), binding: "IDENTITY" }, "7"), "These NFTs stay with their holder, so they can't be sold.");
  assert.equal(M.sellBlock(W, cls(1), "0"), "Choose which one: these NFTs are numbered.");
  assert.equal(M.sellBlock(W, cls(2), "3"), "These NFTs aren't numbered.");
  assert.equal(M.sellBlock(W, cls(2), "0"), null);
  assert.equal(M.unitBlock(UNIT()), null);
  assert.equal(M.unitBlock(UNIT({ flags: 1 })), null, "a first sale still to be paid can be listed");
  assert.equal(M.unitBlock(UNIT({ lockRef: ORDER })), "It's listed already. Cancel that listing first, from Your open orders.");
  assert.equal(M.unitBlock(UNIT({ status: "PENDING" })), "That NFT is waiting to be claimed, so it can't be listed yet.");
  assert.equal(M.unitBlock(UNIT({ status: "BURNED" })), "That NFT was burned.");
  assert.equal(M.unitBlock(UNIT({ flags: 4 })), "It's held for something else now, so it can't be listed.");
  // another wallet holds it: Sign stays off, and the page says which
  const S = sellPage({ mk: { unit: { [`${WORK}/1/7`]: UNIT({ holder: BUYER }) } } });
  S.mkf.form.price = "3";
  assert.match(words(S), /It's in 0x5eed…a1b2\. Switch in MetaMask to that wallet\./);
  assert.ok(buttonOf(S, actions(), "Sign with MetaMask").hasAttribute("disabled"));
  // what a wallet holds: pooled kinds with some free, numbered kinds to choose from
  const held = { holdings: [
    { workId: WORK, classIndex: 2, numbered: false, quantity: "5", locked: "2", granted: "1", primaryQty: "0" },
    { workId: WORK, classIndex: 3, numbered: false, quantity: "2", locked: "2", granted: "0", primaryQty: "0" },
    { workId: WORK, classIndex: 1, numbered: true, quantity: "1", locked: "0", granted: "0", primaryQty: "0" },
  ] };
  assert.deepEqual(M.sellable(held).map((x) => [x.classIndex, x.serial, x.line]), [[2, "0", "5 held, 2 free to list"], [1, null, "1 held, each numbered"]]);
  assert.deepEqual(M.sellableUnits({ units: [UNIT(), UNIT({ serial: "8", lockRef: ORDER }), UNIT({ serial: "9", status: "PENDING" })] }).map((u) => u.serial), ["7"]);
  assert.equal(M.freeOf({ quantity: "3", locked: "2", granted: "2" }), 0n);
});

test("Sell a pooled kind: how many, at a price each, and what the seller gets at least", async () => {
  serve();
  const path = M.sellPath(WORK, 2, 0);
  const held = { holdings: [{ workId: WORK, classIndex: 2, numbered: false, quantity: "5", locked: "1", granted: "0", primaryQty: "0" }] };
  const S = ready(state({ path, mkf: flowOf(path, { wallet: wallet(SELLER), account: SELLER, ask: ASKED({ [`h:${SELLER}`]: held }) }) }));
  const A = actions();
  Object.assign(S.mkf.form, { qty: "5", price: "2" });
  assert.match(words(S), /At most 4\./);
  Object.assign(S.mkf.form, { qty: "3" });
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /Selling Edition of 100, a work by @sample_maker · 0x9191…9191 5 held, 4 free to list/);
  assert.match(t, /Lists 3 units of the edition of 100, a work by @sample_maker · 0x9191…9191 at 2\.00 \$fake6529 each\./);
  assert.match(t, /You get at least 6\.00 \$fake6529/);
  press(S, A, "Sign with MetaMask");
  await settle();
  const b = drafts().at(-1).body;
  assert.equal(b.serial, "0");
  assert.equal(b.quantity, "3");
  assert.equal(b.bind, BIND, "a pooled listing signs the work's bind");
});

test("what a sale pays: the resale share, the first-sale share, and the least the seller gets", () => {
  const base = { p: 10n * E, q: 2n, basis: "0", primary: 0n, primarySplit: [{ recipient: CREATOR, bps: 10000 }], seller: SELLER, now: NOW };
  assert.deepEqual(M.saleSplit({ ...base, resale: null }), { total: 20n * E, right: 0n, primaryPart: 0n, seller: 20n * E });
  assert.equal(M.saleSplit({ ...base, resale: RESALE }).right, 15n * E / 10n);
  assert.equal(M.saleSplit({ ...base, resale: { ...RESALE, minPerSale: (1n * E).toString() } }).right, 2n * E, "at least its least, each");
  assert.equal(M.saleSplit({ ...base, resale: { ...RESALE, maxPerSale: (5n * E / 10n).toString() } }).right, 1n * E, "at most its most, each");
  assert.equal(M.saleSplit({ ...base, basis: (6n * E).toString(), resale: { base: "GAIN", rateBps: 1000, priceRateBps: 100, minPerSale: "0", maxPerSale: "0", termEndMs: 0 } }).right, 8n * E / 10n + 2n * E / 10n);
  assert.equal(M.saleSplit({ ...base, resale: { ...RESALE, termEndMs: NOW } }).right, 0n, "terms ended");
  assert.equal(M.saleSplit({ ...base, resale: { ...RESALE, base: "NEW_HIGH" } }).seller, 0n, "a base this page doesn't know: the least assumed");
  // first-sale units pay the PRIMARY split's shares not at the seller
  assert.equal(M.saleSplit({ ...base, primary: 1n, resale: null }).primaryPart, 10n * E);
  assert.equal(M.saleSplit({ ...base, primary: 1n, resale: null, seller: CREATOR }).primaryPart, 0n);
});

// ---------------------------------------------------------------- Buy
test("Buy: a bid's most, partial fills in plain words, the bid held until the block ends", async () => {
  serve();
  const S = ready(buyPage({ flow: { ask: ASKED({ [`b:${BUYER}`]: "9000000000000000000" }) } }));
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Buy an NFT\. At the end of each block, each listed NFT sells once, at one price\. The highest bids win, and every winner pays the same: the highest bid that gets nothing, or the asking price if that is higher\./);
  assert.match(t, /Its rights: The creators keep the copyright\. Holders own their units, not the right to copy the work\./);
  assert.match(t, /No share of resales: when you sell it later, the price is yours\./);
  assert.match(t, /Buying Edition of 100, a work by @sample_maker · 0x9191…9191 Asking 2\.00 \$fake6529 each\. Listed by 0x7a3f…c91e\./);
  assert.match(t, /How many 4 left/);
  assert.match(t, /You may get fewer units than you asked for, never more, and pay at most 2\.00 \$fake6529 each\./);
  assert.match(t, /Bids are public before a block takes them/);
  assert.match(t, /Held from this wallet until the block ends 2\.00 \$fake6529 If it gets fewer What you don't pay comes back at the end of the block If it doesn't win All of it comes back/);
  assert.match(t, /Fee: about 0\.45 \$fake6529, at most 0\.90 \$fake6529\. Paid by this wallet, 0x5eed…a1b2 \(9\.00 \$fake6529 in it\)\./);
  assert.match(t, /Bids up to 2\.00 \$fake6529 for 1 unit of the edition of 100, a work by @sample_maker · 0x9191…9191, from 0x5eed…a1b2\./);
  Object.assign(S.mkf.form, { qty: "2", most: "2.5" });
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "ORDER_FILL", principal: null, signer: BUYER, body: M.fillBody({ order: ORDER, quantity: 2n, limit: 5n * E }), validForMs: I.VALID_MS });
  assert.equal(A.went, `/market/tx/${TX}`);
  assert.equal(M.fewerWords("2.00 $fake6529"), "You may get fewer units than you asked for, never more, and pay at most 2.00 $fake6529 each.");
});

test("Buy: a most below the asking price, a wallet short of the bid and the fee, and the listing's own wallet", async () => {
  serve();
  const S = ready(buyPage());
  S.mkf.form.most = "1.5";
  assert.match(words(S), /At least the asking price, 2\.00 \$fake6529\./);
  assert.ok(buttonOf(S, actions(), "Sign with MetaMask").hasAttribute("disabled"));
  // the bid and the fee both come from this wallet
  const poor = ready(buyPage({ flow: { ask: ASKED({ [`b:${BUYER}`]: "2100000000000000000" }) } }));
  view(poor);
  await settle();
  assert.match(words(poor), /This wallet holds 2\.10 \$fake6529, less than the bid and the fee\. Send it some \$fake6529 from another wallet\./);
  assert.ok(buttonOf(poor, actions(), "Sign with MetaMask").hasAttribute("disabled"));
  // the listing's own wallet can't buy it, and nothing is drafted for it
  serve();
  const own = ready(buyPage({ account: SELLER }));
  assert.match(words(own), /This wallet made the listing\. Switch in MetaMask to the wallet that buys\./);
  await settle();
  assert.equal(drafts().length, 0);
  // a listing for one wallet
  const priv = ready(buyPage({ listing: { taker: SELLER.replace("7a3f", "7a40") } }));
  assert.match(words(priv), /This listing is for 0x7a40…c91e only\. Switch in MetaMask to it\./);
  // ended, not started, another currency
  const W = WORK_READ();
  assert.equal(M.buyBlock(LISTING({ expiresMs: NOW }), W, CHAIN(), NOW), "This listing has ended.");
  assert.match(M.buyBlock(LISTING({ startMs: NOW + DAY }), W, CHAIN(), NOW), /^This listing starts /);
  assert.equal(M.buyBlock(LISTING({ payAsset: "0x" + "81".repeat(32) }), W, CHAIN(), NOW), "This listing is priced in a currency that is no longer in use.");
  assert.equal(M.buyBlock(LISTING(), W, CHAIN(), NOW), null);
});

// ---------------------------------------------------------------- your open orders and Cancel
test("Your open orders: each listing named from the chain, with Cancel, and an ended one's sentence", () => {
  const ended = LISTING({ order: ORDER2, classIndex: 1, serial: "7", quantity: "1", filled: "0", left: "1", unitPrice: (3n * E).toString(), endUnitPrice: (1n * E).toString(), priceNow: (3n * E).toString(), expiresMs: NOW - 1000 });
  const S = state({ path: "/market", mk: { orders: { [SELLER]: { orders: [LISTING({ taker: BUYER }), ended], more: false } } }, mkf: flowOf("/market") });
  const v = view(S);
  const t = textOf(v.main);
  assert.match(t, /^Your open orders\. Each listing stays until it sells, you cancel it, or it ends\. Cancelling costs only its fee\./);
  assert.match(t, /Wallet 0x7a3f…c91e/);
  assert.match(t, /Edition of 100, a work by @sample_maker · 0x9191…9191 2\.00 \$fake6529 each · 4 of 5 left · Ends /);
  assert.match(t, /Only 0x5eed…a1b2 can buy it\./);
  assert.match(t, /The original, #7, a work by @sample_maker · 0x9191…9191 Ended .* An expired listing unlocks when the chain clears it\. Cancel it to unlock it now\./);
  const cancels = all(v.main, "a").filter((a) => textOf(a) === "Cancel").map((a) => a.getAttribute("href"));
  assert.deepEqual(cancels, [M.cancelPath(ORDER), M.cancelPath(ORDER2)]);
  assert.equal(M.ENDED_WORDS, "An expired listing unlocks when the chain clears it. Cancel it to unlock it now.");
  // none, and not read yet
  assert.match(words(state({ path: "/market", mk: { orders: { [SELLER]: { orders: [] } } }, mkf: flowOf("/market") })), /No open orders\. An NFT you list shows here, with Cancel beside it\./);
  assert.match(words(state({ path: "/market", mkf: flowOf("/market") })), /Reading your orders…/);
  // the identity's other wallets are listed too
  const S2 = state({ path: "/market", mk: { id: { wallets: [SELLER, BUYER] } } });
  assert.deepEqual(M.walletsOf(S2), [SELLER, BUYER]);
});

test("Cancel: only the wallet that listed signs it, and the draft is that one listing", async () => {
  serve();
  const S = ready(cancelPage());
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Cancel a listing\. The NFT unlocks in your wallet once the cancel is in a block, usually within a minute\./);
  assert.match(t, /Cancelling Edition of 100, a work by @sample_maker · 0x9191…9191 2\.00 \$fake6529 each\. Ends /);
  assert.match(t, /Cancels this listing\. The 4 left unlock in 0x7a3f…c91e\./);
  assert.match(t, /ref ends 93939393 the listing of edition of 100, a work by @sample_maker · 0x9191…9191/);
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1).body, { orders: [{ form: 1, ref: ORDER, startMs: "0", expiresMs: "0" }] });
  assert.equal(A.went, `/market/tx/${TX}`);
  // another wallet: Sign off, and the page names the one that can
  const other = ready(cancelPage({ account: BUYER }));
  assert.match(words(other), /Only the wallet that made it, 0x7a3f…c91e, can cancel it\. Switch to it in MetaMask\./);
  assert.ok(buttonOf(other, actions(), "Sign with MetaMask").hasAttribute("disabled"));
  // an ended listing: its sentence, and the cancel that unlocks it now
  assert.match(words(ready(cancelPage({ listing: { expiresMs: NOW - 1000 } }))), /Ended .*\. An expired listing unlocks when the chain clears it\. Cancel it to unlock it now\./);
});

// ---------------------------------------------------------------- after signing
test("a listing's page: its ID and the page a buyer opens it on, then Your open orders", () => {
  tab.clear();
  const S = state({ path: `/market/tx/${TX}`, mk: { tx: { [TX]: { txId: TX, status: "final", height: 4710, block: ORDER2, result: { code: "0x0000" } } }, op: { [TX]: { type: "order_create", order: ORDER, maker: SELLER } } }, mkf: flowOf(`/market/tx/${TX}`) });
  const v = view(S);
  const t = textOf(v.main);
  assert.match(t, /^Listed\./);
  assert.match(t, /Listing 0x9393…9393 The page a buyer opens it on\./);
  const hrefs = all(v.main, "a").map((a) => a.getAttribute("href"));
  assert.ok(hrefs.includes(M.buyPath(ORDER)), "the listing's buy page");
  assert.ok(hrefs.includes(`/chain/tx/${TX}`), "the change's own page");
  assert.ok(hrefs.includes("/market"), "Your open orders");
  // waiting for a block, and in one
  for (const opType of [0x1420, 0x1421]) {
    S.mk.tx[TX].opType = opType;
    assert.match(words(S), /Check the transaction/);
    assert.doesNotMatch(words(S), /Change made|Listed\./);
  }
  S.mk.tx[TX] = { txId: TX, status: "pending" };
  assert.match(words(S), /^Your listing is on its way\. It's waiting for a block, which usually takes under a minute\./);
  S.mk.tx[TX] = { txId: TX, status: "failed", height: 10, result: { name: "UNIT_STATE", feePaid: "6800000000000000" } };
  assert.match(words(S), /^It wasn't listed\. That NFT can't be listed now: it is listed already, waiting to be claimed, or not in this wallet\. Only the fee was paid: 0\.0068 \$fake6529 from this wallet, in block 10\./);
});

test("a bid's page: what it got from the node's clearing step, or the 'since it last started' caveat", async () => {
  tab.clear();
  serve();
  const path = `/market/tx/${TX}`;
  const S = state({ path, mk: { tx: { [TX]: { txId: TX, status: "in_block", height: 4711, block: ORDER2, position: 1, result: { code: "0x0000" } } }, op: { [TX]: { type: "order_fill", order: ORDER, buyer: BUYER } } }, mkf: flowOf(path, { ask: ASKED({ [`fo:${TX}`]: { txId: TX, status: "in_block", height: 4711, block: ORDER2, position: 1, opType: 0x140e, result: { code: "0x0000" }, outcome: null } }) }) });
  assert.match(words(S), /^Your bid is on its way\. The block it went into decided the sale\. This validator keeps a bid's result only for blocks it ran since it last started, so it can't show this one\. Your current balance and NFTs do not prove the result of this bid\. It becomes final in about 10 minutes\./);
  S.mkf.ask = ASKED({ [`fo:${TX}`]: { txId: TX, status: "in_block", height: 4711, block: ORDER2, position: 1, opType: 0x140e, result: { code: "0x0000" }, outcome: { buyer: BUYER, bought: true, units: "3", price: (2n * E).toString(), back: (1n * E).toString() } } });
  assert.match(words(S), /^Your bid is on its way\. You bought 3 at 2\.00 \$fake6529 each\. They went to 0x5eed…a1b2 at settlement\. 1\.00 \$fake6529 you didn't pay came back\. It becomes final in about 10 minutes\./);
  S.mk.tx[TX].block = ORDER;
  assert.match(words(S), /No matching bid result/);
  assert.doesNotMatch(words(S), /You bought/);
  S.mk.tx[TX].block = ORDER2;
  S.mk.tx[TX].result = null;
  assert.match(words(S), /Result unavailable/);
  S.mk.tx[TX].result = { code: "0x0000" };
  S.mk.tx[TX].status = "final";
  S.mkf.ask = ASKED({ [`fo:${TX}`]: { txId: TX, status: "final", height: 4711, block: ORDER2, position: 1, opType: 0x140e, result: { code: "0x0000" }, outcome: { buyer: BUYER, bought: false, units: "0", price: "0", back: (4n * E).toString() } } });
  assert.match(words(S), /^Your bid went in\. It didn't buy anything\. All of it came back to 0x5eed…a1b2\./);
  assert.equal(M.outcomeWords({ bought: true, units: "1", price: (2n * E).toString(), back: "0" }, "$fake6529", BUYER), "You bought it for 2.00 $fake6529. It went to 0x5eed…a1b2 at settlement.");
  assert.equal(M.outcomeWords(null, "$fake6529", BUYER), null);
  // the page asks the node's fills read for it
  S.mkf.ask = {};
  reply[`/api/v1/chain/id/fills/${TX}`] = () => [200, { read: {}, data: { txId: TX, status: "final", height: 4711, block: ORDER2, position: 1, opType: 0x140e, result: { code: "0x0000" }, outcome: null } }];
  view(S);
  await settle();
  assert.ok(sent.some(([p]) => p === `/api/v1/chain/id/fills/${TX}`));
  assert.match(words(S), /since it last started/);
});

// ---------------------------------------------------------------- refusals
test("the chain's refusals in words, a value not open yet by its field, never a code", () => {
  const no = (message, code = "refused") => ({ status: 409, data: { error: { code, message } } });
  const field = (f, i = 0) => (f << 16) | i;
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(1)}`), "ORDER_CREATE"), "Offers to buy come with a later chain update. Nothing was changed.");
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(12)}`), "ORDER_CREATE"), "Marketplace fees come with a later chain update. Nothing was changed.");
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(14)}`), "ORDER_CREATE"), "A least-to-keep price comes with offers. Nothing was changed.");
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(1, 2)}`), "ORDER_CANCEL"), "Orders signed off the chain are not used here. Nothing was changed.");
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(3)}`), "ORDER_FILL"), "Selling into an offer comes with offers. Nothing was changed.");
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(5)}`), "ORDER_FILL"), "Marketplace fees come with a later chain update. Nothing was changed.");
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(7)}`), "ORDER_FILL"), "Orders signed off the chain are not used here. Nothing was changed.");
  assert.equal(M.marketRefusal(no(`0x010A BAD_ENUM, detail ${field(2)}`), "ORDER_FILL"), "The chain doesn't take that yet. Nothing was changed.");
  assert.equal(M.marketRefusal(no("0x3449 FILL_HELD, detail 0"), "ORDER_FILL"), "This wallet already has a bid on that NFT in this block. Wait until the block ends. Nothing was changed.");
  assert.equal(M.marketRefusal(no("0x34FF SOMETHING_NEW, detail 9"), "ORDER_FILL"), "The chain refused it. Nothing was changed.");
  assert.equal(M.marketRefusal(no("", "not_admitted"), "ORDER_FILL"), "The chain's rules don't run the market yet, so nothing was changed.");
  assert.equal(M.marketRefusal({ status: 404 }, "ORDER_FILL"), "This validator doesn't run the market. Nothing was changed.");
  assert.equal(M.marketRefusal({ status: 504 }, "ORDER_FILL"), "This validator didn't answer in time. Nothing was changed. Try again in a minute.");
  assert.equal(M.marketRefusal({}, "ORDER_FILL"), "This validator couldn't prepare it. Nothing was changed. Try again in a moment.");
  assert.equal(M.marketResult("FILL_LIMIT"), "Your most is below the listing's price.");
  assert.equal(M.marketResult("SOMETHING_NEW"), "The chain refused it.");
  // every word the market says of a refusal is a sentence, never a code's name or number
  const phrases = [...Object.values(M.MARKET_WORDS), ...Object.values(M.OPEN_REASONS).flatMap((x) => Object.values(x)), M.NOT_YET, M.ENDED_WORDS, M.KEPT_WORDS];
  for (const w of phrases) {
    assert.doesNotMatch(w, /\b[A-Z]{2,}_[A-Z_]+\b|0x[0-9a-fA-F]{4}\b|\bfield\b/, w);
    assert.match(w, /^[A-Z].*\.$/, w);
  }
});

// ---------------------------------------------------------------- the records
test("the records say what and how much, from the operation the node decodes", () => {
  const ctx = { unit: "$fake6529", mine: () => false, name: () => null };
  const said = (t) => R.sentence(R.txRecord(t, ctx), ctx);
  const tx = (kind, op, o = {}) => ({ id: TX, kind, from: SELLER, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 4710, root: "0x" + "ab".repeat(32), position: 0, of: 1, time: NOW / 1000 }, result: { ok: true, code: "0x0000", detail: 0 }, fee: "6800000000000000", op, ...o });
  const create = { type: "order_create", order: ORDER, maker: SELLER, work: WORK, class_index: 2, serial: "0", quantity: "3", unit_price: (2n * E).toString(), end_unit_price: (2n * E).toString() };
  assert.equal(said(tx("0x140c", create)), "0x7a3f…c91e listed 3 units of work 0x9191…9191 for sale at 2.00 $fake6529 each.");
  assert.equal(said(tx("0x140c", { ...create, serial: "7", quantity: "1", unit_price: (3n * E).toString(), end_unit_price: (1n * E).toString() })), "0x7a3f…c91e listed unit #7 of work 0x9191…9191 for sale at 3.00 $fake6529, falling to 1.00 $fake6529.");
  assert.equal(said(tx("0x140d", { type: "order_cancel", orders: [{ form: "stored", order: ORDER }, { form: "stored", order: ORDER2 }] })), "0x7a3f…c91e cancelled 2 listings.");
  assert.equal(said(tx("0x140d", { type: "order_cancel", orders: [{ form: "stored", order: ORDER }] })), "0x7a3f…c91e cancelled a listing.");
  assert.equal(said(tx("0x140e", { type: "order_fill", order: ORDER, buyer: SELLER, quantity: "4", serial: "0", limit: (9n * E).toString() })), "0x7a3f…c91e bid up to 9.00 $fake6529 for 4 units of a listing. Its block's end decided whether it bought.");
  assert.equal(said(tx("0x140e", { type: "order_fill", order: ORDER, buyer: SELLER, quantity: "1", serial: "0", limit: (3n * E).toString() }, { state: "failed", result: { ok: false } })), "0x7a3f…c91e tried to bid up to 3.00 $fake6529 for a listed NFT.");
  // a row without its operation (a block's list): the type's own words
  assert.equal(said(tx("0x140c", undefined)), "0x7a3f…c91e listed an NFT for sale.");
  assert.equal(said(tx("0x140e", undefined, { state: "waiting_for_block", block: null, result: null })), "0x7a3f…c91e asked to bid on a listed NFT.");
  for (const k of ["0x140c", "0x140d", "0x140e"]) assert.doesNotMatch(said(tx(k, undefined)), /0x14|ORDER|order_/i, k);
});

// ---------------------------------------------------------------- the Transactions page's hooks
test("the Transactions page's hooks: the three screens by their operations, nothing read or waiting, and the records' own words", () => {
  const SCHEMA = readFileSync(new URL("../../chain-tx/src/schema.rs", import.meta.url), "utf8");
  const S = { mkf: { wallet: "here", account: SELLER, phase: "review", msg: "a note", req: 3, form: { work: WORK, cls: 1, serial: "0" }, ask: { k: 1 }, path: "/market/sell", draft: { txId: TX }, pre: {}, signing: {} } };
  const g = M.txEntries(S, {});
  assert.equal(g.key, "market");
  assert.equal(g.label, "Market and pools");
  assert.deepEqual(g.entries.map((e) => e.op), ["ORDER_CREATE", "ORDER_FILL", "ORDER_CANCEL"]);
  for (const e of g.entries) {
    assert.ok(PAGES.has(e.route), `${e.route} is served`);
    assert.ok(M.hasScreen(e.route), `${e.route} has its screen here`);
    assert.ok(SCHEMA.includes(`"${e.op}"`), `${e.op} is a schema.rs name`);
    assert.equal(e.start, M.resetMarketFlow);
    assert.match(e.line, /^[A-Z].*\.$/);
  }
  // opened from Transactions: the form empty, the connected wallet kept, an answer on its way dropped
  g.entries[0].start(S);
  const F = S.mkf;
  assert.deepEqual([F.wallet, F.account, F.phase, F.msg, F.form, F.draft, F.pre, F.signing, F.path, F.req], ["here", SELLER, "idle", null, {}, null, null, null, null, 4]);
  // no identity needed: the same three for none, not known yet, and one
  for (const identity of [null, undefined, MAKER_P]) {
    assert.deepEqual(M.txEntries(S, { identity }).entries.map((e) => e.route), g.entries.map((e) => e.route), String(identity));
  }
  // nothing to read and nothing waits: ORDER_END releases an ended listing by itself
  assert.deepEqual(M.txReads(S), []);
  assert.deepEqual(M.txWaiting(S, {}), []);

  // the records: what records.js says for each code is the market's own words, done and asked, with and without the unit and the work read
  assert.deepEqual(Object.keys(M.txRecords).sort(), ["0x140c", "0x140d", "0x140e", "0x1420", "0x1421"]);
  const said = (parts) => parts.map((x) => (typeof x === "string" ? x.replace(/\{(its|it was|it)\}/g, "$1") : x));
  const tx = (kind, op, o = {}) => ({ id: TX, kind, from: SELLER, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 4710, root: "0x" + "ab".repeat(32), position: 0, of: 1, time: NOW / 1000 }, result: { ok: true, code: "0x0000", detail: 0 }, fee: "6800000000000000", op, ...o });
  const create = { type: "order_create", order: ORDER, maker: SELLER, work: WORK, class_index: 2, serial: "0", quantity: "3", unit_price: (2n * E).toString(), end_unit_price: (2n * E).toString() };
  const bid = (quantity) => ({ type: "order_fill", order: ORDER, buyer: SELLER, quantity, serial: "0", limit: (9n * E).toString() });
  const cases = [
    tx("0x140c", create),
    tx("0x140c", { ...create, serial: "7", quantity: "1", unit_price: (3n * E).toString(), end_unit_price: (1n * E).toString() }),
    tx("0x140c", undefined),
    tx("0x140d", { type: "order_cancel", orders: [{ form: "stored", order: ORDER }] }),
    tx("0x140d", { type: "order_cancel", orders: [{ form: "stored", order: ORDER }, { form: "stored", order: ORDER2 }] }),
    tx("0x140d", undefined),
    tx("0x140e", bid("1")),
    tx("0x140e", bid("4")),
    tx("0x140e", undefined),
    tx("0x140e", bid("4"), { fill: { outcome: { buyer: BUYER, bought: true, units: "3", price: (2n * E).toString(), back: (3n * E).toString() } } }),
    tx("0x140e", bid("4"), { fill: { outcome: { buyer: BUYER, bought: false } } }),
    tx("0x140e", bid("4"), { fill: { outcome: null } }),
  ];
  const works = (id) => (id === WORK ? { creator: CREATOR } : null);
  for (const ctx of [{}, { unit: "$fake6529" }, { work: works }, { unit: "$fake6529", work: works }]) {
    for (const t of cases) {
      const what = `${t.kind} ${JSON.stringify(t.op || null).slice(0, 60)} ${JSON.stringify(Object.keys(ctx))}`;
      assert.deepEqual(R.txRecord(t, ctx).words.slice(2, -1), said(M.txRecords[t.kind].did(t, ctx)), `${what}: done`);
      const asked = { ...t, state: "waiting_for_block", block: null, result: null };
      assert.deepEqual(R.txRecord(asked, ctx).words.slice(3, -1), said(M.txRecords[t.kind].ask(asked, ctx)), `${what}: asked`);
    }
  }
});

// ---------------------------------------------------------------- words
test("the market's words: what it is, plain, with none of the banned words, codes or spec terms", () => {
  assert.equal(M.expiresFor(NOW + 59999, 30), NOW - (NOW % 60000) + 30 * DAY, "to the minute");
  assert.equal(M.expiresFor(NOW, 365), NOW - (NOW % 60000) + 365 * DAY - 3600000, "the longest keeps an hour back");
  assert.equal(M.MAX_ORDER_MS, 365 * DAY);
  assert.deepEqual(M.ENDS, [1, 7, 30, 90, 365]);
  assert.equal(M.priceText((2n * E).toString()), "2.00");
  assert.equal(M.priceText((2n * E + 5n * 10n ** 15n).toString()), "2.005");
  assert.equal(M.itemWords({ workId: WORK, classIndex: 2, serial: "0" }), "Kind 2, a work · 0x9191…9191");
  assert.equal(M.unitsOf(3n, "Edition of 100, a work · 0x9191…9191"), "3 units of the edition of 100, a work · 0x9191…9191");
  assert.equal(M.resaleWords(RESALE), "7.5% of the price");
  assert.equal(M.resaleWords({ base: "GAIN", rateBps: 1000, priceRateBps: 50 }), "10% of the gain and 0.5% of the price");
  const pages = [
    sellPage(), buyPage(), cancelPage(),
    state({ path: "/market", mk: { orders: { [SELLER]: { orders: [LISTING()] } } }, mkf: flowOf("/market") }),
    state({ path: `/market/tx/${TX}`, mk: { tx: { [TX]: { txId: TX, status: "final", height: 4710, block: ORDER2, result: { code: "0x0000" } } }, op: { [TX]: { type: "order_create", order: ORDER } } }, mkf: flowOf(`/market/tx/${TX}`) }),
  ];
  pages[0].mkf.form.price = "3";
  for (const S of pages) {
    const t = words(S);
    assert.doesNotMatch(t, /\b(seamless(ly)?|effortless(ly)?|robust|leverage|empower|elevate|journey|dive in|simply|just|easily|delve|coming soon|profile|principal|nonce)\b|!/i, `${S.path}: ${t}`);
    assert.doesNotMatch(t, /ORDER_|0x140[cde]|SELF_FILL|BAD_ENUM|order_create/i, `${S.path}: no op codes`);
    assert.equal(all(view(S).main, "[style]").length, 0, "no style attribute (the Content Security Policy)");
  }
  // comments aside, the module names no other site and reads no other host
  assert.doesNotMatch(SRC.replace(/\/\/.*$/gm, ""), /6529\.io|https?:\/\//);
});

// ---------------------------------------------------------------- the judge's first round
test("Buy a numbered NFT: its rights, its resale rate and who the resale split pays, before the bid", () => {
  const S = ready(buyPage({ listing: { classIndex: 1, serial: "7", quantity: "1", filled: "0", left: "1", unitPrice: (3n * E).toString(), endUnitPrice: (3n * E).toString(), priceNow: (3n * E).toString() } }));
  const t = words(S);
  assert.match(t, /Buying The original, #7, a work by @sample_maker · 0x9191…9191 Asking 3\.00 \$fake6529\. Listed by 0x7a3f…c91e\./);
  assert.match(t, /Its rights: The creators keep the copyright\. Holders own their units, not the right to copy the work\./);
  assert.match(t, /When you sell it later, 7\.5% of the price goes to the work's resale split, which pays 0x3c9e…71d4 70%, 0x7a3f…c91e 30%\./);
  assert.doesNotMatch(t, /If it gets fewer/, "one NFT: nothing partial");
  assert.equal(M.payees([]), "no one");
  // a node that gives no rights didn't say: never "not stated"
  const older = ready(buyPage({ listing: { classIndex: 1, serial: "7", quantity: "1", filled: "0", left: "1" } }));
  older.mk.work[WORK] = { ...WORK_READ(), rights: undefined };
  assert.match(words(older), /Its rights: this validator didn't say\./);
});

test("Sell's least is a floor when some units held are first-sale ones", async () => {
  serve();
  const path = M.sellPath(WORK, 2, 0);
  const held = { holdings: [{ workId: WORK, classIndex: 2, numbered: false, quantity: "5", locked: "0", granted: "0", primaryQty: "2" }] };
  const S = ready(state({ path, mkf: flowOf(path, { wallet: wallet(SELLER), account: SELLER, ask: ASKED({ [`h:${SELLER}`]: held }) }) }));
  Object.assign(S.mkf.form, { qty: "3", price: "2" });
  const t = words(S);
  // three of five, two of them first-sale: the chain may count both in this sale
  assert.match(t, /If it sells at your price 6\.00 \$fake6529 First sale share 4\.00 \$fake6529, to the work's first-sale split You get at least 2\.00 \$fake6529/);
});

test("the node's own drafts (market-drafts.json, written by chain-api) pass the page's check, from the page's own bodies", () => {
  const REAL = JSON.parse(readFileSync(new URL("./market-drafts.json", import.meta.url), "utf8"));
  assert.deepEqual(REAL.drafts.map((d) => d.request.opType), ["ORDER_CREATE", "ORDER_CREATE", "ORDER_FILL", "ORDER_CANCEL"]);
  const [c1, c2, f1, x1] = REAL.drafts.map((d) => d.request.body);
  const x32 = (b) => "0x" + b.repeat(32);
  // the very bodies market.js builds for the same choices
  assert.deepEqual(M.createBody({ work: x32("c3"), cls: 2, serial: "7", quantity: 1n, price: 3n * E, end: 3n * E, payAsset: c1.payAsset, expiresMs: c1.expiresMs, taker: null, bind: x32("b1") }), c1);
  const taker = "0x" + c2.taker.slice(26);
  assert.deepEqual(M.createBody({ work: x32("c3"), cls: 1, serial: "0", quantity: 3n, price: 2n * E, end: 1n * E, payAsset: c2.payAsset, expiresMs: c2.expiresMs, taker, bind: x32("b2") }), c2);
  assert.deepEqual(M.fillBody({ order: x32("93"), quantity: 2n, limit: 5n * E }), f1);
  assert.deepEqual(M.cancelBody([x32("96"), x32("93")]), x1);
  for (const { request, draft } of REAL.drafts) {
    assert.equal(request.principal, null, "a wallet's own change");
    assert.equal(request.validForMs, I.VALID_MS);
    assert.ok(draft.fee && /^\d+$/.test(String(draft.fee.maxFee)), `${request.opType}: a fee limit`);
    const o = { op: request.opType, body: request.body, signer: request.signer, networkId: REAL.networkId, txId: draft.txId, maxFee: String(draft.fee.maxFee), shown: String(draft.fee.maxFee), now: REAL.now };
    assert.deepEqual(M.checkMarketDraft(draft.typedData, o), [], request.opType);
    // and the check still catches a change to it
    const bad = JSON.parse(JSON.stringify(draft.typedData));
    bad.message.header.tipPerRU = "1";
    assert.ok(M.checkMarketDraft(bad, o).length > 0, `${request.opType}: a tip caught`);
  }
});

// The explorer's transaction page for a bid, its reads answered as app.js
// asks them: the node's tx, then its fills read.
const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const STORY = FAKE.stories.awards;
function explorerBid(fill, tx = null) {
  const done = JSON.parse(JSON.stringify(STORY.explorer.tx.done));
  const t = tx || { ...done, computation: 209010, id: TX, kind: "0x140e", from: BUYER, to: null, amount: null, asset: null, own: null,
    result: { ok: true, code: "0x0000", detail: 0, words: "The bid went in. Its block's end decided what it bought." },
    op: { type: "order_fill", order: ORDER, buyer: BUYER, quantity: "4", serial: "0", limit: (9n * E).toString() } };
  const S = { path: `/chain/tx/${TX}`, search: "", chain: STORY.chain, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    const p = new URL(url, "http://x").pathname;
    asked.push(p);
    if (p === `/api/v1/chain/tx/${TX}`) return ok(JSON.parse(JSON.stringify(t)));
    if (p === `/api/v1/chain/id/fills/${TX}` || p === `/api/v1/chain/id/tx/${TX}`) {
      if (fill === undefined) return bad({ status: 404 });
      const o = fill.outcome;
      const data = tx ? fill : marketProof(t, o && saleProof(Number(o.units), o.price, o.back));
      return ok({ read: {}, data });
    }
    if (p === "/api/v1/chain") return ok(STORY.chain);
    if (p === "/api/v1/awards") return ok(STORY.awards);
    if (p === "/api/v1/chain/me") return ok(STORY.me);
    bad({ status: 404 });
  };
  EX.explorerReads(S, get);
  EX.explorerReads(S, get);
  return { v: EX.explorerPage(S, FX.actions()), asked, t };
}

test("a bid's record and the explorer say what the bid did, never that it simply went through", () => {
  const unit = STORY.chain.currency.symbol;
  const bought = { txId: TX, status: "final", outcome: { buyer: BUYER, bought: true, units: "3", price: (2n * E).toString(), back: (3n * E).toString() } };
  let { v, asked, t } = explorerBid(bought);
  assert.ok(asked.includes(`/api/v1/chain/id/fills/${TX}`), "the page asks the node's fills read");
  let text = textOf(v.main);
  assert.match(text, new RegExp(`0x5eed…a1b2 bid up to 9\\.00 \\${unit} for 4 units of a listing and bought 3 at 2\\.00 \\${unit} each\\.`));
  assert.match(text, new RegExp(`Outcome Bought 3 at 2\\.00 \\${unit} each\\. The other 3\\.00 \\${unit} of its most came back\\.`));
  assert.match(text, /Result Done The bid went in\. Its block's end decided what it bought\./);
  assert.doesNotMatch(text, /It went through/);
  // bought nothing: it says so, and that all of it came back
  ({ v } = explorerBid({ txId: TX, status: "final", outcome: { buyer: BUYER, bought: false, units: "0", price: "0", back: (9n * E).toString() } }));
  text = textOf(v.main);
  assert.match(text, /for 4 units of a listing and bought nothing; all of it came back\./);
  assert.match(text, /Outcome Bought nothing\. All of it came back\./);
  // outside the node's window: settled, and why it can't say more
  ({ v } = explorerBid({ txId: TX, status: "final", outcome: null }));
  assert.match(textOf(v.main), /Outcome Decided in block [\d,]+\. This validator keeps bid results only for blocks it ran since it last started\./);
  // a node without the read: the record doesn't claim a sale
  ({ v } = explorerBid(undefined));
  text = textOf(v.main);
  assert.match(text, /for 4 units of a listing\. Its block's end decided whether it bought\./);
  assert.doesNotMatch(text, /Outcome/);
  // the words alone
  const C = { unit: "$fake6529" };
  assert.equal(R.fillOutcomeWords({ ...t, fill: bought }, C), "Bought 3 at 2.00 $fake6529 each. The other 3.00 $fake6529 of its most came back.");
  assert.equal(R.fillOutcomeWords({ ...t, fill: { outcome: { buyer: BUYER, bought: true, units: "1", price: (3n * E).toString(), back: "0" } } }, C), "Bought 1 at 3.00 $fake6529 each.");
  assert.equal(R.fillOutcomeWords({ ...t, kind: "0x140c", fill: bought }, C), null, "only a bid");
  assert.equal(R.fillOutcomeWords({ ...t, fill: undefined }, C), null, "not read yet");
  assert.equal(R.fillOutcomeWords({ ...t, block: null, fill: bought }, C), null, "not in a block");
});

function marketProof(t, outcome) {
  const block = t.block;
  const opType = Number(t.kind);
  const signer = { keyType: 1, address: t.from };
  const row = { id: t.id, state: t.state, opType, opVersion: 1, principal: null, signer, from: t.from,
    fee: t.fee, block, result: t.result, op: opType === 0x1420
      ? { maker: "0x" + "0".repeat(24) + t.from.slice(2), counter: "4" }
      : { mode: "1", maxTotal: "9", fills: [{ orderRef: ORDER, quantity: "1", limit: "9" }] } };
  return { txId: t.id, final: t.state === "final", status: t.state, height: block.height, position: block.position,
    block: block.root, opType, result: { code: "0x0000", feePaid: t.fee, ruUsed: t.computation }, row, outcome };
}

function saleProof(n, price, back) {
  return { buyer: BUYER, order: ORDER, item: ORDER2, bought: n > 0, units: String(n), price: String(price),
    back: String(back), paid: String(BigInt(n) * BigInt(price)), from: n ? [{ seller: SELLER, order: ORDER2, units: String(n) }] : [] };
}

test("a one-bid settlement shows the buyer, actual seller and returned bid only on its own block", async () => {
  const { objectId } = await import("../assets/ids.js");
  const tx = { ...explorerBid(undefined).t, kind: "0x1421", op: null,
    result: { ok: true, code: "0x0000", words: null } };
  const receipt = marketProof(tx, saleProof(1, 7n, 2n));
  receipt.fillId = objectId(tx.id, 0, 0x1421);
  const render = (f, t = tx) => textOf(explorerBid(f, t).v.main);
  const won = render(receipt);
  assert.match(won, /Fee/);
  assert.match(render(receipt, { ...tx, result: null }), /No sale or release is confirmed/);
  assert.doesNotMatch(render(receipt, { ...tx, result: null }), /Units bought/);
  assert.match(won, /Final\. Units went to the buyer at settlement\./);
  for (const word of [BUYER, SELLER, ORDER2, "0.000000000000000007", "0.000000000000000002", "fee is separate", "not the seller's net payment"]) {
    assert.ok(won.includes(word), word);
  }
  assert.match(render({ ...receipt, outcome: saleProof(0, 0n, 9n) }), /No units changed hands/);
  for (const f of [undefined, { ...receipt, block: ORDER2 }, { ...receipt, status: "in_block" },
    { ...receipt, fillId: objectId(tx.id, 1, 0x1421) }, { ...receipt, txId: ORDER },
    { ...receipt, outcome: null }, { ...receipt, outcome: { ...receipt.outcome, buyer: SELLER } },
    { ...receipt, outcome: { ...receipt.outcome, paid: "5" } }, { ...receipt, outcome: { ...receipt.outcome, from: [] } },
    { ...receipt, row: { ...receipt.row, signer: { address: BUYER, keyType: 3 } } },
    { ...receipt, row: { ...receipt.row, principal: ORDER } },
    { ...receipt, row: { ...receipt.row, op: { ...receipt.row.op, fills: [...receipt.row.op.fills, ...receipt.row.op.fills] } } },
    { ...receipt, row: { ...receipt.row, opVersion: 2 } }, { ...receipt, row: null }]) {
    assert.match(render(f), /No matching sale result/);
    assert.doesNotMatch(render(f), /Units went|Bid returned|Units bought/);
  }
  const pending = { ...tx, state: "in_block", block: { ...tx.block, final: false } };
  assert.match(render({ ...marketProof(pending, receipt.outcome), fillId: receipt.fillId }, pending), /In this block\. It can still change/);
  for (const state of ["waiting_for_block", "replaced", "expired", "failed"]) {
    const t = { ...tx, state, result: state === "failed" ? { ok: false, code: "0x1001" } : null };
    assert.doesNotMatch(render(receipt, t), /Units went|Bid returned/);
    assert.match(render(receipt, t), /No sale or release is confirmed/);
  }
});

test("the seller's counter change does not report unlocked items or returned bids", () => {
  const tx = { ...explorerBid(undefined).t, kind: "0x1420", from: SELLER, op: null,
    result: { ok: true, code: "0x0000", words: null } };
  const f = marketProof(tx, null);
  const render = (proof, t = tx) => textOf(explorerBid(proof, t).v.main);
  assert.match(render(f), /order counter changed from 4 to 5/);
  assert.match(render(f), /does not unlock items/);
  assert.doesNotMatch(render({ ...f, row: { ...f.row, from: BUYER } }), /counter changed/);
  assert.match(render(undefined), /No release confirmed/);
  assert.match(render(undefined, { ...tx, kind: "0x140d", op: { type: "order_cancel", orders: [] } }), /Check the bid's own record/);
});

async function multiReceipt(n) {
  const { objectId } = await import("../assets/ids.js");
  const tx = { ...explorerBid(undefined).t, kind: "0x1421", from: WORK, op: null, result: { ok: true, code: "0x0000" } };
  const f = marketProof(tx, null);
  f.result.ruUsed = 209010;
  f.row.principal = WORK;
  f.row.signer.address = BUYER;
  const fills = Array.from({ length: n }, (_, i) => ({
    orderRef: "0x" + (i + 1).toString(16).padStart(64, "1"), quantity: "1", limit: "9" }));
  f.row.op = { mode: "2", maxTotal: String(n * 9), fills };
  f.fillOutcomes = fills.map(({ orderRef }, i) => ({
    index: i, fillId: objectId(TX, i, 0x1421), outcome: { ...saleProof(1, 7, 2), order: orderRef } }));
  return { tx, f, render: () => textOf(explorerBid(f, tx).v.main) };
}

test("sixteen stored bids use their signed positions and one parent work charge", async () => {
  const { f, render } = await multiReceipt(16);
  f.fillOutcomes[0].outcome = null;
  f.fillOutcomes[3].outcome = { ...saleProof(0, 0, 9), order: f.row.op.fills[3].orderRef };
  f.row.op.maxTotal = "135";
  const text = render();
  assert.ok(text.includes(BUYER) && text.includes("Bid 16 of 16"));
  assert.match(text, /No clearing record/);
  assert.match(text, /No units changed hands/);
  assert.equal(text.split("Units went to the buyer").length - 1, 14);
  assert.equal(text.split("Bid returned").length - 1, 15);
  assert.equal(text.split("Work and fees cover").length - 1, 1);
  for (const bid of f.row.op.fills) assert.ok(text.includes(bid.orderRef));
});

test("mismatched batch children, signer, cap, fee and parent never show a purchase", async () => {
  for (const change of [
    f => { f.fillOutcomes.reverse(); }, f => { f.fillOutcomes[1].fillId = f.fillOutcomes[0].fillId; },
    f => { f.row.op.maxTotal = "17"; }, f => { f.result.ruUsed++; }, f => { f.result.feePaid = "2"; },
    f => { f.row.signer.address = SELLER; }, f => { f.row.principal = ORDER; },
    f => { f.row.signer.keyType = 2; }, f => { f.row.op.fills[1] = f.row.op.fills[0]; },
    f => { f.fillOutcomes[0].outcome.from = []; }, f => { f.block = ORDER; },
    f => { f.fillOutcomes.pop(); }, f => { f.outcome = f.fillOutcomes[1].outcome; },
  ]) {
    const { f, render } = await multiReceipt(2);
    change(f);
    assert.doesNotMatch(render(), /Units went|Bid returned|Units bought/);
  }
  assert.doesNotMatch((await multiReceipt(17)).render(), /Units went|Bid returned/);
  const { f, render } = await multiReceipt(2);
  f.row.op.mode = "1";
  assert.match(render(), /All or nothing/);
});

test("a bound maker's counter and a later third-party release remain distinct", () => {
  const t = { ...explorerBid(undefined).t, kind: "0x1420", from: WORK, op: null };
  const f = marketProof(t, null);
  f.row.principal = WORK;
  f.row.signer.address = BUYER;
  f.row.op.maker = "0x" + "0".repeat(24) + SELLER.slice(2);
  const text = textOf(explorerBid(f, t).v.main);
  assert.ok(text.includes(SELLER) && text.includes("does not unlock"));
  t.from = BUYER;
  t.kind = "0x140d";
  t.op = { type: "order_cancel", orders: [ORDER, ORDER2].map(order => ({ form: "stored", order })) };
  const cleared = textOf(explorerBid(undefined, t).v.main);
  assert.ok(cleared.includes(ORDER) && cleared.includes(ORDER2));
  assert.match(cleared, /signer may not be the seller/);
  assert.doesNotMatch(cleared, /Bid returned/);
});
