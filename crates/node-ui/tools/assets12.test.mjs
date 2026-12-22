// Assets (rule version 12, assets/assets.js): an asset an identity creates
// on the 6529 chain, and its four screens: create, issue more, burn, send.
// Each checks its input, has the node draft it, checks the draft against
// what was asked before any wallet sees it, and shows the fee and its
// payer first. After the press, the transaction's page names the asset and
// links it (explorer.js, records.js), and a created asset is never written
// as the chain's currency.
//
//   node --test crates/node-ui/tools/assets12.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const L = await import("../assets/lib.js");
const C = await import("../assets/chain.js");
const X = await import("../assets/assets.js");
const T = await import("../assets/transactions.js");
const R = await import("../assets/records.js");
const EX = await import("../assets/explorer.js");
const AW = await import("../assets/awards.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const APP = src("../assets/app.js");
const ASSETS_RS = src("../src/assets.rs");
const ROUTES_RS = src("../src/routes.rs");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));
const SCHEMA = src("../../chain-tx/src/schema.rs");
// chain-api's real drafts of these screens' operations (api_mode tests.rs
// the_asset_screens_drafts_are_the_nodes writes it)
const REAL = JSON.parse(src("./asset-drafts.json"));
const FAKECHAIN = JSON.parse(src("./fakechain.json"));
const STORY = FAKECHAIN.stories.awards;

// Each round lets a 0 ms timer fire (the screens' pre-draft waits on one)
// and the promises after it settle, however loaded the machine.
const settle = async () => { for (let i = 0; i < 10; i++) { await new Promise((r) => setTimeout(r, 1)); await new Promise((r) => setImmediate(r)); } };
const E = 10n ** 18n;
const Z = "0x" + "0".repeat(64);
const NET = "0x" + "4e".repeat(32);
const NOW = 1_800_000_000_000;
const ME = "0x7a3f00000000000000000000000000000000c91e";
const TO = "0x91c2000000000000000000000000000000004b2e";
const P = "0x" + "1d".repeat(32);
const OTHER_ID = "0x" + "2e".repeat(32);
const MEME = "0x" + "a7".repeat(32);
const SHARE = "0x" + "b8".repeat(32);
const FAKE = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: FAKE, decimals: 18, test: true } };
const OPS12 = { ruleVersion: 12, currencyAsset: FAKE, assetCreateFee: (10n * E).toString(), ops: [{ name: "BALANCE_TRANSFER" }, { name: "ASSET_CREATE" }, { name: "ASSET_MINT" }, { name: "ASSET_BURN" }] };
// The asset read (GET /v1/assets/{id}): a capped created asset of 18
// places, controlled by identity P.
const asset = (o = {}) => ({ assetId: MEME, kind: 2, kindName: "created", symbol: "MEME", decimals: 18, cap: (1000n * E).toString(), issued: (100n * E).toString(), burned: (5n * E).toString(), supply: (95n * E).toString(), controller: P, creator: P, createdMs: NOW - 86400000, metadataCid: null, number: 2, testAsset: false, ...o });
const held = () => [
  { assetId: FAKE, amount: (70n * E).toString(), kind: 1, kindName: "currency", symbol: "$fake6529", decimals: 18 },
  { assetId: MEME, amount: (95n * E).toString(), kind: 2, kindName: "created", symbol: "MEME", decimals: 18 },
  { assetId: SHARE, amount: "5000", kind: 4, kindName: "share", symbol: "LP", decimals: 18 },
];

// ---------------------------------------------------------------- the node's draft, as POST /v1/draft builds it
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v) {
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  if (type === "string") return String(v ?? "");
  if (type === "bytes32" && (v === null || v === undefined)) return Z;
  if (type === "bytes" && (v === null || v === undefined)) return "0x";
  return String(v ?? "").toLowerCase();
}
function draftOf(req, change = (x) => x, now = NOW) {
  const spec = X.OPS[req.opType];
  const header = { ruleVersion: 12, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(now - 60000), expiresAt: String(now + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "120000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n])]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", fee: { maxWork: "120000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 412 }, feePayer: { kind: "wallet", account: req.signer }, readAt: 57850 };
}
const checkOf = (req, d) => X.checkAssetDraft(d.typedData, { op: req.opType, body: req.body, principal: req.principal, signer: req.signer, networkId: NET, txId: d.txId, maxFee: d.fee.maxFee, now: NOW });

// ---------------------------------------------------------------- the page, as the tests drive it
function wallet(account, sign = () => "0x" + "11".repeat(32) + "22".repeat(32) + "1b") {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return sign(params); } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
// The page with the wallet connected and its reads in hand.
function state(path, o = {}) {
  const ask = known({ ops: OPS12, [`i:${ME}`]: P, [`h:${ME}`]: held(), [`a:${MEME}`]: asset(), [`b:${ME}`]: (100n * E).toString(), [`s:${TO}`]: { signed: true, last_sent: 1 },
    [`o:${ME}:${MEME}`]: (95n * E).toString(), [`n:${P}`]: "sample_issuer", ...(o.ask || {}) });
  return { astPreMs: 0, path, session: { admin: true, mode: "node", network: "devnet" }, chain: "chain" in o ? o.chain : CHAIN, chainMe: o.chainMe, now: () => NOW / 1000,
    ast: { wallet: "wallet" in o ? o.wallet : wallet(ME), account: ME, phase: "idle", msg: null, req: 0, form: o.form || {}, ask, pre: null, at: path } };
}
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(t) { A.flashed = t; } }; return A; };
const view = (S, A = actions()) => X.assetPage(S, A);
const words = (S) => textOf(view(S).main);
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
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
const signButton = (S, A = actions()) => all(view(S, A).main, "button").find((x) => /^Sign with/.test(textOf(x)));

// ---------------------------------------------------------------- routes
test("the routes: an asset's page, its actions and the four screens, each served and routed", () => {
  assert.deepEqual(X.assetRoute("/asset"), { page: "/asset" });
  assert.deepEqual(X.assetRoute("/asset/create"), { page: "/asset/create" });
  assert.deepEqual(X.assetRoute(`/asset/${MEME.toUpperCase().replace("0X", "0x")}`), { id: MEME, action: null });
  assert.deepEqual(X.assetRoute(`/asset/${MEME}/send`), { id: MEME, action: "send" });
  for (const bad of ["/assets", "/assets/create", "/asset/0x12", `/asset/${MEME}/fund`, `/asset/${MEME}/`, "/asset/"]) assert.equal(X.assetRoute(bad), null, bad);
  // the server serves each, and nothing under /assets/, its own files
  for (const p of ["/asset", "/asset/create", "/asset/mint", "/asset/burn", "/asset/send"]) assert.ok(PAGES.has(p), `${p} is served`);
  assert.match(ROUTES_RS, /hex_of\(id, 64\) && \["", "send", "burn", "mint"\]\.contains\(&action\) && !a\.ends_with\('\/'\)/);
  assert.match(ASSETS_RS, /"assets\.js" => "text\/javascript; charset=utf-8",/);
  assert.match(APP, /import \{ assetPage, isAssetPath \} from "\.\/assets\.js";/);
  assert.match(APP, /if \(isAssetPath\(p\)\) return assetPage\(S, A\);/);
  // its own reads of the chain and this validator's wallet, alone or beside another family's screens
  assert.match(APP, /if \(node && (isAssetPath\(S\.path\)|\(isAssetPath\(S\.path\)( \|\| [a-zA-Z]+\(S\.path\))+\))\) \{\n\s+get\("chain", "\/api\/v1\/chain", 5000,[^\n]+\n\s+get\("chainMe", "\/api\/v1\/chain\/me", 60000,/);
  // Back: an action to its asset, an asset to Assets, the rest to Transactions
  assert.equal(L.backParent(`/asset/${MEME}/burn`), `/asset/${MEME}`);
  assert.equal(L.backParent(`/asset/${MEME}`), "/asset");
  assert.equal(L.backParent("/asset/create"), "/transactions");
});

test("the Transactions page lists the four in Assets and NFTs while the chain runs their operations; never Create or Issue without an identity", () => {
  const ops = (names) => (names ? { ops: names.map((name) => ({ name })) } : undefined);
  const page = (names, principal = P) => T.transactionsPage({ chain: { ...CHAIN }, chainMe: { wallet: ME }, hold: { for: ME, principal }, idv: { ops: ops(names), tx: {} } }, null);
  const group = (v) => all(v.main, "section.txp-group").find((x) => textOf(all(x, "h2")[0]) === "Assets and NFTs");
  const hrefs = (g) => all(g, "a.txp-row").map((a) => a.getAttribute("href"));
  const RUNS = ["ASSET_CREATE", "ASSET_MINT", "ASSET_BURN"];
  const g = group(page(RUNS));
  assert.ok(g, "an Assets and NFTs group");
  const rows = all(g, "a.txp-row");
  assert.deepEqual(hrefs(g), ["/asset/create", "/asset/send", "/asset/mint", "/asset/burn"]);
  assert.deepEqual(rows.map((a) => textOf(all(a, "b")[0])), ["Create an asset", "Send an asset", "Issue more of an asset", "Burn an asset"]);
  for (const a of rows) assert.ok(PAGES.has(a.getAttribute("href")));
  assert.match(textOf(g), /An asset your wallet holds, to another wallet\. Your wallet signs, and it can't be undone\./);
  // before rule version 12 GET ops lists none of them: no group, and no
  // word of when they open; none while GET ops is unread
  assert.equal(group(page(["BALANCE_TRANSFER", "IDENTITY_CREATE"])), undefined);
  assert.equal(group(page(null)), undefined);
  // each entry by its own operation: Send goes with Create
  assert.deepEqual(hrefs(group(page(["ASSET_MINT", "ASSET_BURN"]))), ["/asset/mint", "/asset/burn"]);
  // a wallet with no identity: Send and Burn alone
  assert.deepEqual(hrefs(group(page(RUNS, null))), ["/asset/send", "/asset/burn"]);
});

// ---------------------------------------------------------------- amounts
test("an asset's amounts at its own decimal places, never 0.00 for something held", () => {
  assert.deepEqual(X.parseAt("1.5", 0), { problem: "Whole numbers only: this asset has no decimal places." });
  assert.deepEqual(X.parseAt("12", 0), { units: 12n });
  assert.deepEqual(X.parseAt("1.234567", 6), { units: 1234567n });
  assert.deepEqual(X.parseAt("1.2345678", 6), { problem: "At most 6 decimal places." });
  assert.deepEqual(X.parseAt("0", 6), { problem: "Enter more than 0." });
  // trailing zeros count for nothing; past 18 places, the asset's own limit
  assert.deepEqual(X.parseAt("1.50000000000000000000", 6), { units: 1500000n });
  assert.deepEqual(X.parseAt("5.000", 0), { units: 5n });
  assert.deepEqual(X.parseAt("1.0000000000000000000001", 6), { problem: "At most 6 decimal places." });
  assert.equal(X.assetText(1234567n, 6), "1.23");
  assert.equal(X.assetText(1234567n, 6, true), "1.234567");
  assert.equal(X.assetText(1200000n, 6, true), "1.20");
  assert.equal(X.assetText(21n, 0), "21");
  assert.equal(X.assetText(5n, 1, true), "0.5");
  assert.equal(X.assetText((1234n * E).toString(), 18), "1,234.00");
  // under a cent: said so, never 0.00
  assert.equal(X.assetText(5n * 10n ** 15n, 18), "under 0.01");
  assert.equal(X.assetText(1n, 18), "under 0.01");
  assert.equal(X.assetText(0n, 18), "0.00");
  assert.equal(X.assetText(5n * 10n ** 15n, 18, true), "0.005");
});

// ---------------------------------------------------------------- create
test("create: each field checked as the chain checks it", () => {
  const ok = X.checkCreate({ symbol: "MEME", decimals: "18", supply: "fixed", cap: "1,000,000" });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.body, { symbol: "MEME", decimals: 18, cap: (1_000_000n * E).toString(), supplyMode: 1, initialSupply: (1_000_000n * E).toString(), metadataCid: "0x" });
  const capped = X.checkCreate({ symbol: "Z9", decimals: "0", supply: "capped", cap: "21", initial: "" });
  assert.deepEqual(capped.body, { symbol: "Z9", decimals: 0, cap: "21", supplyMode: 2, initialSupply: "0", metadataCid: "0x" });
  assert.equal(X.checkCreate({ symbol: "Z9", decimals: "0", supply: "capped", cap: "21", initial: "0" }).body.initialSupply, "0");
  assert.equal(X.checkCreate({ symbol: "Z9", decimals: "0", supply: "capped", cap: "21", initial: "21" }).ok, true);
  const p = (f) => X.checkCreate({ symbol: "MEME", decimals: "18", supply: "capped", cap: "100", ...f }).problems;
  // the symbol: the chain's alphabet, 1 to 11, never 6529 in it, never LP
  assert.equal(p({ symbol: "" }).symbol, "Enter a symbol.");
  assert.equal(p({ symbol: "meme" }).symbol, "Capital letters A to Z and digits only.");
  assert.equal(p({ symbol: "$MEME" }).symbol, "Capital letters A to Z and digits only.");
  assert.equal(p({ symbol: "ABCDEFGHIJKL" }).symbol, "At most 11 letters and digits.");
  assert.equal(p({ symbol: "A6529B" }).symbol, "A symbol can't contain 6529. It's kept for the network's own currency.");
  assert.equal(p({ symbol: "LP" }).symbol, "LP is kept for pool shares.");
  for (const s of ["A", "ABCDEFGHIJK", "LPX", "652", "529"]) assert.equal(p({ symbol: s }).symbol, undefined, s);
  // decimals 0 to 18; the cap above 0 and at most 2.1e28 base units
  assert.equal(p({ decimals: "19" }).decimals, "A whole number from 0 to 18.");
  assert.equal(p({ decimals: "1.5" }).decimals, "A whole number from 0 to 18.");
  assert.equal(p({ cap: "0" }).cap, "Enter more than 0.");
  assert.equal(p({ cap: "21,000,000,001" }).cap, "At most 21,000,000,000.");
  assert.equal(p({ cap: "21,000,000,000" }).cap, undefined);
  assert.equal(p({ decimals: "0", cap: "21000000000000000000000000001" }).cap, "At most 21,000,000,000,000,000,000,000,000,000.");
  assert.equal(p({ decimals: "2", cap: "1.005" }).cap, "At most 2 decimal places.");
  // capped: what's issued now, 0 to the cap
  assert.equal(p({ initial: "100.000000000000000001" }).initial, "No more than the cap.");
  assert.equal(p({ initial: "100" }).initial, undefined);
});

test("create: an identity's, the fee's payer named, the create fee beside it, the switch said", async () => {
  serve();
  const S = state("/asset/create", { form: { symbol: "MEME", decimals: "18", supply: "capped", cap: "1000", initial: "100" } });
  const A = actions();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }];
  const t0 = textOf(view(S, A).main);
  assert.match(t0, /^Create an asset\. A new asset on the 6529 chain, made by your identity\. You choose its symbol, its decimal places and how much there can be\. None of these can be changed later\./);
  await settle();
  const t = words(S);
  assert.match(t, /MEME is created with a cap of 1,000\.00 MEME\. 100\.00 MEME comes to this wallet now\. Your identity can issue the rest later\./);
  assert.match(t, /Fee: about 0\.28 \$fake6529, at most 0\.64\. Paid by wallet 0x7a3f…c91e \(100\.00 \$fake6529\)\./);
  assert.match(t, /Creating an asset also costs 10\.00 \$fake6529, taken from this wallet and shared among the validators, as fees are\./);
  // spec 1.18: at every creation before the switch
  assert.match(t, /When the network moves from \$fake6529 to \$6529, assets made before then can only be burned\. Nobody can send them or issue more\./);
  assert.match(t, /Two assets can have the same symbol, so each has its own ID\. You'll find it on the asset's page once it's created\./);
  // the wallet's lines: the body as asked, then the fee limit
  assert.match(t, /symbol MEME the asset's symbol/);
  assert.match(t, /supplyMode 2 a capped supply: more can be issued up to the cap/);
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "ASSET_CREATE", principal: P, signer: ME, body: { symbol: "MEME", decimals: 18, cap: (1000n * E).toString(), supplyMode: 2, initialSupply: (100n * E).toString(), metadataCid: "0x" } });
  assert.equal(signsOf(S.ast.wallet).length, 1);
  assert.equal(A.went, "/chain/tx/0x" + "7e".repeat(32));
  // after the switch: no such line
  const after = state("/asset/create", { chain: { ...CHAIN, currency: { ...CHAIN.currency, symbol: "$6529", test: false } }, form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "1" } });
  assert.doesNotMatch(words(after), /can only be burned/);
});

test("create: Sign stays off without an identity, while either payer is short, and while a balance is unread", async () => {
  serve();
  const none = state("/asset/create", { ask: { [`i:${ME}`]: null }, form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "1000" } });
  const t = words(none);
  assert.match(t, /Creating an asset needs an identity, and this wallet isn't in one\./);
  assert.ok(signButton(none).hasAttribute("disabled"));
  assert.ok(all(view(none).main, "a").some((a) => a.getAttribute("href") === "/identity/create"));
  // the wallet pays the fee's reservation (0.28) and the create fee (10.00): it holds 10.20
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const poor = state("/asset/create", { ask: { [`b:${ME}`]: (102n * E / 10n).toString() }, form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "1000" } });
  view(poor);
  await settle();
  assert.match(words(poor), /0x7a3f…c91e holds 10\.20 \$fake6529, less than this needs\. Send it a little \$fake6529 from another wallet\./);
  assert.ok(signButton(poor).hasAttribute("disabled"));
  // the identity pays the fee from what's left in it; the wallet still owes the create fee
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: { ...draftOf(b), feePayer: { kind: "identity", account: P } } }];
  const split = state("/asset/create", { ask: { [`b:${P}`]: (3n * E).toString(), [`b:${ME}`]: (5n * E).toString() }, form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "1000" } });
  view(split);
  await settle();
  const st = words(split);
  assert.match(st, /Paid from what's left in your identity \(3\.00 \$fake6529\)\./);
  assert.match(st, /This wallet holds 5\.00 \$fake6529, less than the 10\.00 \$fake6529 to create an asset\./);
  assert.ok(signButton(split).hasAttribute("disabled"));
  // a balance still being read: Sign off until it is
  const unread = state("/asset/create", { form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "1000" } });
  delete unread.ast.ask[`b:${ME}`];
  unread.ast.ask[`b:${ME}`] = { busy: true, value: undefined };
  view(unread);
  await settle();
  assert.match(words(unread), /Reading its balance…/);
  assert.ok(signButton(unread).hasAttribute("disabled"));
  // a node that doesn't say what creating costs
  const old = state("/asset/create", { ask: { ops: { ...OPS12, assetCreateFee: undefined } }, form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "1000" } });
  assert.match(words(old), /This validator doesn't say what creating costs yet\. Update it, then try again\./);
  assert.ok(signButton(old).hasAttribute("disabled"));
});

test("create: while signing, the radios are still and the table is what is being signed", async () => {
  serve();
  let release;
  const w = wallet(ME, () => new Promise((r) => { release = () => r("0x" + "11".repeat(32) + "22".repeat(32) + "1b"); }));
  const S = state("/asset/create", { wallet: w, form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "1000" } });
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  view(S);
  await settle();
  signButton(S).click();
  await settle();
  assert.equal(S.ast.phase, "signing");
  const radios = all(view(S).main, "input").filter((i) => i.getAttribute("type") === "radio");
  assert.equal(radios.length, 2);
  assert.ok(radios.every((r) => r.hasAttribute("disabled")), "still while signing");
  // a change to the form mid-signature leaves the table as signed
  S.ast.form.supply = "capped";
  assert.match(words(S), /supplyMode 1 a fixed supply: no more can ever be issued/);
  assert.doesNotMatch(words(S), /supplyMode 2/);
  release();
  await settle();
});

// ---------------------------------------------------------------- issue, burn, send: who may
test("who may issue, burn and send, in plain words", () => {
  const OLD = "This asset was made while the network ran on $fake6529, so it can only be burned now.";
  const a = asset();
  assert.equal(X.mintWhy(a, P), null);
  assert.equal(X.mintWhy(a, OTHER_ID), "Only the identity that controls this asset can issue more, and this wallet is in another one.");
  assert.equal(X.mintWhy(a, null), "Issuing needs the identity that controls this asset, and this wallet isn't in an identity.");
  assert.equal(X.mintWhy(asset({ controller: null }), P), "This asset's supply was fixed when it was made. No more can be issued.");
  assert.equal(X.mintWhy(asset({ issued: a.cap }), P), "All of its cap is issued. No more can be.");
  assert.equal(X.mintWhy(asset({ testAsset: true }), P), OLD);
  assert.equal(X.mintWhy(asset({ kind: 1 }), P), "Only an asset an identity created on the chain can be issued.");
  assert.equal(X.burnWhy(a, 1n), null);
  assert.equal(X.burnWhy(asset({ testAsset: true }), 1n), null, "a test asset can still be burned");
  assert.equal(X.burnWhy(a, 0n), "This wallet holds none of it.");
  assert.equal(X.burnWhy(asset({ kind: 4 }), 1n), "Only an asset an identity created on the chain can be burned.");
  assert.equal(X.sendWhy(a, 1n), null);
  assert.equal(X.sendWhy(asset({ kind: 4 }), 1n), null, "a pool's shares can be sent");
  assert.equal(X.sendWhy(asset({ kind: 1 }), 1n), "The chain's currency is sent from Send.");
  assert.equal(X.sendWhy(asset({ testAsset: true }), 1n), OLD);
  // the amounts: under the cap, within what the wallet holds
  assert.equal(X.checkMint({ amount: "901" }, { a, acct: ME }).problems.amount, "Up to 900.00 MEME, what's left under its cap.");
  assert.deepEqual(X.checkMint({ amount: "900" }, { a, acct: ME }).body, { assetId: MEME, amount: (900n * E).toString(), recipientKind: 2, recipient: C.addressWord(ME) });
  assert.equal(X.checkMint({ amount: "1", to: TO }, { a, acct: ME }).body.recipient, C.addressWord(TO));
  assert.equal(X.checkBurn({ amount: "96" }, { a, held: 95n * E }).problems.amount, "This wallet holds 95.00 MEME.");
  assert.deepEqual(X.checkBurn({ amount: "95" }, { a, held: 95n * E }).body, { assetId: MEME, amount: (95n * E).toString() });
  assert.equal(X.checkSend({ amount: "1", to: ME }, { a, held: 95n * E, acct: ME }).problems.to, "That's this wallet. Enter the wallet it goes to.");
  assert.equal(X.checkSend({ amount: "1", to: "0x91c2" }, { a, held: 95n * E, acct: ME }).problems.to, "An address is 0x and 40 letters or digits.");
  // an identity's 64-digit ID: the plain reason
  assert.equal(X.checkSend({ amount: "1", to: P }, { a, held: 95n * E, acct: ME }).problems.to, "Assets go to a wallet, never to an identity. Enter one of its wallets.");
  assert.equal(X.checkMint({ amount: "1", to: P }, { a, acct: ME }).problems.to, "Assets go to a wallet, never to an identity. Enter one of its wallets.");
  assert.deepEqual(X.checkSend({ amount: "1", to: TO }, { a, held: 95n * E, acct: ME }).body, { assetId: MEME, amount: E.toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z });
});

test("issue more: the fee's payer is the wallet the draft names, and Sign stays off while it is short", async () => {
  serve();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const S = state(`/asset/${MEME}/mint`, { ask: { [`b:${ME}`]: "0" }, form: { amount: "5", to: TO } });
  view(S);
  await settle();
  const t = words(S);
  assert.match(t, /^Issue more\. The identity that controls an asset can issue more of it, up to its cap, to any wallet\. MEME's cap is 1,000\.00 MEME\./);
  assert.match(t, /Fee: about 0\.28 \$fake6529, at most 0\.64\. Paid by wallet 0x7a3f…c91e \(0\.00 \$fake6529\)\./);
  assert.match(t, /0x7a3f…c91e holds 0\.00 \$fake6529, less than this needs\./);
  assert.ok(signButton(S).hasAttribute("disabled"));
  // to a wallet that never signed: what is issued lands at once
  const fresh = state(`/asset/${MEME}/mint`, { ask: { [`s:${TO}`]: { signed: false, last_sent: null } }, form: { amount: "5", to: TO } });
  assert.match(words(fresh), /What you issue lands there at once\. Nothing waits for them to accept it\./);
});

// ---------------------------------------------------------------- the draft, checked
test("a draft is checked against what was asked before any wallet sees it", () => {
  const reqs = [
    { opType: "ASSET_CREATE", principal: P, signer: ME, body: X.checkCreate({ symbol: "MEME", decimals: "18", supply: "fixed", cap: "1000" }).body },
    { opType: "ASSET_MINT", principal: P, signer: ME, body: X.mintBody(MEME, 5n * E, TO) },
    { opType: "ASSET_BURN", principal: null, signer: ME, body: X.burnBody(MEME, E) },
    { opType: "BALANCE_TRANSFER", principal: null, signer: ME, body: X.sendBody(MEME, E, TO) },
  ];
  for (const r of reqs) assert.deepEqual(checkOf(r, draftOf(r)), [], r.opType);
  const [create, mint, burn, send] = reqs;
  const bad = (r, change) => checkOf(r, draftOf(r, change));
  // a symbol's case is part of it
  assert.deepEqual(bad(create, (t) => { t.message.body.symbol = "meme"; }), ["its symbol isn't the one you chose"]);
  assert.deepEqual(bad(create, (t) => { t.message.body.supplyMode = 2; }), ["its supplyMode isn't the one you chose"]);
  assert.deepEqual(bad(create, (t) => { t.message.body.metadataCid = "0x01"; }), ["its metadataCid isn't the one you chose"]);
  assert.deepEqual(bad(mint, (t) => { t.message.body.recipient = C.addressWord(ME); }), ["its recipient isn't the one you chose"]);
  assert.deepEqual(bad(mint, (t) => { t.message.header.principal = OTHER_ID; }), ["it is for another identity"]);
  assert.deepEqual(bad(burn, (t) => { t.message.body.amount = (2n * E).toString(); }), ["its amount isn't the one you chose"]);
  assert.deepEqual(bad(burn, (t) => { t.message.header.principal = P; }), ["it is for an identity, not this wallet"]);
  assert.deepEqual(bad(send, (t) => { t.message.body.assetId = FAKE; }), ["its assetId isn't the one you chose"]);
  assert.deepEqual(bad(send, (t) => { t.message.body.memo = "0x" + "11".repeat(32); }), ["its memo isn't the one you chose"]);
  assert.deepEqual(bad(send, (t) => { t.types.Extra = []; }), ["it defines other types: Extra"]);
  assert.deepEqual(bad(send, (t) => { t.message.header.feeMode = 1; }), ["its fee is paid by someone else"]);
  // the txId must be the digest the wallet signs
  const d = draftOf(burn);
  assert.deepEqual(X.checkAssetDraft(d.typedData, { op: burn.opType, body: burn.body, principal: null, signer: ME, networkId: NET, txId: "0x" + "00".repeat(32), maxFee: d.fee.maxFee, now: NOW }), ["its ID isn't the digest your wallet signs"]);
});

test("the node's own drafts pass the page's check, built from the page's own bodies", () => {
  // what chain-api's POST /v1/draft builds at a rule set with created
  // assets (asset-drafts.json), against what each screen asks for
  const W1 = "0x" + "01".repeat(20), W2 = "0x" + "02".repeat(20), W3 = "0x" + "03".repeat(20);
  const made = "0x" + "a7".repeat(32);
  const ours = {
    0: X.checkCreate({ symbol: "MEME", decimals: "18", supply: "capped", cap: "1000", initial: "100" }).body,
    1: X.checkCreate({ symbol: "Z9", decimals: "0", supply: "fixed", cap: "21" }).body,
    2: X.mintBody(made, 5n * E, W2),
    3: X.burnBody(made, E),
    4: X.sendBody(made, 10n * E, W3),
  };
  assert.equal(REAL.drafts.length, 5);
  REAL.drafts.forEach(({ request, draft }, i) => {
    assert.equal(request.signer, W1);
    const o = { op: request.opType, body: ours[i], principal: request.principal, signer: request.signer, networkId: REAL.networkId, txId: draft.txId, maxFee: draft.fee.maxFee, now: REAL.now };
    assert.deepEqual(X.checkAssetDraft(draft.typedData, o), [], request.opType);
    // the payer the draft names is what the fee line reads
    assert.equal(draft.feePayer.kind, "wallet");
  });
  // a real draft tampered with is refused
  const { request, draft } = REAL.drafts[4];
  const t = JSON.parse(JSON.stringify(draft.typedData));
  t.message.body.recipient = C.addressWord(W2);
  assert.deepEqual(X.checkAssetDraft(t, { op: request.opType, body: ours[4], principal: null, signer: W1, networkId: REAL.networkId, txId: draft.txId, maxFee: draft.fee.maxFee, now: REAL.now }), ["its recipient isn't the one you chose"]);
});

// ---------------------------------------------------------------- send, from the press to the node
test("send: what this wallet holds, the wallet it goes to, a warning for a wallet that never signed, then the node", async () => {
  serve();
  const S = state("/asset/send", { ask: { [`s:${TO}`]: { signed: false, last_sent: null } }, form: { amount: "10", to: TO } });
  const A = actions();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }];
  const v = view(S, A);
  // the picker: the created asset, called a community asset, and the pool's shares; never the currency
  const opts = all(v.main, "option").map((o) => textOf(o));
  assert.deepEqual(opts, ["MEME, community asset · 95.00 · 0xa7a7…a7a7", "Pool shares · under 0.01 · 0xb8b8…b8b8"]);
  assert.equal(S.ast.form.asset, MEME);
  await settle();
  const t = words(S);
  assert.match(t, /10\.00 MEME goes to 0x91c2…4b2e at once\. This wallet keeps 85\.00 MEME\./);
  assert.match(t, /0x91c2…4b2e hasn't signed anything on the 6529 chain\. What you send lands there at once and is never held for a claim\./);
  assert.match(t, /Fee: about 0\.28 \$fake6529, at most 0\.64\. Paid by wallet 0x7a3f…c91e \(100\.00 \$fake6529\)\./);
  assert.doesNotMatch(t, /hasn't sent/, "another wallet than this validator's: nothing to say");
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "BALANCE_TRANSFER", principal: null, signer: ME, body: { assetId: MEME, amount: (10n * E).toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z } });
  assert.equal(signsOf(S.ast.wallet).length, 1);
  const submit = sent.find(([p]) => p.endsWith("/submit"));
  assert.deepEqual(submit[1].signatures, [{ role: 0, keyType: 1, sig: "0x" + "11".repeat(32) + "22".repeat(32) + "1b" }]);
  assert.equal(A.went, "/chain/tx/0x" + "7e".repeat(32));
  // what the wallet holds is read again after
  assert.equal(S.ast.ask[`h:${ME}`], undefined);
});

test("send: this validator's wallet is told of a first send; a wallet with no $fake6529 hears of the fee first", () => {
  const first = state("/asset/send", { chainMe: { wallet: ME }, form: { amount: "10", to: TO }, ask: { [`s:${TO}`]: { signed: true, last_sent: null } } });
  assert.match(words(first), /This wallet hasn't sent \$fake6529 to this address before\. Check it\./);
  const before = state("/asset/send", { chainMe: { wallet: ME }, form: { amount: "10", to: TO } });
  assert.doesNotMatch(words(before), /hasn't sent/);
  const broke = state("/asset/send", { ask: { [`b:${ME}`]: "0" } });
  assert.match(words(broke), /^Send an asset\. Sends an asset this wallet holds to another wallet\. It lands at once and can't be undone\. The fee is paid in \$fake6529 from this wallet, never in the asset\./);
});

test("burn and send on an asset's own page read that one balance, whatever else the wallet holds", async () => {
  serve();
  const S = state(`/asset/${MEME}/burn`, { ask: { [`h:${ME}`]: undefined, [`o:${ME}:${MEME}`]: (3n * E).toString() }, form: { amount: "4" } });
  delete S.ast.ask[`h:${ME}`];
  assert.match(words(S), /This wallet holds 3\.00 MEME\./);
  assert.equal(S.ast.ask[`h:${ME}`], undefined, "no list read");
  // the read: a page of one starting just below the ID
  const asked = [];
  globalThis.fetch = async (path) => { asked.push(path); return { ok: true, status: 200, json: async () => ({ data: [] }) }; };
  const T2 = state(`/asset/${MEME}/burn`, { form: { amount: "1" } });
  delete T2.ast.ask[`o:${ME}:${MEME}`];
  view(T2);
  await settle();
  const below = "0x" + "a7".repeat(31) + "a6";
  assert.ok(asked.includes(`/api/v1/chain/id/assets/by-wallet/${ME}?at=head&after=${below}&limit=1`), asked.join("\n"));
  assert.match(words(T2), /This wallet holds none of it\./);
});

test("a draft that isn't what was asked never reaches the wallet; nor one that doesn't say its fee", async () => {
  serve();
  const S = state(`/asset/${MEME}/burn`, { form: { amount: "1" } });
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b, (t) => { t.message.body.amount = (95n * E).toString(); }) }];
  view(S);
  await settle();
  signButton(S).click();
  await settle();
  assert.equal(signsOf(S.ast.wallet).length, 0);
  assert.match(S.ast.msg, /^This validator prepared a different change from the one you asked for, so it never reached MetaMask: its amount isn't the one you chose\. Nothing was changed\.$/);
  // the probe gave a fee; the draft to sign gives none
  const N = state(`/asset/${MEME}/burn`, { form: { amount: "1" } });
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  view(N);
  await settle();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: { ...draftOf(b), fee: null } }];
  signButton(N).click();
  await settle();
  assert.equal(signsOf(N.ast.wallet).length, 0);
  assert.match(N.ast.msg, /it doesn't say what its fee can be\. Nothing was changed\.$/);
  // a draft's limit above the one on screen: shown again, never signed
  const U = state(`/asset/${MEME}/burn`, { form: { amount: "1" } });
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  view(U);
  await settle();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b, (t) => { t.message.header.maxFee = "900000000000000000"; }) }];
  const higher = reply["/api/v1/chain/id/draft"];
  reply["/api/v1/chain/id/draft"] = (b) => { const [s, o] = higher(b); o.data.fee = { ...o.data.fee, maxFee: "900000000000000000" }; return [s, o]; };
  signButton(U).click();
  await settle();
  assert.equal(signsOf(U.ast.wallet).length, 0);
  assert.match(U.ast.msg, /^Fees went up while you filled this in\./);
});

test("the chain's refusals in words, never a code", () => {
  // the node's own shape (api_mode draft.rs): the code, its name, the detail
  const e = (m) => ({ status: 422, data: { error: { code: "refused", message: m } } });
  assert.equal(X.assetRefusal(e("0x3402 SUPPLY_CAP, detail 131072")), "That's more than its cap leaves. Issue less. Nothing was changed.");
  assert.equal(X.assetRefusal(e("0x290D TEST_ASSET_TRANSFER, detail 65536")), "This asset was made while the network ran on $fake6529, so it can only be burned now. Nothing was changed.");
  assert.equal(X.assetRefusal(e("0x2901 SELF_TRANSFER, detail 262144")), "That's the wallet sending it. Enter another. Nothing was changed.");
  assert.equal(X.assetRefusal(e("0x1007 INSUFFICIENT_BALANCE, detail 131072"), "ASSET_BURN"), "This wallet doesn't hold that much. Nothing was changed.");
  assert.equal(X.assetRefusal(e("0x1007 INSUFFICIENT_BALANCE, detail 0"), "ASSET_CREATE"), "This wallet can't pay the fee to create an asset. Nothing was changed.");
  // any other code: that the chain refused it, never its name
  const other = X.assetRefusal(e("0x010D FIELD_RULE, detail 65536"));
  assert.equal(other, "The chain refused it. Nothing was changed.");
  assert.doesNotMatch(other, /field rule|FIELD_RULE|0x010D/i);
  assert.equal(X.assetRefusal({ status: 422, data: { error: { code: "not_admitted", message: "rule version 11 doesn't run operation 0x1401 version 1" } } }), "The chain's rules don't run this change yet, so nothing was changed.");
  assert.equal(X.assetRefusal({ status: 404, data: null }), "This validator doesn't run asset changes. Nothing was changed.");
});

// ---------------------------------------------------------------- the asset's page, /asset, and the gate
test("an asset's page: a community asset, its supply in words, who controls it by handle, and the actions open on it", () => {
  const S = state(`/asset/${MEME}`, { wallet: null });
  const t = words(S);
  assert.match(t, /^MEME, a community asset\. Anyone with an identity can create an asset with any symbol\. Check its ID before you trust it\. 95\.00 MEME exist\. The identity that controls it can issue up to 1,000\.00 MEME in total\. 900\.00 MEME is left to issue\./);
  assert.match(t, /Controlled by identity @sample_issuer 0x1d1d…1d1d/);
  assert.match(t, /Created by identity @sample_issuer 0x1d1d…1d1d/);
  const hrefs = all(view(S).main, "a.btn").map((a) => a.getAttribute("href"));
  assert.deepEqual(hrefs, [`/asset/${MEME}/send`, `/asset/${MEME}/burn`, `/asset/${MEME}/mint`]);
  for (const h of hrefs) assert.ok(X.isAssetPath(h));
  // a test asset: burn only, and said
  const old = state(`/asset/${MEME}`, { wallet: null, ask: { [`a:${MEME}`]: asset({ testAsset: true }) } });
  assert.match(words(old), /This asset was made while the network ran on \$fake6529, so it can only be burned now\./);
  assert.deepEqual(all(view(old).main, "a.btn").map((a) => a.getAttribute("href")), [`/asset/${MEME}/burn`]);
  // fixed: no Issue more
  const fixed = state(`/asset/${MEME}`, { wallet: null, ask: { [`a:${MEME}`]: asset({ controller: null }) } });
  assert.match(words(fixed), /Its supply was fixed when it was made\. No more can be issued\./);
  // none on the chain
  assert.match(words(state(`/asset/${MEME}`, { wallet: null, ask: { [`a:${MEME}`]: null } })), /No asset with this ID is on the chain\./);
  // a pool's shares: their pool, never an identity; send only
  const share = state(`/asset/${MEME}`, { wallet: null, ask: { [`a:${MEME}`]: asset({ kind: 4, kindName: "share", symbol: "LP", controller: SHARE, creator: null }) } });
  assert.match(words(share), /^Shares of a pool\./);
  assert.match(words(share), /Shares of the pool 0xb8b8…b8b8/);
  assert.doesNotMatch(words(share), /identity/);
  assert.deepEqual(all(view(share).main, "a.btn").map((a) => a.getAttribute("href")), [`/asset/${MEME}/send`]);
});

test("/asset lists what this validator's wallet holds, each a link to its page", () => {
  const S = state("/asset", { wallet: null, chainMe: { wallet: ME } });
  const v = view(S);
  assert.match(textOf(v.main), /What 0x7a3f…c91e holds/);
  const links = all(v.main, "a").filter((a) => /^\/asset\/0x/.test(a.getAttribute("href") || ""));
  assert.deepEqual(links.map((a) => [a.getAttribute("href"), textOf(a)]), [[`/asset/${MEME}`, "MEME, community asset"], [`/asset/${SHARE}`, "Pool shares"]]);
  // the form's facts link the asset's page too
  const B = state(`/asset/${MEME}/burn`, { form: { amount: "1" } });
  assert.ok(all(view(B).main, "a").some((a) => a.getAttribute("href") === `/asset/${MEME}`));
});

test("before rule version 12 nothing can be signed, and the page says why", () => {
  const S = state("/asset/create", { ask: { ops: { ...OPS12, ops: [{ name: "BALANCE_TRANSFER" }] } } });
  assert.match(words(S), /^Assets\. The chain doesn't run created assets yet, so nothing can be signed here\./);
  assert.equal(signButton(S), undefined);
});

// ---------------------------------------------------------------- after the press: the transaction's page and records
// The explorer's transaction page as app.js builds it: its reads answered,
// then drawn. `asset`: the node's asset read for an operation's asset.
function txPage(t, asset = null) {
  const S = { path: `/chain/tx/${t.id}`, search: "", chain: STORY.chain, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push(url);
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/tx/${t.id}`) return ok(JSON.parse(JSON.stringify(t)));
    if (asset && p === `/api/v1/chain/id/assets/${asset.assetId}`) return ok({ read: {}, data: asset });
    if (p === "/api/v1/chain") return ok(STORY.chain);
    bad({ status: 404 });
  };
  EX.explorerReads(S, get);
  EX.explorerReads(S, get);
  return { v: EX.explorerPage(S, actions()), asked };
}
const base = () => JSON.parse(JSON.stringify(STORY.explorer.tx.done));
const detailsOf = (v) => textOf(all(v.main, "section.exsec")[0]);
// the words as drawn (records29's plainText): the page's no-break spaces as spaces
const lede = (v) => all(all(v.main, "[data-answer]")[0], "p.lede")[0].textContent.replace(/\u00a0/g, " ");
const h1 = (v) => all(v.main, "h1")[0].textContent.replace(/\u00a0/g, " ");
const detailLinks = (v) => all(all(v.main, "section.exsec")[0], "a");

test("a create's page names the asset it made and links its page", () => {
  const t = { ...base(), kind: "0x1401", from: P, to: null, amount: null, asset: null, op: { type: "asset_create", asset: MEME, symbol: "MEME", decimals: 18, cap: "1", supply: "fixed", initial_supply: "1", metadata_cid: null } };
  const { v } = txPage(t);
  assert.match(h1(v), /created MEME, a new asset\.$/);
  const link = detailLinks(v).find((a) => a.getAttribute("href") === `/asset/${MEME}`);
  assert.ok(link, "an Asset row linking its page");
  assert.equal(textOf(link), "MEME");
  assert.match(detailsOf(v), new RegExp(`Asset MEME ${MEME} A community asset: anyone with an identity can make one with any symbol\\. Check its ID\\.`));
});

test("an issue's and a burn's records say which asset and how much, once the page has read it", () => {
  const mint = { ...base(), kind: "0x1402", from: P, to: null, amount: null, asset: null, op: { type: "asset_mint", asset: MEME, amount: (5n * E).toString(), recipient: TO, recipient_kind: "address" } };
  const read = { assetId: MEME, symbol: "MEME", decimals: 18, kind: 2 };
  const m = txPage(mint, read);
  assert.ok(m.asked.includes(`/api/v1/chain/id/assets/${MEME}?at=head`), "the asset, read once");
  assert.match(h1(m.v), /issued 5\.00 MEME to 0x91c2…4b2e\.$/);
  const burn = { ...base(), kind: "0x1403", from: ME, to: null, amount: null, asset: null, op: { type: "asset_burn", asset: MEME, amount: E.toString() } };
  assert.match(h1(txPage(burn, read).v), /burned 1\.00 MEME\.$/);
  // until the asset is read: the kind of change alone
  assert.match(h1(txPage(burn).v), /burned some of an asset\.$/);
});

test("a created asset's transfer is written as that asset, at its places, never as the currency", () => {
  // 5 units of a 0-place asset, the node naming it (TxAsset symbol, decimals, kind)
  const Z9 = "0x" + "c3".repeat(32);
  const t = { ...base(), amount: "5", asset: { id: Z9, symbol: "Z9", decimals: 0, kind: 2 } };
  const { v } = txPage(t);
  assert.equal(textOf(all(v.main, "h1")[0]), "5 Z9", "the amount, then its unit");
  assert.match(lede(v), /sent 5 Z9, a community asset, to /);
  assert.doesNotMatch(textOf(v.main), /\$fake6529 to|0\.000000000000000005/);
  const link = detailLinks(v).find((a) => a.getAttribute("href") === `/asset/${Z9}`);
  assert.ok(link, "the Asset row links its page");
  assert.match(detailsOf(v), /A community asset: anyone with an identity can make one with any symbol\. Check its ID\./);
  // a record anywhere (a list's row): the same words
  const ctx = { unit: "$fake6529" };
  assert.match(R.sentence(R.txRecord({ ...t, own: null }, ctx), ctx), /sent 5 Z9, a community asset, to /);
  // an asset the node couldn't name: its units, linked, never at a currency's places
  const bare = txPage({ ...base(), amount: "5", asset: { id: Z9, symbol: null } }).v;
  assert.equal(textOf(all(bare.main, "h1")[0]), "5 units of an asset this validator can't name");
  assert.ok(detailLinks(bare).some((a) => a.getAttribute("href") === `/asset/${Z9}`));
  assert.doesNotMatch(textOf(bare.main), /0\.000000000000000005/);
  // the currency's own transfer is as it was
  const cur = txPage(base()).v;
  assert.equal(textOf(all(cur.main, "h1")[0]), "4,600.00 $fake6529");
  assert.equal(detailLinks(cur).filter((a) => /^\/asset\//.test(a.getAttribute("href") || "")).length, 0);
  // a transfer's operation names its asset too: read nothing for it
  assert.equal(txPage(base()).asked.filter((u) => u.includes("/chain/id/assets/")).length, 0);
});

test("the words: none of the banned ones, no op code, identity not profile", () => {
  const SRC = src("../assets/assets.js");
  const shown = [...SRC.matchAll(/"([A-Z][^"]{12,})"|`([A-Z][^`]{12,})`/g)].map((m) => m[1] || m[2]).join("\n");
  assert.doesNotMatch(shown, /\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily|coming soon)\b/i);
  assert.doesNotMatch(shown, /!/);
  assert.doesNotMatch(shown, /\bprofile\b/i);
  for (const p of ["/asset/create", "/asset/send", "/asset/burn", "/asset/mint", `/asset/${MEME}`, "/asset"]) {
    const t = words(state(p, { form: { symbol: "MEME", decimals: "18", supply: "fixed", cap: "10", amount: "1", to: TO } }));
    assert.doesNotMatch(t, /ASSET_|BALANCE_TRANSFER|0x14\d\d|principal|nonce/, p);
  }
  // the records' bare sentences, where the node gives no operation
  const rec = (kind, from) => R.sentence(R.txRecord({ id: "0x" + "9".repeat(64), kind, from, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 5 }, result: { ok: true } }, { unit: "$fake6529" }), { unit: "$fake6529" });
  assert.match(rec("0x1401", P), /created an asset\.$/);
  assert.match(rec("0x1402", P), /issued more of one of its assets\.$/);
  assert.match(rec("0x1403", ME), /burned some of an asset\.$/);
});

test("the Account card with other assets' transfers on top: none of the currency's among the newest, and where to see older ones", () => {
  const acct = "0x" + "ab".repeat(20);
  const none = AW.transfersCard({ transfers: { transfers: [], more: true, next: "0x" + "4e".repeat(32) }, awards: { account: acct } }, "$fake6529");
  assert.equal(all(none, "p")[0].textContent, "No $fake6529 transfers among the newest. Older ones may follow. See them in the explorer.");
  assert.equal(all(none, "a")[0].getAttribute("href"), `/chain/account/${acct}`);
  // nothing at all, as before
  assert.equal(all(AW.transfersCard({ transfers: { transfers: [], more: false } }, "$fake6529"), "p")[0].textContent, "Nothing sent or received yet.");
});

// ---------------------------------------------------------------- the Transactions page's hooks
test("the Transactions page's hooks: the four screens by their operations, an identity's two, nothing read or waiting, and the records' own words", () => {
  const g = X.txEntries({}, {});
  assert.equal(g.key, "assets");
  assert.equal(g.label, "Assets and NFTs");
  // first, the page of the NFTs a wallet holds, by NFT sends, opened as it is
  const [home, ...own] = g.entries;
  assert.deepEqual([home.route, home.name, home.op], ["/nft", "Your NFTs", "NFT_TRANSFER"]);
  assert.equal(home.start, undefined);
  assert.ok(PAGES.has(home.route) && SCHEMA.includes(`"${home.op}"`));
  assert.match(home.line, /^[A-Z].*\.$/);
  assert.deepEqual(own.map((e) => [e.route, e.op]), [[X.CREATE_PATH, "ASSET_CREATE"], [X.SEND_PATH, "ASSET_CREATE"], [X.MINT_PATH, "ASSET_MINT"], [X.BURN_PATH, "ASSET_BURN"]]);
  for (const e of own) {
    assert.ok(PAGES.has(e.route), `${e.route} is served`);
    assert.ok(SCHEMA.includes(`"${e.op}"`), `${e.op} is a schema.rs name`);
    assert.equal(e.start, X.resetAssetFlow);
    assert.match(e.line, /^[A-Z].*\.$/);
  }
  // opening one from Transactions starts its screen empty
  const F = { ast: { phase: "sent", msg: "Sent.", form: { symbol: "MEME" }, pre: { fee: "1" }, lines: ["x"] } };
  own[0].start(F);
  assert.deepEqual([F.ast.phase, F.ast.msg, F.ast.form, F.ast.pre, F.ast.lines], ["idle", null, {}, null, null]);
  // creating and issuing are an identity's
  assert.deepEqual(X.txEntries({}, { identity: null }).entries.map((e) => e.route), ["/nft", X.SEND_PATH, X.BURN_PATH], "a wallet in no identity: Your NFTs, send and burn");
  assert.equal(X.txEntries({}, { identity: undefined }).entries.length, 5, "an identity not known yet: Your NFTs and all four");
  // nothing read, nothing waiting
  assert.deepEqual(X.txReads({}), []);
  assert.deepEqual(X.txWaiting({}, {}), []);
  // the records: their codes and labels. The sentences records.js draws
  // from them are pinned by the records tests above and records29.
  assert.deepEqual(Object.keys(X.txRecords).sort(), ["0x1401", "0x1402", "0x1403"]);
  assert.deepEqual(Object.values(X.txRecords).map((r) => r.label), ["New asset", "Asset issued", "Asset burned"]);
});
