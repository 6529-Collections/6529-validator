// The 6529 NFT (rule version 12, assets/nft.js): collections, works and
// their kinds of units, and the eight screens: make a collection, propose a
// work, add a kind of unit, accept or refuse, issue, send, burn and claim.
// Each checks its input, has the node draft it, checks the draft, nested
// lists and structs included, against what was asked before any wallet
// sees it, and shows the fee and its payer first. A send to a wallet that
// never signed says it is held until they claim it. After the press, the
// transaction's page links the work or collection and its record says
// which work and how many (explorer.js, records.js).
//
//   node --test crates/node-ui/tools/nft12.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const L = await import("../assets/lib.js");
const C = await import("../assets/chain.js");
const X = await import("../assets/nft.js");
const T = await import("../assets/transactions.js");
const R = await import("../assets/records.js");
const EX = await import("../assets/explorer.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const APP = src("../assets/app.js");
const ASSETS_RS = src("../src/assets.rs");
const ROUTES_RS = src("../src/routes.rs");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));
const SCHEMA = src("../../chain-tx/src/schema.rs");
// chain-api's real drafts of the eight operations (api_mode tests.rs
// the_nft_screens_drafts_are_the_nodes writes it)
const REAL = JSON.parse(src("./nft-drafts.json"));
const FAKECHAIN = JSON.parse(src("./fakechain.json"));
const STORY = FAKECHAIN.stories.awards;

const settle = async () => { for (let i = 0; i < 10; i++) { await new Promise((r) => setTimeout(r, 1)); await new Promise((r) => setImmediate(r)); } };
const E = 10n ** 18n;
const Z = "0x" + "0".repeat(64);
const NET = "0x" + "4e".repeat(32);
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const ME = "0x7a3f00000000000000000000000000000000c91e";
const TO = "0x91c2000000000000000000000000000000004b2e";
const P = "0x" + "1d".repeat(32);
const OTHER_ID = "0x" + "2e".repeat(32);
const W = "0x" + "c3".repeat(32);
const COL = "0x" + "c7".repeat(32);
const RID = "0x" + "d1".repeat(32);
const FAKE = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const CHAIN = { state: "live", network_id: NET, rule_version: 12, currency: { symbol: "$fake6529", asset_id: FAKE, decimals: 18, test: true } };
const NFT_TERMS = { collectionCreateFee: (5n * E).toString(), workCreateFee: (2n * E).toString(), maxWorkCreators: 8, maxWorkClasses: 16, maxSplitRecipients: 8, maxMintRecipients: 16, maxMintUnits: 16, maxRoyaltyBps: 1000, draftLifeMs: 30 * DAY, heldSends: true, receiptExpiryMs: 30 * DAY, maxReceiptsPerRecipient: 64, maxReceiptsPerSender: 64 };
const OPS12 = { ruleVersion: 12, currencyAsset: FAKE, nft: NFT_TERMS, ops: ["BALANCE_TRANSFER", "COLLECTION_CREATE", "WORK_CREATE", "CLASS_ADD", "CREATOR_ACCEPT", "NFT_MINT", "NFT_TRANSFER", "NFT_BURN", "RECEIPT_ACCEPT"].map((name) => ({ name })) };
const short = (x) => L.short(x);

// The reads, as chain-api writes them (GET /v1/works/{id}, holdings, units,
// receipts): an open work of identity P with one edition of 100 numbered
// units, 10 issued.
const kind = (i, o = {}) => ({ classIndex: i, classId: "0x" + "e1".repeat(32), role: "EDITION", supplyRule: "FIXED", cap: "100", minted: "10", burned: "0", pendingQty: "0", numbering: "NUMBERED", binding: "FREE", giftRule: "FREE", resale: null, lastPrice: "0", highPrice: "0", lowPrice: "0", volume: "0", saleCount: "0", ...o });
const work = (o = {}) => ({
  workId: W, collectionId: Z, maker: P, controller: null, status: "OPEN", retired: false, creators: [P], accepted: "1", classCount: 1,
  contentRoot: "0x" + "c0".repeat(32), manifestHash: "0x" + "c2".repeat(32), contentCid: "0x", bornMs: NOW - DAY,
  primarySplit: [{ recipient: ME, bps: 10000 }], resaleSplit: [{ recipient: ME, bps: 10000 }], classes: [kind(1)],
  expiresMs: NOW + 29 * DAY, hasOriginal: false, reEditionOf: null, storageGrade: "EXTERNAL", mutability: "FROZEN", conservationTier: "CONSERVATION_WAIVED",
  floor: 0x110, noExport: false, rights: { basis: "PUBLIC_DOMAIN", licensor: null, fromMs: 0, toMs: 0, instrument: null, grants: 0x55555555, widenMask: 0 }, delayDays: 0,
  powers: [{ power: "MINT", holder: "CREATOR", rule: "PRIMARY" }, { power: "ADD_CLASS", holder: "CREATOR", rule: "PRIMARY" }], ...o,
});
// The name read (nft.js nameOf): a work's first creator, when it was made, draft or open.
const nameRead = (w) => ({ workId: w.workId, creators: w.creators.slice(0, 1), bornMs: w.bornMs, status: w.status });
const summary = (w) => ({ workId: w.workId, collectionId: w.collectionId, status: w.status, maker: w.maker, controller: w.controller, creators: w.creators, accepted: w.accepted, classCount: w.classCount, bornMs: w.bornMs, expiresMs: w.expiresMs });
const receipt = (o = {}) => ({ receiptId: RID, sender: TO, recipient: ME, workId: W, classIndex: 1, serial: "4", quantity: "1", origin: "TRANSFER", expiresMs: NOW + 20 * DAY, ...o });

// ---------------------------------------------------------------- the node's draft, as POST /v1/draft builds it
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v) {
  if (type.endsWith("[]")) return (v || []).map((x) => typedValue(type.slice(0, -2), x));
  if (X.STRUCTS[type]) return Object.fromEntries(X.STRUCTS[type].map(([n, t]) => [n, typedValue(t, (v || {})[n])]));
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  if (type === "bytes32" && (v === null || v === undefined)) return Z;
  if (type === "bytes" && (v === null || v === undefined)) return "0x";
  return String(v ?? "").toLowerCase();
}
const typesOf = (fields) => fields.map(([name, type]) => ({ name, type }));
function draftOf(req, change = (x) => x, o = {}) {
  const spec = X.OPS[req.opType];
  const header = { ruleVersion: 12, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.maxFee || "640000000000000000", maxWork: "120000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n])]));
  const structs = new Set();
  const walk = (fields) => fields.forEach(([, t]) => { const b = t.replace(/\[\]$/, ""); if (X.STRUCTS[b] && !structs.has(b)) { structs.add(b); walk(X.STRUCTS[b]); } });
  walk(spec.body);
  const types = { EIP712Domain: typesOf([["name", "string"], ["version", "string"], ["salt", "bytes32"]]), [spec.primary]: typesOf([["header", "TxHeader"], ["body", `${spec.primary}Body`]]), TxHeader: typesOf(C.TX_HEADER), [`${spec.primary}Body`]: typesOf(spec.body) };
  for (const s of structs) types[s] = typesOf(X.STRUCTS[s]);
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", fee: o.noFee ? undefined : { maxWork: "120000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 412 }, feePayer: o.payer || { kind: "wallet", account: req.signer }, readAt: 57850 };
}
const checkOf = (req, d, o = {}) => X.checkNftDraft(d.typedData, { op: req.opType, body: req.body, principal: req.principal, signer: req.signer, networkId: NET, txId: d.txId, shownFee: o.shown || "640000000000000000", draftFee: d.fee ? d.fee.maxFee : null, now: NOW });

// ---------------------------------------------------------------- the page, as the tests drive it
function wallet(account, sign = () => "0x" + "11".repeat(32) + "22".repeat(32) + "1b") {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return sign(params); } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
function state(path, o = {}) {
  const ask = known({ ops: OPS12, [`i:${ME}`]: P, [`w:${W}`]: work(), [`wn:${W}`]: nameRead(work()), [`ws:${P}`]: [summary(work())], [`cs:${P}`]: [], [`b:${ME}`]: (100n * E).toString(), [`b:${P}`]: "0",
    [`s:${ME}`]: true, [`s:${TO}`]: true, [`n:${P}`]: "sample_creator", [`n:${OTHER_ID}`]: "", [`h:${ME}`]: [], [`rr:${ME}`]: [], [`rs:${ME}`]: [], ...(o.ask || {}) });
  return { nftPreMs: 0, path, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, now: () => NOW / 1000,
    nft: { wallet: "wallet" in o ? o.wallet : wallet(ME), account: ME, phase: "idle", msg: null, req: 0, form: o.form || {}, ask, pre: null, at: path } };
}
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(t) { A.flashed = t; } }; return A; };
const view = (S, A = actions()) => X.nftPage(S, A);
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
const DRAFT = "/api/v1/chain/id/draft", SUBMIT = "/api/v1/chain/id/submit";
const drafts = () => sent.filter(([p]) => p === DRAFT).map(([, b]) => b);
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
const signButton = (S, A = actions()) => all(view(S, A).main, "button").find((x) => /^Sign with/.test(textOf(x)));
const answer = (o = {}) => { reply[DRAFT] = (b) => [200, { read: {}, data: draftOf(b, undefined, o) }]; reply[SUBMIT] = () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }]; };

// ---------------------------------------------------------------- routes
test("the routes: works, collections, a claim and the eight screens, each served and routed", () => {
  assert.deepEqual(X.nftRoute("/nft"), { page: "/nft" });
  assert.deepEqual(X.nftRoute("/nft/work/new"), { page: "/nft/work/new" });
  assert.deepEqual(X.nftRoute("/nft/collection/new"), { page: "/nft/collection/new" });
  assert.deepEqual(X.nftRoute(`/nft/work/${W.toUpperCase().replace("0X", "0x")}`), { work: W, action: null });
  assert.deepEqual(X.nftRoute(`/nft/work/${W}/mint`), { work: W, action: "mint" });
  assert.deepEqual(X.nftRoute(`/nft/collection/${COL}`), { collection: COL });
  assert.deepEqual(X.nftRoute(`/nft/claim/${RID}`), { page: "/nft/claim", receipt: RID });
  for (const bad of ["/nfts", "/nft/", "/nft/work/0x12", `/nft/work/${W}/buy`, `/nft/work/${W}/`, `/nft/collection/${COL}/send`, "/nft/claim/"]) assert.equal(X.nftRoute(bad), null, bad);
  for (const p of ["/nft", "/nft/collection/new", "/nft/work/new", "/nft/class", "/nft/accept", "/nft/mint", "/nft/send", "/nft/burn", "/nft/claim"]) assert.ok(PAGES.has(p), `${p} is served`);
  assert.match(ROUTES_RS, /hex_of\(id, 64\)\s+&& \["", "class", "accept", "mint", "send", "burn"\]\.contains\(&action\)\s+&& !w\.ends_with\('\/'\)/);
  assert.match(ASSETS_RS, /"nft\.js" => "text\/javascript; charset=utf-8",/);
  assert.match(APP, /import \{ nftPage, isNftPath \} from "\.\/nft\.js";/);
  assert.match(APP, /if \(isNftPath\(p\)\) return nftPage\(S, A\);/);
  assert.match(APP, /if \(node && \(isAssetPath\(S\.path\) \|\| isNftPath\(S\.path\)\)\) \{/);
  // Back: an action to its work, a page to NFTs, the rest to Transactions
  assert.equal(L.backParent(`/nft/work/${W}/burn`), `/nft/work/${W}`);
  assert.equal(L.backParent(`/nft/work/${W}`), "/nft");
  assert.equal(L.backParent(`/nft/claim/${RID}`), "/nft");
  assert.equal(L.backParent("/nft/send"), "/transactions");
  assert.equal(L.backParent("/nft"), "/transactions");
});

test("the Transactions page lists the eight in Assets and NFTs while the chain runs their operations; the identity's five only with one", () => {
  const ops = (names) => (names ? { ops: names.map((name) => ({ name })) } : undefined);
  const page = (names, principal = P) => T.transactionsPage({ chain: { ...CHAIN }, chainMe: { wallet: ME }, hold: { for: ME, principal }, idv: { ops: ops(names), tx: {} } }, null);
  const group = (v) => all(v.main, "section.txp-group").find((x) => textOf(all(x, "h2")[0]) === "Assets and NFTs");
  const hrefs = (g) => all(g, "a.txp-row").map((a) => a.getAttribute("href"));
  const RUNS = ["COLLECTION_CREATE", "WORK_CREATE", "CLASS_ADD", "CREATOR_ACCEPT", "NFT_MINT", "NFT_TRANSFER", "NFT_BURN", "RECEIPT_ACCEPT"];
  const g = group(page(RUNS));
  assert.ok(g, "an Assets and NFTs group");
  const rows = all(g, "a.txp-row");
  // Your NFTs first, the page of what a wallet holds, then the eight
  assert.deepEqual(hrefs(g), ["/nft", "/nft/send", "/nft/claim", "/nft/work/new", "/nft/class", "/nft/accept", "/nft/mint", "/nft/collection/new", "/nft/burn"]);
  assert.deepEqual(rows.map((a) => textOf(all(a, "b")[0])), ["Your NFTs", "Send an NFT", "Claim NFTs sent to you", "Propose a work", "Add a kind of unit", "Accept or refuse a work", "Issue units", "Make a collection", "Burn an NFT"]);
  for (const a of rows) assert.ok(PAGES.has(a.getAttribute("href")));
  // before rule version 12 GET ops lists none of them: no group, and no
  // word of when they open; none while GET ops is unread
  assert.equal(group(page(["BALANCE_TRANSFER", "IDENTITY_CREATE"])), undefined);
  assert.equal(group(page(null)), undefined);
  // each entry by its own operation; Your NFTs goes with sending
  assert.deepEqual(hrefs(group(page(["NFT_TRANSFER", "RECEIPT_ACCEPT"]))), ["/nft", "/nft/send", "/nft/claim"]);
  assert.deepEqual(hrefs(group(page(["RECEIPT_ACCEPT"]))), ["/nft/claim"]);
  // a wallet with no identity: what it signs itself, send, claim and burn
  assert.deepEqual(hrefs(group(page(RUNS, null))), ["/nft", "/nft/send", "/nft/claim", "/nft/burn"]);
});

test("Your NFTs heads Assets and NFTs, above the created assets' entries, and says what the page shows", () => {
  const ops = (names) => ({ ops: names.map((name) => ({ name })) });
  const page = (names) => T.transactionsPage({ chain: { ...CHAIN }, chainMe: { wallet: ME }, hold: { for: ME, principal: P }, idv: { ops: ops(names), tx: {} } }, null);
  const group = (v) => all(v.main, "section.txp-group").find((x) => textOf(all(x, "h2")[0]) === "Assets and NFTs");
  const ROW12 = ["ASSET_CREATE", "ASSET_MINT", "ASSET_BURN", "COLLECTION_CREATE", "WORK_CREATE", "CLASS_ADD", "CREATOR_ACCEPT", "NFT_MINT", "NFT_TRANSFER", "NFT_BURN", "RECEIPT_ACCEPT"];
  const rows = all(group(page(ROW12)), "a.txp-row");
  assert.deepEqual(rows.slice(0, 3).map((a) => a.getAttribute("href")), ["/nft", "/asset/create", "/asset/send"]);
  assert.equal(rows.length, 13, "Your NFTs, the four asset screens and the eight NFT screens");
  assert.equal(textOf(all(rows[0], "b")[0]), "Your NFTs");
  assert.match(textOf(rows[0]), /The NFTs your wallet holds, those waiting for you to claim, and your identity's works\./);
  assert.equal(X.nftRoute("/nft").page, X.NFT_PATH, "it opens the NFTs page");
});

// ---------------------------------------------------------------- hashes, links, shares
test("a file's fingerprint is keccak-256 of its bytes, the same as the page's own", () => {
  for (const n of [0, 1, 31, 135, 136, 137, 271, 272, 300, 1000]) {
    const b = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff);
    assert.equal(X.keccakBytes(b), "0x" + C.keccak256([...b]), `${n} bytes`);
  }
  assert.equal(X.keccakBytes(new Uint8Array(0)), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  // the same over chunks of any size, and a file read a piece at a time
  const b = Uint8Array.from({ length: 1000 }, (_, i) => (i * 7) & 0xff);
  for (const cut of [1, 135, 136, 137, 500]) {
    const k = X.keccakStream();
    for (let i = 0; i < b.length; i += cut) k.update(b.subarray(i, i + cut));
    assert.equal(k.digest(), X.keccakBytes(b), `chunks of ${cut}`);
  }
});

test("a large file is fingerprinted a piece at a time, with its progress", async () => {
  const b = Uint8Array.from({ length: X.CHUNK + 1000 }, (_, i) => (i * 13) & 0xff);
  const seen = [];
  const root = await X.hashFile(new Blob([b]), (done, size) => seen.push([done, size]));
  assert.equal(root, X.keccakBytes(b));
  assert.deepEqual(seen, [[X.CHUNK, b.length], [b.length, b.length]]);
});

test("the description file: canonical JSON, and its commitment as P40 5.2 makes it", () => {
  assert.equal(X.canonicalJson({ b: 1, a: ["x", { d: null, c: "é" }] }), '{"a":["x",{"c":"é","d":null}],"b":1}');
  const nonce = "0x" + "ab".repeat(32);
  const m = X.workManifest({ nonce, title: "Dawn", description: "", fileName: "dawn.png", mediaType: "image/png", size: 3, contentRoot: "0x" + "c0".repeat(32), cidText: null, creators: [P], rightsKey: "cc0" });
  const text = X.canonicalJson(m);
  assert.match(text, /^\{"canonicalization":"JCS","creators":\["0x1d/);
  assert.match(text, /"schema":"6529\.WorkManifest\.v0"\}$/);
  assert.match(text, /"words":"Anyone may copy, show, change, sell, sample or train AI on it, with no permission needed\."/);
  // the rights words it commits are the third person's
  assert.equal(X.RIGHTS.copyright.words, "The creators keep the copyright. Holders own their units, not the right to copy the work.");
  for (const r of Object.values(X.RIGHTS)) assert.doesNotMatch(r.words, /\b(you|your)\b/i);
  const tag = [...Buffer.from(C.keccak256([...Buffer.from("6529.OffchainDoc.v1")]), "hex")];
  const cls = new Array(31).fill(0).concat([12]);
  const want = "0x" + C.keccak256([...tag, ...cls, ...Buffer.from(nonce.slice(2), "hex"), ...Buffer.from(C.keccak256([...Buffer.from(text)]), "hex")]);
  assert.equal(X.docCommitment(12, nonce, text), want);
  // a picked file, checked as its bytes against the work as the chain holds it
  const onChain = { manifestHash: want, contentRoot: "0x" + "c0".repeat(32), creators: [P], rights: { basis: "PUBLIC_DOMAIN", grants: 0x55555555 } };
  assert.deepEqual(X.checkManifest(new TextEncoder().encode(text), onChain), { ok: true, title: "Dawn", description: "", rights: X.RIGHTS.cc0.words, rightsDiffer: false });
  const MISS = "Doesn't match: this isn't the description file this work names. A copy opened and saved again in an editor may no longer match; use the file as it was first saved.";
  assert.deepEqual(X.checkManifest(text + "\n", onChain), { problem: MISS });
  assert.deepEqual(X.checkManifest(text, { ...onChain, manifestHash: "0x" + "11".repeat(32) }), { problem: MISS });
  assert.deepEqual(X.checkManifest("not json", onChain), { problem: MISS });
  // a byte-order mark, as an editor adds one: the bytes aren't the file's
  assert.deepEqual(X.checkManifest(Uint8Array.from([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(text)]), onChain), { problem: MISS });
});

test("the file the work names, but saying something else, never shows as the work's", () => {
  const nonce = "0x" + "ee".repeat(32);
  const base = { nonce, title: "Dawn", description: "", fileName: "dawn.png", mediaType: "image/png", size: 3, contentRoot: "0x" + "c0".repeat(32), cidText: null, creators: [P], rightsKey: "copyright" };
  const chainWork = { contentRoot: "0x" + "c0".repeat(32), creators: [P], rights: { basis: "COPYRIGHT", grants: 0 } };
  // a file committed as the work's own: each claim it makes is held to the work
  const as = (obj, text = X.canonicalJson(obj)) => X.checkManifest(text, { ...chainWork, manifestHash: X.docCommitment(12, nonce, text) });
  const m = X.workManifest(base);
  assert.equal(as(m).ok, true);
  // other words for the same rights: the page's own words are shown, and the difference said
  const worded = as({ ...m, license: { basis: "copyright", words: "All yours, forever." } });
  assert.deepEqual([worded.ok, worded.rights, worded.rightsDiffer], [true, X.RIGHTS.copyright.words, true]);
  const said = (r) => r.problem.replace(/^This is the description file the work names, but it says something else than the work: /, "").replace(/\. Ask the maker before you accept\.$/, "");
  assert.equal(said(as(X.workManifest({ ...base, rightsKey: "cc0" }))), "it says anyone may copy the work; the work on the chain says the creators keep the copyright");
  assert.equal(said(as(X.workManifest({ ...base, creators: [OTHER_ID] }))), "it names other creators");
  assert.equal(said(as(X.workManifest({ ...base, creators: [P, OTHER_ID] }))), "it names other creators");
  assert.equal(said(as(X.workManifest({ ...base, contentRoot: "0x" + "c1".repeat(32) }))), "it names another original file");
  assert.equal(said(as({ ...m, schema: "6529.WorkManifest.v9" })), "it is of another kind than this page reads");
  assert.equal(said(as(m, JSON.stringify(m, null, 1))), "it isn't written in the one fixed form, so another app could show it differently");
  for (const r of [as(X.workManifest({ ...base, creators: [OTHER_ID] }))]) {
    assert.equal(r.named, true);
    assert.equal(r.ok, undefined, "no title from it");
  }
});

test("IPFS links: the CID the chain takes, from what a person pastes", () => {
  const v0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
  const a = X.parseCid(v0);
  assert.match(a.hex, /^0x01701220[0-9a-f]{64}$/);
  // the same CID written as v1, with ipfs:// and a path
  const b = X.parseCid(`ipfs://${a.text}/picture.png`);
  assert.equal(b.hex, a.hex);
  assert.equal(X.cidText(a.hex), a.text);
  assert.match(a.text, /^bafy/);
  // a raw file's CIDv1 (codec 0x55), as the chain's own tests write one
  const raw = "0x01551220" + "c1".repeat(32);
  assert.equal(X.parseCid(X.cidText(raw)).hex, raw);
  assert.equal(X.parseCid("").problem, "Enter its IPFS link.");
  assert.equal(X.parseCid("https://example.org/x").problem, "That isn't an IPFS link. It starts with bafy, bafk or Qm.");
  // a sha2-512 CID: not what the chain takes
  const odd = "0x01551340" + "aa".repeat(64);
  assert.equal(X.parseCid(X.cidText(odd)).problem, "The chain takes IPFS links made with sha2-256, as most are. This one isn't.");
});

test("shares and counts as a person types them", () => {
  assert.deepEqual(X.parseShare("100"), { bps: 10000 });
  assert.deepEqual(X.parseShare("12.5%"), { bps: 1250 });
  assert.deepEqual(X.parseShare("0.01"), { bps: 1 });
  assert.equal(X.parseShare("0").problem, "More than 0%.");
  assert.equal(X.parseShare("100.01").problem, "At most 100%.");
  assert.equal(X.parseShare("1.234").problem, "A percent, with at most 2 decimal places.");
  assert.equal(X.percentText(1250), "12.5%");
  assert.equal(X.percentText(10000), "100%");
  assert.equal(X.percentText(1), "0.01%");
  assert.deepEqual(X.parseCount("1,000"), { n: 1000n });
  assert.equal(X.parseCount("1.5").problem, "Whole units only.");
  // A comma only groups thousands: 1,5 is not 15 units.
  for (const t of ["1,5", "1,50", "1,0000", "1000,000", ",5", "5,"]) assert.equal(X.parseCount(t).problem, "Whole units only.", t);
  assert.equal(X.parseCount("0").problem, "At least 1.");
  assert.equal(X.parseCount("9223372036854775808").problem, "At most 9,223,372,036,854,775,807.");
  assert.equal(X.addressWords(P), "Units go to a wallet. Choose one of the identity's wallets.");
});

// ---------------------------------------------------------------- the draft, checked
const W1 = "0x" + "01".repeat(20), W2 = "0x" + "02".repeat(20), W3 = "0x" + "03".repeat(20);
// the identities chain-api's test drafts for (its pid(1), pid(2))
const P1 = "0xa0" + "0".repeat(61) + "1", P2 = "0xa0" + "0".repeat(61) + "2";
const CID = "0x01551220" + "c1".repeat(32);
// What each screen asks for, built by the page's own functions: the same
// bodies chain-api's test sends (the_nft_screens_drafts_are_the_nodes).
const OURS = [
  X.collectionBody({ cid: null }),
  X.workBody({ collectionId: null, creators: [P1, P2], contentRoot: "0x" + "c0".repeat(32), manifestHash: "0x" + "c2".repeat(32), cid: CID, stored: true, rightsKey: "cc0", primary: [{ to: W1, bps: 9000 }, { to: W2, bps: 1000 }], resale: [{ to: W1, bps: 10000 }] }),
  X.classBody({ workId: W, role: X.ROLE.EDITION, cap: 100n, numbering: X.NUMBERING.NUMBERED, resaleBase: X.RESALE.PRICE, rateBps: 500 }),
  X.acceptBody({ workId: W, manifestHash: "0x" + "c2".repeat(32), classCount: 1, floor: 0x110 }, true),
  X.mintBody(W, 1, [{ to: W2, n: 3n }, { to: W3, n: 1n }]),
  X.sendBody(W, 1, 4n, 1n, W3),
  X.burnBody(W, 1, 0n, 2n),
  X.claimBody(RID),
];

test("the node's own drafts pass the page's check, built from the page's own bodies", () => {
  assert.equal(REAL.drafts.length, 8);
  REAL.drafts.forEach(({ request, draft }, i) => {
    const o = { op: request.opType, body: OURS[i], principal: request.principal, signer: request.signer, networkId: REAL.networkId, txId: draft.txId, shownFee: draft.fee.maxFee, draftFee: draft.fee.maxFee, now: REAL.now };
    assert.deepEqual(X.checkNftDraft(draft.typedData, o), [], request.opType);
    // the request chain-api sent is what the page sends, value for value
    for (const [n, ty] of X.OPS[request.opType].body) assert.ok(X.sameValue(ty, request.body[n], OURS[i][n]), `${request.opType} ${n}`);
  });
  // a real draft tampered with, deep inside, is refused
  const { request, draft } = REAL.drafts[1];
  const bad = (change) => { const t = JSON.parse(JSON.stringify(draft.typedData)); change(t); return X.checkNftDraft(t, { op: request.opType, body: OURS[1], principal: request.principal, signer: request.signer, networkId: REAL.networkId, txId: draft.txId, shownFee: draft.fee.maxFee, draftFee: draft.fee.maxFee, now: REAL.now }); };
  assert.deepEqual(bad((t) => { t.message.body.primarySplit[1].recipient = C.addressWord(W3); }), ["its primarySplit isn't the one you chose"]);
  assert.deepEqual(bad((t) => { t.message.body.rights.grants = 0; }), ["its rights isn't the one you chose"]);
  assert.deepEqual(bad((t) => { t.message.body.powers.push({ power: 9, holder: 1, rule: 1 }); }), ["its powers isn't the one you chose"]);
  assert.deepEqual(bad((t) => { t.message.body.creators.reverse(); }), ["its creators isn't the one you chose"]);
  assert.deepEqual(bad((t) => { t.message.body.rights.extra = 1; }), ["its rights isn't the one you chose"]);
  assert.deepEqual(bad((t) => { t.types.Share = t.types.Share.slice(0, 2); }), ["its Share type isn't the chain's"]);
  assert.deepEqual(bad((t) => { t.types.MintEntry = [{ name: "quantity", type: "uint64" }]; }), ["it defines other types: MintEntry"]);
  // the body types are chain-tx's schema rows
  assert.match(SCHEMA, /s\.insert\("Share", vec!\[\("recipientKind", u\(8\)\), \("recipient", bn\(32\)\), \("bps", u\(16\)\)\]\);/);
  assert.match(SCHEMA, /s\.insert\("MintEntry", vec!\[\("recipientKind", u\(8\)\), \("recipient", bn\(32\)\), \("quantity", u\(64\)\)\]\);/);
  assert.match(SCHEMA, /\("receiptId", bn\(32\)\), \("fee", u\(128\)\)/);
});

test("a draft's fee limit is the draft's own, and never above the one shown", () => {
  const req = { opType: "NFT_BURN", principal: null, signer: ME, body: X.burnBody(W, 1, 0n, 2n) };
  assert.deepEqual(checkOf(req, draftOf(req)), []);
  assert.deepEqual(checkOf(req, draftOf(req, undefined, { maxFee: "700000000000000000" })), ["its fee limit is above the one shown"]);
  assert.deepEqual(checkOf(req, draftOf(req, undefined, { noFee: true })), ["its fee limit isn't the one it gave"]);
  assert.deepEqual(checkOf(req, draftOf(req, (t) => { t.message.header.principal = P; })), ["it is for an identity, not this wallet"]);
  assert.deepEqual(checkOf(req, draftOf(req, (t) => { t.message.body.quantity = "3"; })), ["its quantity isn't the one you chose"]);
  const claim = { opType: "RECEIPT_ACCEPT", principal: null, signer: ME, body: X.claimBody(RID) };
  assert.deepEqual(checkOf(claim, draftOf(claim, (t) => { t.message.body.fee = "1"; })), ["its fee isn't the one you chose"]);
});

// ---------------------------------------------------------------- refusals in plain words
test("each value rule version 12 doesn't open, and each refusal, in plain words, never a code", () => {
  const e = (m) => ({ status: 422, data: { error: { code: "inadmissible", message: m } } });
  const at = (field, item = 0) => (field << 16) | item;
  assert.equal(X.nftRefusal(e(`0x010A BAD_ENUM, detail ${at(12, 1)}`), { op: "WORK_CREATE", body: { powers: [{ power: 9, holder: 1, rule: 1 }] } }), "Powers that let someone take back, freeze or recover a holder's units are not offered. Nothing was changed.");
  assert.equal(X.nftRefusal(e(`0x010A BAD_ENUM, detail ${at(12, 1)}`), { op: "WORK_CREATE", body: { powers: [{ power: 1, holder: 3, rule: 0 }] } }), "For now a power is held by the first creator or by the work's controller. Nothing was changed.");
  assert.equal(X.nftRefusal(e(`0x010A BAD_ENUM, detail ${at(11)}`), { op: "WORK_CREATE", body: {} }), "A rights statement is copyright, a license, a law, the public domain, a contract, or not stated. Nothing was changed.");
  assert.equal(X.nftRefusal(e(`0x010A BAD_ENUM, detail ${at(1)}`), { op: "COLLECTION_CREATE", body: { conservationTier: 4 } }), "This is not a conservation tier. Nothing was changed.");
  assert.equal(X.nftRefusal(e(`0x010A BAD_ENUM, detail ${at(1)}`), { op: "COLLECTION_CREATE", body: { conservationTier: 1 } }), `${X.TIER_WORDS} Nothing was changed.`);
  assert.equal(X.nftRefusal(e(`0x010A BAD_ENUM, detail ${at(2)}`), { op: "CLASS_ADD", body: { role: 8 } }), "An open edition is sold in a timed sale, which opens in a later release. Nothing was changed.");
  assert.equal(X.nftRefusal(e(`0x010A BAD_ENUM, detail ${at(7)}`), { op: "NFT_TRANSFER", body: {} }), "Units sent to a wallet that has never signed wait for it to claim them, by themselves. There's no other way to send them. Nothing was changed.");
  assert.equal(X.nftRefusal(e("0x341B RECEIPT_LIMIT, detail 196609"), { op: "NFT_MINT" }), "Too many sends are waiting to be claimed, by that wallet or from this one. Wait until some are claimed or come back. Nothing was changed.");
  assert.equal(X.nftRefusal(e("0x3425 SPLIT_UNSIGNED, detail 917505"), { op: "WORK_CREATE" }), "A wallet in the payment split hasn't signed on the 6529 chain. Use wallets that have. Nothing was changed.");
  assert.equal(X.nftRefusal(e("0x3423 RECEIPT_EXPIRED, detail 65536"), { op: "RECEIPT_ACCEPT" }), "The time to claim these ran out. They go back to the wallet that sent them. Nothing was changed.");
  // one with no words kept: no code, no name
  const other = X.nftRefusal(e("0x7777 SOMETHING_NEW, detail 1"), { op: "NFT_MINT" });
  assert.equal(other, "The chain refused it. Nothing was changed.");
  assert.equal(X.nftRefusal({ status: 422, data: { error: { code: "not_admitted", message: "rule version 11 doesn't run operation 0x1405 version 1" } } }), "The chain's rules don't run this change yet, so nothing was changed.");
  // every reason is plain: no code, no spec term
  for (const w of Object.values(X.OPEN_REASONS)) assert.doesNotMatch(w, /0x|[A-Z]{3,}_|MUSEUM|PRIMARY|NEW_HIGH/, w);
});

// ---------------------------------------------------------------- make a collection
test("make a collection: an identity's, the create cost beside the fee, then the node", async () => {
  serve(); answer();
  const S = state("/nft/collection/new");
  const A = actions();
  assert.match(textOf(view(S, A).main), /^Make a collection\. A collection groups works your identity makes\./);
  await settle();
  const t = words(S);
  assert.match(t, /A new collection is made, controlled by your identity\./);
  assert.match(t, /Fee: about 0\.28 \$fake6529, at most 0\.64\. Paid by this wallet \(100\.00 \$fake6529 in this wallet\)\./);
  assert.match(t, /Making a collection also costs 5\.00 \$fake6529, taken from this wallet/);
  assert.match(t, /When the network moves from \$fake6529 to \$6529, collections and their works made before then can only be burned\./);
  assert.match(t, new RegExp(X.TIER_WORDS.replace(/\./g, "\\.")));
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "COLLECTION_CREATE", principal: P, signer: ME, body: { conservationTier: 3, delayDays: 0, bans: [], metadataCid: "0x" } });
  assert.equal(signsOf(S.nft.wallet).length, 1);
  assert.equal(A.went, "/chain/tx/0x" + "7e".repeat(32));
  // a details link, checked as the chain checks it
  const bad = state("/nft/collection/new", { form: { cid: "not-a-cid" } });
  assert.match(words(bad), /That isn't an IPFS link\./);
  assert.ok(signButton(bad).hasAttribute("disabled"));
  // no identity: says so, links Create an identity
  const none = state("/nft/collection/new", { ask: { [`i:${ME}`]: null } });
  assert.match(words(none), /Making a collection needs an identity, and this wallet isn't in one\./);
});

// ---------------------------------------------------------------- propose a work
const NONCE = "0x" + "ab".repeat(32);
const FILE = { name: "dawn.png", type: "image/png", size: 3, root: "0x" + "c0".repeat(32) };
const workFormOf = (o = {}) => ({ title: "Dawn", description: "First light", stored: "elsewhere", others: [], collection: "", nonce: NONCE, rights: "cc0", file: FILE, primary: [{ to: ME, pct: "100" }], resale: [{ to: ME, pct: "100" }], sameResale: true, ...o });

test("propose a work: its description file's fingerprint, its creators, its rights and its splits, then the node", async () => {
  serve(); answer();
  const S = state("/nft/work/new", { form: workFormOf() });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /A draft of “Dawn” is made, with your identity as its creator\. It opens once your identity accepts it, within 30 days\. First, add its kinds of units\./);
  assert.match(t, /dawn\.png: fingerprint 0xc0c0…c0c0\. The file stays on this computer; only its fingerprint goes on the chain\./);
  assert.match(t, /Nothing in a draft can be changed later\./);
  // Sign stays off until the description file is saved
  assert.match(t, /Save the description file before you sign\./);
  assert.ok(signButton(S, A).hasAttribute("disabled"));
  // a browser that can't say the file was written: the download starts, and the tick confirms it
  const host = globalThis.window || globalThis;
  const saveButton = () => all(view(S, A).main, "button").find((b) => textOf(b) === "Save the description file");
  delete host.showSaveFilePicker;
  saveButton().click();
  await settle();
  assert.match(words(S), /Save the description file before you sign\./, "a download nobody confirmed doesn't count");
  assert.ok(signButton(S, A).hasAttribute("disabled"));
  // a cancelled picker
  host.showSaveFilePicker = async () => { throw Object.assign(new Error("cancelled"), { name: "AbortError" }); };
  saveButton().click();
  await settle();
  assert.match(words(S), /You cancelled the save\./);
  // one that writes the file and says so: saved
  const wrote = [];
  host.showSaveFilePicker = async () => ({ createWritable: async () => ({ write: async (x) => { wrote.push(x); }, close: async () => {} }) });
  saveButton().click();
  await settle();
  delete host.showSaveFilePicker;
  assert.equal(wrote.length, 1);
  assert.doesNotMatch(words(S), /Save the description file before you sign\./);
  // rule N-X: before the switch, what it does to a work made now
  assert.match(t, /When the network moves from \$fake6529 to \$6529, works and their units made before then can only be burned\. Nobody can send them, issue more or add to them\./);
  assert.match(t, /Proposing a work also costs 2\.00 \$fake6529/);
  signButton(S, A).click();
  await settle();
  const body = drafts().at(-1).body;
  const manifest = X.canonicalJson(X.workManifest({ nonce: NONCE, title: "Dawn", description: "First light", fileName: "dawn.png", mediaType: "image/png", size: 3, contentRoot: FILE.root, cidText: null, creators: [P], rightsKey: "cc0" }));
  assert.equal(body.manifestHash, X.docCommitment(12, NONCE, manifest));
  // the file as saved is the file signed: a change to the title asks for it again
  assert.equal(S.nft.form.savedOf, undefined, "the form starts over after the press");
  assert.equal(body.contentRoot, FILE.root);
  assert.deepEqual(body.creators, [P]);
  assert.equal(body.storageGrade, 2);
  assert.equal(body.conservationTier, 3);
  assert.deepEqual(body.rights, { basis: 4, licensor: Z, fromMs: "0", toMs: "0", instrument: Z, grants: 0x55555555, widenMask: 0 });
  assert.deepEqual(body.powers, [{ power: 1, holder: 1, rule: 1 }, { power: 2, holder: 1, rule: 1 }]);
  assert.deepEqual(body.primarySplit, [{ recipientKind: 2, recipient: C.addressWord(ME), bps: 10000 }]);
  assert.deepEqual(body.resaleSplit, body.primarySplit);
  assert.equal(signsOf(S.nft.wallet).length, 1);
});

test("propose a work: a split wallet that never signed, shares that don't add up, and no rights each keep Sign off", async () => {
  serve(); answer();
  const unsigned = state("/nft/work/new", { ask: { [`s:${TO}`]: false }, form: workFormOf({ primary: [{ to: ME, pct: "90" }, { to: TO, pct: "10" }] }) });
  assert.match(words(unsigned), /0x91c2…4b2e hasn't signed on the 6529 chain, so it can't be paid from a split\. Use a wallet that has\./);
  assert.ok(signButton(unsigned).hasAttribute("disabled"));
  const sum = state("/nft/work/new", { form: workFormOf({ primary: [{ to: ME, pct: "90" }] }) });
  assert.match(words(sum), /The shares add up to 90%\. They must add up to 100%\./);
  assert.ok(signButton(sum).hasAttribute("disabled"));
  const rights = state("/nft/work/new", { form: workFormOf({ rights: undefined }) });
  assert.ok(signButton(rights).hasAttribute("disabled"));
  // another creator by handle; one with no identity is said so
  const two = state("/nft/work/new", { ask: { "bh:fiction_a": OTHER_ID, "bh:no_such_one": null }, form: workFormOf({ others: ["fiction_a", "no_such_one"] }) });
  assert.match(words(two), /No identity has that handle\./);
  // the connected wallet signs this very change: a split to it is fine whatever the node says of it
  const self = state("/nft/work/new", { ask: { [`s:${ME}`]: false }, form: workFormOf() });
  assert.doesNotMatch(words(self), /can't be paid from a split/);
  const ok = state("/nft/work/new", { ask: { "bh:fiction_a": OTHER_ID }, form: workFormOf({ others: ["fiction_a"] }) });
  view(ok);
  await settle();
  assert.match(words(ok), /with 2 creators\. It opens once each creator accepts it/);
});

// ---------------------------------------------------------------- add a kind of unit
test("add a kind of unit: the original once, an open edition not yet and why, and what the body says", async () => {
  serve(); answer();
  const draft = work({ status: "DRAFT", classCount: 1, hasOriginal: true, accepted: "0", classes: [kind(1, { role: "ORIGINAL", cap: "1", minted: "0" })] });
  const S = state(`/nft/work/${W}/class`, { ask: { [`w:${W}`]: draft }, form: {} });
  const A = actions();
  const v = view(S, A);
  const radios = all(v.main, "label.radio");
  const original = radios.find((r) => /^The original/.test(textOf(r)));
  assert.ok(all(original, "input")[0].hasAttribute("disabled"));
  assert.match(textOf(original), /This work has its original already\./);
  const open = radios.find((r) => /^Open edition/.test(textOf(r)));
  assert.ok(all(open, "input")[0].hasAttribute("disabled"));
  assert.match(textOf(open), /An open edition is sold in a timed sale, which opens in a later release\./);
  S.nft.form.cap = "50";
  view(S, A);
  await settle();
  assert.match(words(S), /gets kind 2: edition of 50 numbered units\. Nothing is issued yet\. Each creator accepts the work with its kinds of units as they stand then\./);
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1).body, X.classBody({ workId: W, role: 7, cap: 50n, numbering: 2, resaleBase: 0, rateBps: 0 }));
  // another identity's draft: only its maker adds kinds
  const theirs = state(`/nft/work/${W}/class`, { ask: { [`w:${W}`]: { ...draft, maker: OTHER_ID } } });
  assert.match(words(theirs), /Only the identity that proposed this draft can add kinds of units to it\./);
});

test("while signing, the form is still and the table is what is being signed", async () => {
  serve(); answer();
  let release;
  const slow = wallet(ME, () => new Promise((r) => { release = r; }));
  const S = state(`/nft/work/${W}/class`, { wallet: slow, ask: { [`w:${W}`]: work() }, form: { role: "7", numbering: "2", resale: "0", cap: "50" } });
  const A = actions();
  view(S, A);
  await settle();
  signButton(S, A).click();
  await settle();
  assert.equal(S.nft.phase, "signing");
  S.nft.form.cap = "60";
  const v = view(S, A);
  for (const i of all(v.main, "input")) assert.ok(i.hasAttribute("disabled"), "every field still");
  const table = textOf(all(v.main, "table.idchecktab")[0]);
  assert.match(table, /cap 50/);
  assert.doesNotMatch(table, /cap 60/);
  release("0x" + "11".repeat(32) + "22".repeat(32) + "1b");
  await settle();
});

test("fees that went up, and a draft that doesn't say its fee, never reach the wallet", async () => {
  serve();
  let calls = 0;
  reply[DRAFT] = (b) => { calls++; return [200, { read: {}, data: draftOf(b, undefined, calls === 1 ? {} : { maxFee: "900000000000000000" }) }]; };
  const S = state("/nft/burn", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: false, quantity: "3", locked: "0" }], [`w:${W}`]: work({ classes: [kind(1, { numbering: "POOLED" })] }) }, form: { quantity: "2" } });
  view(S);
  await settle();
  signButton(S).click();
  await settle();
  assert.equal(signsOf(S.nft.wallet).length, 0);
  assert.match(S.nft.msg, /^Fees went up while you filled this in\. The fee can now be as much as 0\.90 \$fake6529\./);
  serve();
  let n = 0;
  reply[DRAFT] = (b) => { n++; return [200, { read: {}, data: draftOf(b, undefined, n === 1 ? {} : { noFee: true }) }]; };
  const S2 = state("/nft/burn", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: false, quantity: "3", locked: "0" }], [`w:${W}`]: work({ classes: [kind(1, { numbering: "POOLED" })] }) }, form: { quantity: "2" } });
  view(S2);
  await settle();
  signButton(S2).click();
  await settle();
  assert.equal(signsOf(S2.nft.wallet).length, 0);
  assert.match(S2.nft.msg, /it never reached MetaMask: its fee limit isn't the one it gave\. Nothing was changed\.$/);
});

// ---------------------------------------------------------------- accept or refuse
test("accept or refuse: everything accepted shown, no answer chosen for you, and the body from the work's own read", async () => {
  serve(); answer();
  const draft = work({ status: "DRAFT", maker: OTHER_ID, creators: [OTHER_ID, P], accepted: "1", classCount: 1, classes: [kind(1, { resale: { base: "PRICE", rateBps: 500 } })], resaleSplit: [{ recipient: TO, bps: 10000 }] });
  const S = state("/nft/accept", { ask: { [`ws:${P}`]: [summary(draft)], [`w:${W}`]: draft } });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /names your identity as a creator\. Accepting signs everything below, for good\./);
  // the rights, both splits, each kind's royalty, where the file is kept
  assert.match(t, /Rights Free for anyone to use\. Anyone may copy, show, change, sell, sample or train AI on it, with no permission needed\./);
  assert.match(t, /Resale pays 0x91c2…4b2e 100%/);
  assert.match(t, /Kind 1: Edition of 100, numbered\. A resale pays 5% of the price to the resale split\./);
  assert.match(t, /The original file Elsewhere; only its fingerprint is on the chain\./);
  assert.match(t, /1 of 2 creators have accepted\. Still to accept: @sample_creator\.|1 of 2 creators have accepted\./);
  // nothing chosen: Sign off; Accept needs the terms read
  assert.ok(signButton(S, A).hasAttribute("disabled"));
  S.nft.form.accept = "yes";
  view(S, A);
  await settle();
  assert.ok(signButton(S, A).hasAttribute("disabled"), "Sign off until the terms are read");
  assert.match(words(S), /You haven't checked the description file\. Accepting signs its title and words as they are\./);
  assert.match(words(S), /Your identity accepts the work, and it opens: its units can be issued from then on\./);
  S.nft.form.seenOf = X.acceptTerms(draft);
  view(S, A);
  await settle();
  assert.ok(!signButton(S, A).hasAttribute("disabled"), "Sign opens once the terms are read");
  // the maker adds a kind while the screen is open: the tick no longer holds
  const grown = { ...draft, classCount: 2, classes: [...draft.classes, kind(2, { cap: "5" })] };
  S.nft.ask[`w:${W}`] = { at: Date.now(), value: grown };
  assert.ok(signButton(S, A).hasAttribute("disabled"), "a change to the terms clears the tick");
  S.nft.ask[`w:${W}`] = { at: Date.now(), value: draft };
  view(S, A);
  await settle();
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "CREATOR_ACCEPT", principal: P, signer: ME, body: { workId: W, manifestHash: "0x" + "c2".repeat(32), classCount: 1, floor: 0x110, accept: 1 } });
  // refuse: said, and the body says so
  serve(); answer();
  const no = state("/nft/accept", { ask: { [`ws:${P}`]: [summary(draft)], [`w:${W}`]: draft }, form: { accept: "no" } });
  assert.ok(all(view(no).main, "label.radio").some((r) => textOf(r) === "Refuse and delete this draft for every creator"));
  view(no);
  await settle();
  assert.match(words(no), /Refusing deletes the draft for every creator\./);
  assert.match(words(no), /The draft is deleted\. Nothing of it stays, and no units of it can be issued\./);
  // nothing to accept
  const none = state("/nft/accept", { ask: { [`ws:${P}`]: [] } });
  assert.match(words(none), /No draft waits for your identity to accept it\./);
  // a creator who accepted: where things stand, Accept off, nothing chosen, and Sign off until Refuse is chosen
  const done = work({ status: "DRAFT", maker: OTHER_ID, creators: [OTHER_ID, P], accepted: "2", classCount: 1 });
  const again = state(`/nft/work/${W}/accept`, { ask: { [`w:${W}`]: done } });
  view(again);
  await settle();
  assert.match(words(again), /Your identity accepted this draft\. It opens once identity 0x2e2e…2e2e accepts\. You can still refuse it, which deletes it for every creator\./);
  const acceptRadio = all(view(again).main, "label.radio").find((r) => /^Accept it as it stands/.test(textOf(r)));
  assert.ok(all(acceptRadio, "input")[0].hasAttribute("disabled"));
  assert.ok(all(view(again).main, "input").filter((i) => i.getAttribute("type") === "radio").every((i) => !i.checked && !i.hasAttribute("checked")), "nothing chosen");
  assert.ok(signButton(again).hasAttribute("disabled"));
  // its page calls the button what it does
  const page = state(`/nft/work/${W}`, { ask: { [`w:${W}`]: done } });
  assert.ok(all(view(page).main, "a.btn").some((a) => textOf(a) === "Refuse this draft" && a.getAttribute("href") === `/nft/work/${W}/accept`));
  // no kinds yet: nothing can be signed
  const empty = state(`/nft/work/${W}/accept`, { ask: { [`w:${W}`]: { ...draft, classCount: 0, classes: [] } } });
  assert.match(words(empty), /This draft has no kinds of units yet\. Its maker adds them before anyone accepts\./);
});

test("checking a work's files: the description file's title, and the original file, here", async () => {
  const nonce = "0x" + "cd".repeat(32);
  const text = X.canonicalJson(X.workManifest({ nonce, title: "Dawn", description: "First light", fileName: "dawn.png", mediaType: "image/png", size: 3, contentRoot: FILE.root, cidText: null, creators: [OTHER_ID, P], rightsKey: "copyright" }));
  const hash = X.docCommitment(12, nonce, text);
  const draft = work({ status: "DRAFT", maker: OTHER_ID, creators: [OTHER_ID, P], accepted: "1", manifestHash: hash, contentRoot: FILE.root, rights: { basis: "COPYRIGHT", licensor: null, fromMs: 0, toMs: 0, instrument: null, grants: 0, widenMask: 0 } });
  const S = state(`/nft/work/${W}/accept`, { ask: { [`w:${W}`]: draft }, form: { accept: "yes" } });
  S.nft.checks = { [W]: { manifest: X.checkManifest(text, draft), original: { ok: true, name: "dawn.png" } } };
  view(S);
  await settle();
  const t = words(S);
  assert.match(t, /Matches\. Title: “Dawn”\. First light Rights: The creators keep the copyright\./);
  assert.match(t, /Matches: dawn\.png is this work's original file\./);
  assert.doesNotMatch(t, /You haven't checked the description file/);
  // the checked title names the work, marked as from that file
  const P2 = state(`/nft/work/${W}`, { ask: { [`w:${W}`]: draft } });
  P2.nft.checks = S.nft.checks;
  assert.match(words(P2), /^“Dawn” \(from its description file\)\. /);
  // a file that isn't it
  S.nft.checks[W] = { manifest: X.checkManifest(text.replace("Dawn", "Dusk"), draft), original: { ok: false, name: "other.png" } };
  assert.match(words(S), /Doesn't match: this isn't the description file this work names\./);
  assert.match(words(S), /Doesn't match: other\.png isn't this work's original file\./);
  // the file the draft names, saying other rights: said plainly, no title, and Accept warns
  const cc0 = X.canonicalJson(X.workManifest({ nonce, title: "Dawn", description: "", fileName: "dawn.png", mediaType: "image/png", size: 3, contentRoot: FILE.root, cidText: null, creators: [OTHER_ID, P], rightsKey: "cc0" }));
  const other = { ...draft, manifestHash: X.docCommitment(12, nonce, cc0) };
  const T2 = state(`/nft/work/${W}/accept`, { ask: { [`w:${W}`]: other }, form: { accept: "yes" } });
  T2.nft.checks = { [W]: { manifest: X.checkManifest(cc0, other) } };
  view(T2);
  await settle();
  assert.match(words(T2), /This is the description file the work names, but it says something else than the work: it says anyone may copy the work; the work on the chain says the creators keep the copyright\. Ask the maker before you accept\./);
  assert.match(words(T2), /The description file and the work disagree\. Accepting signs the file as it is\./);
  assert.doesNotMatch(words(T2), /“Dawn”/);
});

// ---------------------------------------------------------------- issue
test("issue units: to wallets, at most what's left, a wallet that never signed told it's held, then the node", async () => {
  serve(); answer();
  const S = state("/nft/mint", { ask: { [`s:${TO}`]: false }, form: { to: [{ to: ME, n: "2" }, { to: TO, n: "1" }] } });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /3 numbered units of kind 1, edition of 100, are issued: 2 to this wallet, 1 to 0x91c2…4b2e\. 87 are left to issue after this\./);
  assert.match(t, /0x91c2…4b2e hasn't signed anything on the 6529 chain yet, so this is held until they claim it\. It comes back to this wallet after 30 days, on or soon after [^,]+, if they don't\./);
  // the wallet's table names each recipient
  assert.match(textOf(all(view(S, A).main, "table.idchecktab")[0]), /recipient ends 4b2e the wallet 0x91c2…4b2e/);
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1).body, X.mintBody(W, 1, [{ to: ME, n: 2n }, { to: TO, n: 1n }]));
  // the connected wallet signs this very issue: never told its own units are held
  const self = state("/nft/mint", { ask: { [`s:${ME}`]: false }, form: { to: [{ to: ME, n: "1" }] } });
  assert.doesNotMatch(words(self), /held until they claim it/);
  // more than 16 numbered units at once; more than is left
  const many = state("/nft/mint", { form: { to: [{ to: ME, n: "17" }] } });
  assert.match(words(many), /At most 16 numbered units in one go\. Issue the rest in another\./);
  const over = state("/nft/mint", { ask: { [`w:${W}`]: work({ classes: [kind(1, { numbering: "POOLED", minted: "99" })] }) }, form: { to: [{ to: ME, n: "2" }] } });
  assert.match(words(over), /Up to 1, what's left of this kind to issue\./);
  // the MINT power is another identity's
  const theirs = state("/nft/mint", { ask: { [`w:${W}`]: work({ creators: [OTHER_ID] }) } });
  assert.match(words(theirs), /Only the identity that holds the power to issue this work's units can issue them/);
});

// ---------------------------------------------------------------- send, burn
test("send: a numbered unit this wallet holds, to a wallet that never signed: held until they claim it, back after 30 days", async () => {
  serve(); answer();
  const units = [{ serial: "4", status: "HELD", lockRef: null }, { serial: "5", status: "HELD", lockRef: "0x" + "11".repeat(32) }];
  const S = state("/nft/send", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: true, quantity: "2", locked: "1" }], [`u:${ME}:${W}:1`]: units, [`s:${TO}`]: false }, form: { to: TO } });
  const A = actions();
  const v = view(S, A);
  // a listed unit can't move
  assert.deepEqual(all(v.main, "option").filter((o) => /^#/.test(textOf(o))).map(textOf), ["#4 of 100"]);
  // the picker names the work by who made it, not by hex alone
  assert.match(textOf(all(v.main, "option")[0]), /^A work by @sample_creator, made [^·]+ · 0xc3c3…c3c3, kind 1: 2 units$/);
  await settle();
  const t = words(S);
  assert.match(t, /0x91c2…4b2e hasn't signed anything on the 6529 chain yet, so this is held until they claim it\. It comes back to you after 30 days, on or soon after [^,]+, if they don't\./);
  assert.match(t, /Held until they claim it; it comes back to you after 30 days\./);
  assert.match(t, /Unit #4 of this work is held for 0x91c2…4b2e until they claim it\. If they don't within 30 days, it comes back to this wallet on or soon after /);
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "NFT_TRANSFER", principal: null, signer: ME, body: { workId: W, classIndex: 1, serial: "4", quantity: "1", recipientKind: 2, recipient: C.addressWord(TO), asReceipt: 0, fee: "0" } });
  // to a wallet that has signed: at once
  const now = state("/nft/send", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: true, quantity: "2", locked: "1" }], [`u:${ME}:${W}:1`]: units }, form: { to: TO } });
  view(now);
  await settle();
  assert.match(words(now), /Unit #4 of this work goes to 0x91c2…4b2e at once\./);
  // a wallet with nothing to pay the fee hears of it first
  const broke = state("/nft/send", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: true, quantity: "2", locked: "1" }], [`u:${ME}:${W}:1`]: units, [`b:${ME}`]: "0" } });
  assert.match(words(broke), /The fee is paid in \$fake6529 from this wallet, and it holds none\. Send it a little from another wallet first\./);
  // to an identity: refused in words
  const id = state("/nft/send", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: true, quantity: "2", locked: "1" }], [`u:${ME}:${W}:1`]: units }, form: { to: P } });
  assert.match(words(id), /Units go to a wallet\. Choose one of the identity's wallets\./);
});

test("burn: counted units, at most what this wallet can move", async () => {
  serve(); answer();
  const S = state("/nft/burn", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: false, quantity: "3", locked: "1" }], [`w:${W}`]: work({ classes: [kind(1, { numbering: "POOLED" })] }) }, form: { quantity: "3" } });
  assert.match(words(S), /This wallet holds 2 units it can move\./);
  S.nft.form.quantity = "2";
  view(S);
  await settle();
  assert.match(words(S), /2 units of this work are destroyed for good\. This wallet keeps 0 units of this kind\./);
  signButton(S).click();
  await settle();
  assert.deepEqual(drafts().at(-1).body, { workId: W, classIndex: 1, serial: "0", quantity: "2" });
});

test("a retired work: its units can only be burned, and the page says so truly", async () => {
  serve(); answer();
  const old = work({ retired: true, classes: [kind(1, { numbering: "POOLED" })] });
  const hold = [{ workId: W, classIndex: 1, numbered: false, quantity: "3", locked: "0" }];
  const burn = state("/nft/burn", { ask: { [`h:${ME}`]: hold, [`w:${W}`]: old }, form: { quantity: "1" } });
  view(burn);
  await settle();
  assert.match(words(burn), /This work was made while the network ran on \$fake6529, so its units can only be burned now\./);
  signButton(burn).click();
  await settle();
  assert.deepEqual(drafts().at(-1).body, { workId: W, classIndex: 1, serial: "0", quantity: "1" });
  const send = state("/nft/send", { ask: { [`h:${ME}`]: hold, [`w:${W}`]: old }, form: { quantity: "1", to: TO } });
  assert.match(words(send), /its units can only be burned now\./);
  assert.ok(signButton(send).hasAttribute("disabled"));
  const page = state(`/nft/work/${W}`, { ask: { [`h:${ME}`]: hold, [`w:${W}`]: old } });
  assert.deepEqual(all(view(page).main, "a.btn").map((a) => a.getAttribute("href")), [`/nft/work/${W}/burn`]);
  assert.doesNotMatch(words(page), /nothing more can be done/);
});

// ---------------------------------------------------------------- claim
test("claim: what waits for this wallet, said plainly that it needs a little $fake6529 from someone, then the node", async () => {
  serve(); answer();
  const S = state(`/nft/claim/${RID}`, { ask: { [`rr:${ME}`]: [receipt()] } });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Claim NFTs sent to you\. Units sent to this wallet before it ever signed wait for it to claim them\. Claiming costs a small fee in \$fake6529, paid by this wallet, and from then on what is sent to it lands at once\./);
  assert.match(t, /Unit #4 of a work by @sample_creator, made [^·]+ · 0xc3c3…c3c3, kind 1, from 0x91c2…4b2e\./);
  assert.match(t, /Claiming needs a little \$fake6529 in this wallet to pay its fee\./);
  signButton(S, A).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "RECEIPT_ACCEPT", principal: null, signer: ME, body: { receiptId: RID, fee: "0" } });
  // a wallet with none: who to ask, and Sign stays off
  const broke = state(`/nft/claim/${RID}`, { ask: { [`rr:${ME}`]: [receipt()], [`b:${ME}`]: "0" } });
  view(broke);
  await settle();
  assert.match(words(broke), /Claiming needs a little \$fake6529 in this wallet to pay its fee, and it holds none\. Ask the sender, or anyone you know on the chain, to send it some first\./);
  assert.ok(signButton(broke).hasAttribute("disabled"));
  assert.doesNotMatch(words(broke), /drip|faucet|free \$/i);
  // a work made while the network ran on $fake6529: these can't be claimed now
  const old = state(`/nft/claim/${RID}`, { ask: { [`rr:${ME}`]: [receipt()], [`w:${W}`]: work({ retired: true }) } });
  assert.match(words(old), /This work was made while the network ran on \$fake6529, so these can't be claimed now\. They go back to the sender\./);
  assert.ok(signButton(old).hasAttribute("disabled"));
  assert.equal(X.nftRefusal({ status: 422, data: { error: { code: "inadmissible", message: "0x3411 WORK_RETIRED, detail 65536" } } }, { op: "RECEIPT_ACCEPT" }),
    "This work was made while the network ran on $fake6529, so these can't be claimed now. They go back to the sender. Nothing was changed.");
  // its time ran out
  const late = state(`/nft/claim/${RID}`, { ask: { [`rr:${ME}`]: [receipt({ expiresMs: NOW - 1 })] } });
  assert.match(words(late), /The time to claim these ran out on .*\. They go back to 0x91c2…4b2e\./);
  assert.ok(signButton(late).hasAttribute("disabled"));
});

// ---------------------------------------------------------------- the pages
test("a work's page: draft or open, its creators by handle, its kinds and its splits, and what this wallet can do", () => {
  const S = state(`/nft/work/${W}`, { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: true, quantity: "1", locked: "0" }] } });
  const t = words(S);
  assert.match(t, /^A work by @sample_creator, made [^.]+\. An open work\. Its units can be issued and sent\./);
  assert.match(t, /@sample_creator/);
  assert.match(t, /Kind 1: Edition of 100, numbered\. 10 issued\./);
  assert.match(t, /First sale pays 0x7a3f…c91e 100%/);
  assert.match(t, /Rights Free for anyone to use/);
  const hrefs = all(view(S).main, "a.btn").map((a) => a.getAttribute("href"));
  assert.deepEqual(hrefs, [`/nft/work/${W}/class`, `/nft/work/${W}/mint`, `/nft/work/${W}/send`, `/nft/work/${W}/burn`]);
  for (const h of hrefs) assert.ok(X.isNftPath(h));
  const draft = state(`/nft/work/${W}`, { ask: { [`w:${W}`]: work({ status: "DRAFT", creators: [P, OTHER_ID], accepted: "1" }) } });
  assert.match(words(draft), /^A draft work by @sample_creator, proposed [^.]+\. A draft\. It opens once each creator accepts it: 1 of 2 have\./);
  assert.match(words(draft), /Check its files/);
  assert.match(words(state(`/nft/work/${W}`, { ask: { [`w:${W}`]: null } })), /No work with this ID is on the chain\./);
});

test("/nft: what this wallet holds, what waits for it, what it sent that waits, and its identity's drafts to accept", () => {
  const draft = work({ workId: "0x" + "c4".repeat(32), status: "DRAFT", maker: OTHER_ID, creators: [OTHER_ID, P], accepted: "1" });
  const S = state("/nft", { ask: { [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: true, quantity: "2", locked: "0" }], [`rr:${ME}`]: [receipt()], [`rs:${ME}`]: [receipt({ sender: ME, recipient: TO, serial: "0", quantity: "3" })], [`ws:${P}`]: [summary(work()), summary(draft)] } });
  const t = words(S);
  assert.match(t, /This wallet holds A work by @sample_creator, made [^·]+ · 0xc3c3…c3c3 ?, kind 1: 2 units, numbered/);
  assert.match(t, /Waiting for you to claim Unit #4 of a work by @sample_creator, made [^·]+ · 0xc3c3…c3c3, kind 1, from 0x91c2…4b2e\./);
  assert.match(t, /Sent and waiting to be claimed 3 units of a work by @sample_creator, made [^·]+ · 0xc3c3…c3c3, to 0x91c2…4b2e\. Comes back to this wallet on /);
  assert.match(t, /A draft work by identity 0x2e2e…2e2e, proposed [^·]+ · 0xc4c4…c4c4 ?: a draft\. Waiting for your identity to accept it\./);
  assert.ok(all(view(S).main, "a").some((a) => a.getAttribute("href") === `/nft/claim/${RID}`));
});

test("a long list shows its first 50, and names each work from one read a session", () => {
  const many = Array.from({ length: 60 }, (_, i) => ({ workId: W, classIndex: i + 1, numbered: false, quantity: "1", locked: "0" }));
  const S = state("/nft", { ask: { [`h:${ME}`]: many } });
  const v = view(S);
  assert.equal(all(all(v.main, "ul.list")[0], "li").length, 50);
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Show all 60"));
  // the send picker says it is cut, and where the rest are
  assert.match(words(state("/nft/send", { ask: { [`h:${ME}`]: many } })), /50 of 60 shown\. Open a work's page to send the others\./);
  // the name of a work is the read that lasts (wn:), not the 10-second work read
  assert.match(words(S), /A work by @sample_creator, made /);
});

test("before rule version 12 nothing can be signed, and the page says why", () => {
  const S = state("/nft/send", { ask: { ops: { ...OPS12, ops: [{ name: "BALANCE_TRANSFER" }] } } });
  assert.match(words(S), /^NFTs\. The chain doesn't run the 6529 NFT yet, so nothing can be signed here\./);
  assert.equal(signButton(S), undefined);
});

// ---------------------------------------------------------------- after the press: the transaction's page and records
// `more`: other reads the node answers, by path, each its `data`
function txPage(t, more = {}) {
  const S = { path: `/chain/tx/${t.id}`, search: "", chain: STORY.chain, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push(url);
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/tx/${t.id}`) return ok(JSON.parse(JSON.stringify(t)));
    if (p === "/api/v1/chain") return ok(STORY.chain);
    if (more[p]) return ok({ read: {}, data: JSON.parse(JSON.stringify(more[p])) });
    bad({ status: 404 });
  };
  EX.explorerReads(S, get);
  EX.explorerReads(S, get);
  return { v: EX.explorerPage(S, actions()), asked };
}
const base = () => JSON.parse(JSON.stringify(STORY.explorer.tx.done));
const h1 = (v) => all(v.main, "h1")[0].textContent.replace(/ /g, " ");
const detailLinks = (v) => all(all(v.main, "section.exsec")[0], "a");
const detailsOf = (v) => textOf(all(v.main, "section.exsec")[0]);

test("a work's create links the draft it made, and says it's a draft until each creator accepts it", () => {
  const t = { ...base(), kind: "0x1407", from: P, to: null, amount: null, asset: null, op: { type: "work_create", work: W, collection: COL, has_controller: false, creators: [P, OTHER_ID] } };
  const { v, asked } = txPage(t);
  assert.match(h1(v), /proposed a work with 2 creators, a draft until each accepts it\.$/);
  const link = detailLinks(v).find((a) => a.getAttribute("href") === `/nft/work/${W}`);
  assert.ok(link, "a Work row linking its page");
  assert.ok(detailLinks(v).some((a) => a.getAttribute("href") === `/nft/collection/${COL}`), "a Collection row");
  assert.match(detailsOf(v), new RegExp(`Work 0xc3c3…c3c3 ${W} A draft until each creator accepts it\\.`));
  // the work, read once for who made it
  assert.ok(asked.some((u) => u === `/api/v1/chain/id/works/${W}?at=head`), "the work's read");
  const c = { ...base(), kind: "0x1405", from: P, to: null, amount: null, asset: null, op: { type: "collection_create", collection: COL, conservation_tier: "waived", delay_days: 0, bans: [], metadata_cid: null } };
  assert.match(h1(txPage(c).v), /made a collection\.$/);
  assert.ok(detailLinks(txPage(c).v).some((a) => a.getAttribute("href") === `/nft/collection/${COL}`));
});

test("the records name which work, which kind and how many", () => {
  const ctx = { unit: "$fake6529" };
  const rec = (kind, from, op, c = ctx) => R.sentence(R.txRecord({ ...base(), kind, from, to: null, amount: null, asset: null, own: null, op }, c), c);
  assert.match(rec("0x1408", P, { type: "nft_mint", work: W, class_index: 1, mints: [{ recipient: TO, recipient_kind: "address", quantity: "3" }], quantity: "3", pay: "0" }), /issued 3 units of work 0xc3c3…c3c3 to 0x91c2…4b2e, held until they claim it if that wallet had never signed\.$/);
  assert.match(rec("0x1408", P, { type: "nft_mint", work: W, class_index: 1, mints: [{ recipient: TO, quantity: "3" }, { recipient: ME, quantity: "1" }], quantity: "4", pay: "0" }), /issued 4 units of work 0xc3c3…c3c3 to 2 wallets, held until they claim it if a wallet had never signed\.$/);
  assert.match(rec("0x1409", ME, { type: "nft_transfer", work: W, class_index: 1, serial: "4", quantity: "1", recipient: TO }), /sent unit #4 of work 0xc3c3…c3c3 to 0x91c2…4b2e, held until they claim it if that wallet had never signed\.$/);
  // an issue to the wallet that signed it was never held: no caveat
  const self = { ...base(), kind: "0x1408", from: P, to: null, amount: null, asset: null, own: null, signers: [{ role: "signer", key_type: 1, wallet: ME }],
    op: { type: "nft_mint", work: W, class_index: 1, mints: [{ recipient: ME, recipient_kind: "address", quantity: "1" }], quantity: "1", pay: "0" } };
  assert.doesNotMatch(R.sentence(R.txRecord(self, ctx), ctx), /held until/);
  // once the page has read the work, the record names who made it
  const named = { ...ctx, work: (id) => (id === W ? { creator: P } : null), name: (a) => (a === P ? { handle: "sample_creator", kind: "identity" } : null) };
  assert.match(rec("0x1409", ME, { type: "nft_transfer", work: W, class_index: 1, serial: "4", quantity: "1", recipient: TO }, named), /sent unit #4 of a work by @sample_creator \(0xc3c3…c3c3\) to 0x91c2…4b2e, held until they claim it if that wallet had never signed\.$/);
  assert.match(rec("0x140a", ME, { type: "nft_burn", work: W, class_index: 1, serial: "0", quantity: "2" }), /burned 2 units of work 0xc3c3…c3c3\.$/);
  assert.match(rec("0x1411", P, { type: "class_add", work: W, role: "edition", cap: "100", numbering: "numbered" }), /added an edition of 100 numbered units to work 0xc3c3…c3c3\.$/);
  assert.match(rec("0x1411", P, { type: "class_add", work: W, role: "original", cap: "1", numbering: "numbered" }), /added the original, one numbered unit to work 0xc3c3…c3c3\.$/);
  assert.match(rec("0x1410", P, { type: "creator_accept", work: W, accept: true }), /accepted work 0xc3c3…c3c3\.$/);
  assert.match(rec("0x1410", P, { type: "creator_accept", work: W, accept: false }), /refused work 0xc3c3…c3c3, which deleted the draft\.$/);
  assert.match(rec("0x1413", ME, { type: "receipt_accept", receipt: RID, taker: ME, fee: "0" }), /claimed units that waited for it to claim them\.$/);
  // an NFT's send is never money: no amount, no currency
  assert.doesNotMatch(rec("0x1409", ME, { type: "nft_transfer", work: W, class_index: 1, serial: "0", quantity: "5", recipient: TO }), /\$fake6529/);
  // rule version 18's content changes: an offer, a lock and giving up
  // offering wait for the work's waiting period, an undo names what it
  // stops, and a take names the version and the units
  const renounce = (creator) => ({ type: "power_renounce", object_kind: "work", object: W, power: "edit", creator });
  assert.match(rec("0x1406", P, renounce(null)), /gave up offering new versions of work 0xc3c3…c3c3, after the work's waiting period\.$/);
  assert.match(rec("0x1406", P, renounce(1)), /gave up offering new versions of work 0xc3c3…c3c3 as one of its creators, after the work's waiting period\.$/);
  const set = (act) => ({ type: "content_set", work: W, act, manifest_hash: null, content_root: null, content_cid: null, note_hash: null });
  assert.match(rec("0x140b", P, set("offer")), /offered a new version of work 0xc3c3…c3c3\.$/);
  assert.match(rec("0x140b", P, set("freeze")), /locked the content of work 0xc3c3…c3c3, after the work's waiting period\.$/);
  assert.match(rec("0x140b", P, set("other")), /offered a new version of a work, or locked its content\.$/, "an act the page doesn't know: both");
  const undo = (undoes, power) => ({ type: "power_cancel", object_kind: "work", object: W, undoes, power, creator: null });
  assert.match(rec("0x1415", P, undo("power_ending", "edit")), /undid giving up offering new versions of work 0xc3c3…c3c3\.$/);
  assert.match(rec("0x1415", P, undo("freeze", null)), /undid locking the content of work 0xc3c3…c3c3\.$/);
  assert.match(rec("0x1415", P, undo(null, null)), /undid a change to a work that was waiting\.$/);
  const take = (serial) => ({ type: "content_accept", work: W, class_index: 1, serial, content_version: 3, holder: ME });
  assert.match(rec("0x1430", ME, take("4")), /took version 3 of work 0xc3c3…c3c3 for unit #4\.$/);
  assert.match(rec("0x1430", ME, take("0")), /took version 3 of work 0xc3c3…c3c3 for its counted units\.$/);
  // each links its work's page
  assert.deepEqual(X.txRecords["0x1406"].link({ op: renounce(null) }), { label: "Work", href: `/nft/work/${W}`, words: "Open this work" });
  assert.equal(X.txRecords["0x1406"].link({ op: { ...renounce(null), object_kind: null } }), null, "a kind not opened isn't a work");
});

test("a receipt's ID is its transaction's and its place there, as rule version 12's vectors have it", () => {
  const V = JSON.parse(src("../../chain-tx/vectors/spec/vectors-nft.json"));
  const step = V.nftHandlers.steps.find((x) => /^mint: unit 7 lands, 8 and 9 wait/.test(x.name));
  const keys = new Set(step.after.records.map(([k]) => k));
  const key = (k) => "0x1713" + C.receiptId(step.txId, k).slice(2);
  assert.ok(keys.has(key(1)) && keys.has(key(2)), "the mint's receipts 1 and 2");
  assert.ok(!keys.has(key(3)) && !keys.has("0x1713" + C.receiptId(step.txId, 0).slice(2)));
  // and the ObjectId of a work, as the vectors' types give it
  assert.equal(C.objectId(V.nftTypes.ids.txId, 0, 0x1703), V.nftTypes.ids.workId);
});

test("the transaction's page reads what a send or an issue left waiting by its receipts' IDs, and says exactly what still waits", () => {
  const TX = "0x" + "7e".repeat(32);
  const at = (k) => `/api/v1/chain/id/receipts/${C.receiptId(TX, k)}`;
  const tx = (op) => ({ ...base(), id: TX, kind: op.type === "nft_mint" ? "0x1408" : "0x1409", from: op.type === "nft_mint" ? P : ME, to: null, amount: null, asset: null, op });
  // a send: its one receipt, open at head
  const send = tx({ type: "nft_transfer", work: W, class_index: 1, serial: "4", quantity: "1", from: ME, recipient: TO, recipient_kind: "address", as_receipt: false, fee: "0" });
  const waits = txPage(send, { [at(1)]: receipt({ receiptId: C.receiptId(TX, 1), sender: ME, recipient: TO }) });
  assert.match(h1(waits.v), /sent unit #4 of work 0xc3c3…c3c3 to 0x91c2…4b2e, held until they claim it\.$/);
  assert.ok(waits.asked.includes(`${at(1)}?at=head`) && !waits.asked.includes(`${at(2)}?at=head`), "the one receipt, by its ID");
  // none open under that ID: landed, claimed or gone back, so it says both
  assert.match(h1(txPage(send).v), /to 0x91c2…4b2e, held until they claim it if that wallet had never signed\.$/);
  // a send that failed opened nothing, and nothing is read
  const failed = txPage({ ...send, state: "failed", result: { code: "0x341B", detail: 6, ok: false } });
  assert.ok(!failed.asked.some((u) => u.includes("/receipts/")));
  // an issue of numbered units: a receipt a unit, so three to read once the
  // work's read says the kind is numbered
  const mint = tx({ type: "nft_mint", work: W, class_index: 1, mints: [{ recipient: TO, recipient_kind: "address", quantity: "2" }, { recipient: ME, recipient_kind: "address", quantity: "1" }], quantity: "3", pay: "0" });
  const works = { [`/api/v1/chain/id/works/${W}`]: work() };
  const two = { ...works, [at(1)]: receipt({ recipient: TO, serial: "11" }), [at(2)]: receipt({ recipient: TO, serial: "12" }) };
  const m = txPage(mint, two);
  assert.deepEqual(m.asked.filter((u) => u.includes("/receipts/")), [1, 2, 3].map((k) => `${at(k)}?at=head`));
  assert.match(h1(m.v), /issued 3 units of .* to 2 wallets, held until one of them claims theirs\.$/);
  assert.match(h1(txPage(mint, { ...two, [at(3)]: receipt({ recipient: ME, serial: "13" }) }).v), /to 2 wallets, held until each claims theirs\.$/);
  // counted units: a receipt an entry that waits
  const pooled = { [`/api/v1/chain/id/works/${W}`]: work({ classes: [kind(1, { numbering: "POOLED" })] }) };
  assert.equal(txPage(mint, pooled).asked.filter((u) => u.includes("/receipts/")).length, 2);
  // to one wallet, its receipt open
  const one = tx({ type: "nft_mint", work: W, class_index: 1, mints: [{ recipient: TO, recipient_kind: "address", quantity: "5" }], quantity: "5", pay: "0" });
  assert.match(h1(txPage(one, { ...pooled, [at(1)]: receipt({ recipient: TO, serial: "0", quantity: "5" }) }).v), /issued 5 units of .* to 0x91c2…4b2e, held until they claim it\.$/);
});

// ---------------------------------------------------------------- the Transactions page's hooks
test("the Transactions page's hooks: the eight screens by their operations, the claim read, what waits, and the records' own words", () => {
  const S = { nft: { account: ME }, now: () => NOW / 1000 };
  const g = X.txEntries(S, {});
  assert.equal(g.key, "assets");
  assert.equal(g.label, "Assets and NFTs");
  assert.deepEqual(g.entries.map((e) => e.op), ["NFT_TRANSFER", "RECEIPT_ACCEPT", "WORK_CREATE", "CLASS_ADD", "CREATOR_ACCEPT", "NFT_MINT", "COLLECTION_CREATE", "NFT_BURN"]);
  for (const e of g.entries) {
    assert.ok(PAGES.has(e.route), `${e.route} is served`);
    assert.ok(SCHEMA.includes(`"${e.op}"`), `${e.op} is a schema.rs name`);
    assert.equal(e.start, X.resetNftFlow);
    assert.match(e.line, /^[A-Z].*\.$/);
  }
  assert.deepEqual(X.txEntries(S, { identity: null }).entries.map((e) => e.op), ["NFT_TRANSFER", "RECEIPT_ACCEPT", "NFT_BURN"], "a wallet in no identity: its own three");
  assert.equal(X.txEntries(S, { identity: undefined }).entries.length, 8, "an identity not known yet: all eight");

  // the one read, while the chain runs the claim: what waits for the
  // connected wallet, else this validator's own
  const runs = { idv: { ops: { ops: [{ name: "RECEIPT_ACCEPT" }] } } };
  const key = `nft.claim.${ME}`;
  assert.deepEqual(X.txReads({ ...S, ...runs }), [{ key, url: `/api/v1/chain/id/receipts/by-recipient/${ME}?at=head` }]);
  assert.deepEqual(X.txReads({ chainMe: { wallet: TO }, ...runs }).map((r) => r.key), [`nft.claim.${TO}`]);
  assert.deepEqual(X.txReads(runs), [], "no wallet, no read");
  assert.deepEqual(X.txReads(S), [], "no read while GET ops is unread or lists no claim");
  assert.deepEqual(X.txReads({ ...S, idv: { ops: { ops: [{ name: "NFT_MINT" }] } } }), []);

  // what waits: nothing until read, nothing for a 404, and only what can still be claimed
  assert.deepEqual(X.txWaiting(S, {}), []);
  assert.deepEqual(X.txWaiting(S, { [key]: null }), []);
  const waiting = (list) => X.txWaiting(S, { [key]: { data: { count: list.length, more: false, next: null, receipts: list } } });
  assert.deepEqual(waiting([receipt(), receipt({ expiresMs: NOW - 1 })]), [{ key: "claim", count: 1, words: "An NFT sent to you waits for you to claim it", route: X.CLAIM_PATH }]);
  assert.equal(waiting([receipt(), receipt({ receiptId: "0x" + "d2".repeat(32) })])[0].words, "NFTs sent to you wait for you to claim them");
  assert.deepEqual(waiting([receipt({ expiresMs: NOW })]), [], "past its expiry it can't be claimed");

  // the records: records.js draws each from nft.js's rows (the family
  // list), and a work's page is linked
  // (and rule version 18's four content changes)
  assert.deepEqual(Object.keys(X.txRecords).sort(), ["0x1405", "0x1406", "0x1407", "0x1408", "0x1409", "0x140a", "0x140b", "0x1410", "0x1411", "0x1413", "0x1415", "0x1430"]);
  const said = (parts) => parts.map((x) => (typeof x === "string" ? x.replace(/\{(its|it was|it)\}/g, "$1") : x));
  for (const ctx of [{ unit: "$fake6529" }, { unit: "$fake6529", work: (id) => (id === W ? { creator: P } : null) }]) {
    for (const [kind, from, op] of [
      ["0x1405", P, { type: "collection_create" }],
      ["0x1407", P, { type: "work_create", creators: [P, "0x" + "2e".repeat(32)] }],
      ["0x1407", P, null],
      ["0x1411", P, { type: "class_add", work: W, role: "edition", cap: "100", numbering: "numbered" }],
      ["0x1410", P, { type: "creator_accept", work: W, accept: false }],
      ["0x1408", P, { type: "nft_mint", work: W, class_index: 1, mints: [{ recipient: TO, quantity: "3" }, { recipient: ME, quantity: "1" }], quantity: "4", pay: "0" }],
      ["0x1409", ME, { type: "nft_transfer", work: W, class_index: 1, serial: "4", quantity: "1", recipient: TO }],
      ["0x140a", ME, { type: "nft_burn", work: W, class_index: 1, serial: "0", quantity: "2" }],
      ["0x1413", ME, { type: "receipt_accept", receipt: RID, taker: ME, fee: "0" }],
      ["0x1406", P, { type: "power_renounce", object_kind: "work", object: W, power: "edit", creator: null }],
      ["0x140b", P, { type: "content_set", work: W, act: "freeze", manifest_hash: null, content_root: null, content_cid: null, note_hash: null }],
      ["0x1415", P, { type: "power_cancel", object_kind: "work", object: W, undoes: "freeze", power: null, creator: null }],
      ["0x1430", ME, { type: "content_accept", work: W, class_index: 1, serial: "0", content_version: 2, holder: ME }],
    ]) {
      const t = { ...base(), kind, from, to: null, amount: null, asset: null, own: null, op };
      assert.deepEqual(R.txRecord(t, ctx).words.slice(2, -1), said(X.txRecords[kind].did(t, ctx)), `${kind}: records.js draws nft.js's own`);
    }
  }
  const sent = { ...base(), kind: "0x1409", from: ME, op: { type: "nft_transfer", work: W, class_index: 1, serial: "4", quantity: "1", recipient: TO } };
  assert.deepEqual(X.txRecords["0x1409"].link(sent), { label: "Work", href: `/nft/work/${W}`, words: "Open this work" });
  assert.equal(X.txRecords["0x1409"].link({ ...sent, op: null }), null);
  assert.equal(X.txRecords["0x1405"].link, undefined, "a collection's record links nothing");
});

// ---------------------------------------------------------------- the words
test("the words: none of the banned ones, no op code, identity not profile", () => {
  const SRC = src("../assets/nft.js");
  const shown = [...SRC.matchAll(/"([A-Z][^"]{12,})"|`([A-Z][^`]{12,})`/g)].map((m) => m[1] || m[2]).join("\n");
  assert.doesNotMatch(shown, /\b(seamless(ly)?|effortless(ly)?|robust|leverage|unlock|empower|elevate|delve|journey|dive in|simply|just|easily|coming soon)\b/i);
  assert.doesNotMatch(shown, /!/);
  assert.doesNotMatch(shown, /\bprofile\b/i);
  const paths = ["/nft", "/nft/collection/new", "/nft/work/new", "/nft/class", "/nft/accept", "/nft/mint", "/nft/send", "/nft/burn", `/nft/claim/${RID}`, `/nft/work/${W}`];
  for (const p of paths) {
    const t = words(state(p, { ask: { [`rr:${ME}`]: [receipt()], [`h:${ME}`]: [{ workId: W, classIndex: 1, numbered: false, quantity: "2", locked: "0" }] }, form: workFormOf() }));
    assert.doesNotMatch(t, /COLLECTION_|WORK_|CLASS_ADD|CREATOR_ACCEPT|NFT_|RECEIPT_|0x14\d\d|principal|nonce|BAD_ENUM/, p);
  }
});
