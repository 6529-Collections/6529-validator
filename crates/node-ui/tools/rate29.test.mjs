// 0.29.0, Give REP or NIC (assets/identity.js, RATING_SET): whom the
// holder names, the category and the amount, each checked against the
// chain's rules before Sign (chain-tx's step 6, chain-exec's rating
// handler: the target, the category's name and ID, maxVoteAbs, check 5's
// room under the rater's TDH, maxRatingsPerRater); what it does and what
// it costs before Sign; the draft checked against the request before any
// wallet sees it. Every identity and figure is made up.
//
//   node --test crates/node-ui/tools/rate29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

installDom();
const X = await import("../assets/identity.js");
const C = await import("../assets/chain.js");
// The ID a sent change is followed by: the digest of the typed data the
// wallet signed (the page's own), whatever the node answers.
const signedId = (w) => C.eip712Digest(JSON.parse(w.calls.filter(([m]) => m === "eth_signTypedData_v4").at(-1)[1][1])).toLowerCase();

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x2e7d000000000000000000000000000000004c19";
const P = "0x" + "a1c4".repeat(16);
const T = "0x" + "b7e2".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
// real time too, not only turns: the page drafts a fee on a timer
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node's draft, as POST /v1/draft builds it
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v) {
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  if (type === "string") return String(v ?? "");
  return String(v ?? "").toLowerCase();
}
function draftOf(req, change = (x) => x) {
  const spec = X.OPS[req.opType];
  const header = { ruleVersion: 6, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "180000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n])]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", fee: { maxWork: "180000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 420 }, readAt: 57850 };
}

// ---------------------------------------------------------------- the screen's state
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 6, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS = (extra = []) => ({ ruleVersion: 6, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET", ...extra].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: W2, primarySource: "anchor", wallets: [ME, W2, W3], rep: { total: "12400", raters: 18 }, nic: { total: "-20", raters: 1 }, level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 }, ...o });
const TID = (o = {}) => ({ principalId: T, kind: "person", status: "active", handle: "sample_other", anchor: OUT, primary: OUT, primarySource: "anchor", wallets: [OUT], rep: { total: "900", raters: 3 }, nic: { total: "0", raters: 0 }, level: { level: 12, raw: "60900", rep: "900", tdh: "60000", tdhDay: 20777 }, mergedInto: null, ...o });
const ART = X.categoryId("Art");
// what this identity gives now: 10 REP for Art to sample_other, 300 REP elsewhere
const rating = (target, cat, name, value, updatedHeight) => ({ rater: P, targetKind: 1, target, matter: "rep", category: { id: cat, name }, value, updatedHeight, viaGrant: null });
const BOOK = (rows = [rating(T, ART, "Art", 10, 57000), rating("0x" + "c3".repeat(32), X.categoryId("Music"), "Music", -300, 56000)]) => X.bookOf(rows);
const TOTALS = [{ matter: "rep", category: { id: "0x" + "ff".repeat(32), name: "ALL" }, total: "900", raters: 3 }, { matter: "rep", category: { id: ART, name: "Art" }, total: "700", raters: 2 }, { matter: "rep", category: { id: X.categoryId("Memes"), name: "Memes" }, total: "200", raters: 1 }];
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
// the reads a complete form needs, already in hand
const ASK = (o = {}) => known({ "t:handle:sample_other": TID(), [`rb:${P}:rep`]: BOOK(), [`rb:${P}:nic`]: X.bookOf([]), [`tc:${T}`]: TOTALS, ...o });
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  const w = o.wallet || wallet(o.account || ME);
  return { idPreMs: 0, path: o.path || X.RATE_PATH, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: o.ops || OPS(), membership: MB, mine: o.mine || ID(), mineFor: ME, balance: "balance" in o ? o.balance : { available: "3200000000000000000" }, tx: {} },
    idf: flowOf({ wallet: w, account: o.account || ME, form: o.form || {}, ask: o.ask || ASK() }) };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const signOff = (S) => all(view(S).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")).hasAttribute("disabled");
const press = (S, A, text) => { const b = all(view(S, A).main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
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
serve();
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");

// ---------------------------------------------------------------- the chain's own encodings
test("a category's ID is the chain's: chain-tx's vector, and A to Z lowered only", () => {
  // crates/chain-tx/vectors/p40/operation-vectors.out.txt, example E4's categoryId
  assert.equal(X.categoryId("Example Category"), "0x09eb565c3dd1c29ff154ff51b495dfe2ce7b8b71ba54f1a41f085849b9981d10");
  assert.equal(X.categoryId("example category"), X.categoryId("Example Category"));
  assert.notEqual(X.categoryId("Example  Category"), X.categoryId("Example Category"));
});

test("a signed int64 hashes as the chain's EIP-712 does: E4's body, and below zero as two's complement", () => {
  const word = (hex) => [...hex.replace(/^0x/, "").match(/../g)].map((b) => parseInt(b, 16));
  const utf8 = (s) => [...new TextEncoder().encode(s)];
  // a typed data whose domain is empty: its digest is keccak(0x1901, H(EIP712Domain()), hashStruct(body))
  const domain = word(C.keccak256(word(C.keccak256(utf8("EIP712Domain()")))));
  const digest = (primary, fields, message) => C.eip712Digest({ domain: {}, primaryType: primary, types: { EIP712Domain: [], [primary]: fields }, message });
  const expect = (structHash) => "0x" + C.keccak256([0x19, 0x01, ...domain, ...word(structHash)]);
  // example E4: RatingSetBody's hashStruct is its payloadHash
  const body = { matter: 1, targetKind: 1, target: "0x8ed4b798efd665fa0462869b30698ed2625a3a6ad531a23b8af540938feb18d0", category: "0x09eb565c3dd1c29ff154ff51b495dfe2ce7b8b71ba54f1a41f085849b9981d10", categoryName: "Example Category", value: "500", priorVersion: "0" };
  const fields = X.OPS.RATING_SET.body.map(([name, type]) => ({ name, type }));
  assert.equal(digest("RatingSetBody", fields, body), expect("0x319fca1785cd3337015075b5bc40ad7376f25e0bd31e12ecc31c9c91a3c705f7"));
  // -1 is 32 bytes of ff, -40 ends ...ffd8; past int64 there is no digest
  const one = (v) => digest("T", [{ name: "v", type: "int64" }], { v });
  const typeHash = word(C.keccak256(utf8("T(int64 v)")));
  assert.equal(one("-1"), expect(C.keccak256([...typeHash, ...new Array(32).fill(0xff)])));
  assert.equal(one("-40"), expect(C.keccak256([...typeHash, ...new Array(31).fill(0xff), 0xd8])));
  assert.equal(one((2n ** 63n).toString()), null);
  assert.notEqual(one((2n ** 63n - 1n).toString()), null);
  assert.equal(one((-(2n ** 63n) - 1n).toString()), null);
});

// ---------------------------------------------------------------- what the holder types
test("whom: a handle with or without @, a wallet in lowercase or its checksum, or an identity's ID", () => {
  assert.deepEqual(X.targetOf("sample_other"), { kind: "handle", key: "sample_other", raw: "sample_other" });
  assert.deepEqual(X.targetOf("  " + "@" + "Sample_Other "), { kind: "handle", key: "sample_other", raw: "@" + "Sample_Other" });
  assert.equal(X.targetOf(""), null);
  assert.match(X.targetOf("ab").problem, /^A handle is 3 to 15 letters, digits or underscores\.$/);
  assert.match(X.targetOf("sample-other").problem, /A handle is/);
  assert.match(X.targetOf("0x" + "1".repeat(39)).problem, /^An address is 0x and 40 characters, digits and a to f\.$/);
  // EIP-55: the checksum's case passes and is lowered; one letter off is refused
  const sum = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
  assert.deepEqual(X.targetOf(sum), { kind: "wallet", key: sum.toLowerCase(), raw: sum });
  assert.match(X.targetOf("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD").problem, /One letter's case is wrong/);
  assert.equal(X.targetOf(OUT).kind, "wallet");
  assert.deepEqual(X.targetOf(T.toUpperCase().replace("0X", "0x")), { kind: "id", key: T, raw: T.toUpperCase().replace("0X", "0x") });
});

test("the amount: a whole number, a minus sign for below 0, at most maxVoteAbs either way", () => {
  assert.equal(X.parseRating("40").value, 40n);
  assert.equal(X.parseRating("-40").value, -40n);
  assert.equal(X.parseRating("−40").value, -40n, "a typographic minus");
  assert.equal(X.parseRating("1,000").value, 1000n);
  assert.equal(X.parseRating("0").value, 0n);
  assert.equal(X.parseRating("9007199254740991").value, X.MAX_VOTE_ABS);
  assert.match(X.parseRating("9007199254740992").problem, /^At most 9,007,199,254,740,991, above or below 0\.$/);
  assert.match(X.parseRating("-9007199254740992").problem, /At most/);
  for (const bad of ["1.5", "abc", "1,00", "--4", "4-"]) assert.match(X.parseRating(bad).problem, /^A whole number\. Put a minus sign in front to give less than 0\.$/, bad);
  assert.equal(X.parseRating("  ").problem, "Enter a number.");
});

test("a category's name: the chain's alphabet, 1 to 100 bytes, a letter or digit first, no space last", () => {
  for (const ok of ["Art", "a", "Memes & More", "Rock'n'Roll (live)!", "x".repeat(100), "Art  History"]) assert.ok(X.isCategoryName(ok), ok);
  for (const bad of ["", " Art", "Art ", "-Art", "x".repeat(101), "Art/Design", "Ärt", "Art x"]) assert.ok(!X.isCategoryName(bad), bad);
});

test("check 5's room: what the TDH leaves after the other ratings, and always a fall or a repeat", () => {
  // TDH 350,000; 349,990 given, 10 of it the rating replaced: 20 left for it
  assert.equal(X.ratingMost(349990n, 10n, 350000n), 20n);
  assert.equal(X.ratingMost(349990n, -10n, 350000n), 20n, "a negative rating's size counts");
  // over the cap (the TDH fell): only down to its size or a repeat
  assert.equal(X.ratingMost(500000n, 300n, 350000n), 300n);
  // the TDH not known: only a fall or a repeat
  assert.equal(X.ratingMost(310n, 10n, null), 10n);
  // a new rating with nothing given: the whole TDH, never past maxVoteAbs or 2^59
  assert.equal(X.ratingMost(0n, 0n, 350000n), 350000n);
  assert.equal(X.ratingMost(0n, 0n, 2n ** 70n), X.MAX_VOTE_ABS);
  assert.equal(X.bookOf([{ value: -300 }, { value: 10 }, { value: "5" }]).spent, 315n);
});

// ---------------------------------------------------------------- the screen
test("giving REP: whom, the category, the amount, what it does and its fee, then the wallet signs the checked draft", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }];
  // "art" names the category Art the target already has
  const S = state({ wallet: w, form: { who: "@" + "sample_other", cat: "art", value: "40" } });
  const A = actions();
  view(S, A);
  await settle();
  const t = textOf(view(S, A).main);
  assert.match(t, /^Give REP or NIC\. A new amount replaces what you gave that identity before, in that category\./);
  assert.match(t, /Identity sample_other, level 12\. Give REP NIC Category Art Memes Amount Now: 10 REP At most 349,700, above or below 0\. Your TDH is the most REP you can give in all\./);
  // what it does, then what it costs, both before Sign
  assert.match(t, /You give sample_other 40 REP for Art, in place of 10\. Fee: up to 0\.64 \$fake6529, from the identity's balance \(3\.20\)\./);
  assert.ok(t.indexOf("You give sample_other") < t.lastIndexOf("Sign with MetaMask"));
  // what the wallet shows, line by line
  assert.match(t, /Check this in MetaMask MetaMask opens a Signature request from this page\. Under Message, find these lines\. Your wallet shows Means matter 1 REP target ends …b7e2 sample_other's identity categoryName Art the category value 40 the REP you give, 40 maxFee 640000000000000000 at most 0\.64 \$fake6529/);
  assert.equal(signOff(S), false);
  press(S, A, "Sign with MetaMask");
  await settle();
  // the draft asked for: this identity, the target's ID, Art's ID and name, the rating it replaces
  assert.deepEqual(drafts().at(-1), { opType: "RATING_SET", principal: P, signer: ME, body: { matter: 1, targetKind: 1, target: T, category: ART, categoryName: "Art", value: "40", priorVersion: "57000" } });
  assert.equal(signsOf(w).length, 1);
  const sub = sent.find(([p]) => p.endsWith("/submit"))[1];
  assert.deepEqual(sub.signatures.map((x) => [x.role, x.keyType]), [[0, 1]]);
  // followed by the ID the page computed and the wallet signed
  const id = signedId(w);
  assert.equal(A.went, `/identity/tx/${id}`);
  // what this identity gives is read again for the next rating
  assert.equal(Object.keys(S.idf.ask).filter((k) => k.startsWith("rb:")).length, 0);
  // the change's own page says what it was
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  assert.match(words(S), /^Rating given\. Signed In a block Block 57,851 Final Rating 40 REP for Art to sample_other Change ID/);
});

test("giving NIC: no category, category zero and an empty name, and taking it back with 0", async () => {
  serve();
  const w = wallet(W2);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const nicBook = X.bookOf([{ rater: P, targetKind: 1, target: T, matter: "nic", category: { id: Z, name: null }, value: -5, updatedHeight: 51000, viaGrant: null }]);
  const S = state({ wallet: w, account: W2, form: { who: OUT, matter: "nic", value: "-25" }, ask: ASK({ [`rb:${P}:nic`]: nicBook, [`i:${OUT}`]: TID() }) });
  const t = words(S);
  assert.doesNotMatch(t, /Category/);
  assert.match(t, /You give sample_other −25 NIC, in place of −5\./);
  assert.match(t, /matter 2 NIC target ends …b7e2 sample_other's identity value -25 the NIC you give, −25/);
  const A = actions();
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1).body, { matter: 2, targetKind: 1, target: T, category: Z, categoryName: "", value: "-25", priorVersion: "51000" });
  // 0 takes it back
  S.idf.phase = "idle";
  S.idf.form.value = "0";
  assert.match(words(S), /You take back the NIC you gave sample_other\./);
});

test("whom, refused before Sign: a bad handle or address, a wrong checksum, nobody, this identity, a shared wallet", () => {
  const cases = [
    [{ who: "ab" }, {}, /A handle is 3 to 15 letters, digits or underscores\./],
    [{ who: "0x" + "1".repeat(39) }, {}, /An address is 0x and 40 characters, digits and a to f\./],
    [{ who: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD" }, {}, /One letter's case is wrong\. Check the address where you copied it\./],
    [{ who: "nobody_here" }, { "t:handle:nobody_here": false }, /No identity has the handle nobody_here\./],
    [{ who: W3 }, { [`i:${W3}`]: ID() }, /That's your own identity\. You can rate other identities\./],
    [{ who: "sample_holder" }, { "t:handle:sample_holder": ID() }, /That's your own identity\./],
    [{ who: T }, { [`t:id:${T}`]: TID({ kind: "shared" }) }, /That's a shared wallet\. Only a person's identity takes REP and NIC\./],
    [{ who: "sample_other" }, { "t:handle:sample_other": TID({ status: "closed" }) }, /That identity can't be rated now\./],
    [{ who: "sample_other" }, { "t:handle:sample_other": TID({ status: "merged", mergedInto: P }), [`t:id:${P}`]: ID() }, /That identity joined yours, so it counts as your own\./],
    [{ who: "sample_other" }, { "t:handle:sample_other": "?" }, /This validator didn't say whose that is\./],
  ];
  for (const [form, ask, re] of cases) {
    const S = state({ form: { cat: "Art", value: "40", ...form }, ask: ASK(ask) });
    const t = words(S);
    assert.match(t, re, JSON.stringify(form));
    assert.ok(signOff(S), `Sign stays off: ${JSON.stringify(form)}`);
    assert.doesNotMatch(t, /You give|Check this in MetaMask/, "no sentence and no wallet card for a change that can't be signed");
  }
  // a checksummed wallet passes, and its lowercase form shows
  const sum = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
  const S = state({ form: { who: sum, cat: "Art", value: "40" }, ask: ASK({ [`i:${sum.toLowerCase()}`]: TID() }) });
  assert.match(words(S), /Your wallet shows it in lowercase: 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed/);
  assert.equal(signOff(S), false);
});

test("the category and the amount, refused before Sign: the chain's alphabet, whole numbers, maxVoteAbs, a change that changes nothing", () => {
  const cases = [
    // (the words as read: textOf drops the space before a comma or a point)
    [{ cat: "-art" }, /Letters, digits, spaces and & '\. - _, ! \? \( \), up to 100\. Start with a letter or digit\./],
    [{ cat: "Art/Design" }, /Letters, digits, spaces and/],
    [{ cat: "x".repeat(101) }, /Letters, digits, spaces and/],
    [{ value: "1.5" }, /A whole number\. Put a minus sign in front to give less than 0\./],
    [{ value: "9007199254740992" }, /At most 9,007,199,254,740,991, above or below 0\./],
    [{ value: "10" }, /That's what you give sample_other now\./],
    [{ cat: "Memes", value: "0" }, /Nothing would change\./],
  ];
  for (const [form, re] of cases) {
    const S = state({ form: { who: "sample_other", cat: "Art", value: "40", ...form } });
    assert.match(words(S), re, JSON.stringify(form));
    assert.ok(signOff(S), `Sign stays off: ${JSON.stringify(form)}`);
  }
  // nothing typed yet: Sign off, and nothing refused
  const S = state({ form: {} });
  assert.ok(signOff(S));
  assert.equal(all(view(S).main, "div.fnote").length, 0);
});

test("check 5 before Sign: past the room the TDH leaves is refused with the figures; a fall always passes", () => {
  // 349,990 given in all, 10 of it to sample_other for Art: 20 left for that rating
  const book = X.bookOf([rating(T, ART, "Art", 10, 57000), rating("0x" + "c3".repeat(32), X.categoryId("Music"), "Music", 349980, 56000)]);
  const at = (value, o = {}) => state({ form: { who: "sample_other", cat: "Art", value }, ask: ASK({ [`rb:${P}:rep`]: book }), ...o });
  assert.match(words(at("21")), /The most you can give here is 20, above or below 0\. Your TDH is 350,000, and you give 349,990 REP now\./);
  assert.ok(signOff(at("21")));
  assert.ok(signOff(at("-21")), "a size, whatever its sign");
  for (const ok of ["20", "-20", "5", "0"]) assert.equal(signOff(at(ok)), false, ok);
  // the TDH not known: only a fall or a repeat
  const blind = (value) => at(value, { mine: ID({ level: null }) });
  assert.match(words(blind("11")), /This validator can't read your TDH now, so you can only lower what you give, to at most 10, above or below 0\./);
  assert.equal(signOff(blind("9")), false);
  // under proxy TDH the room also counts grants this page doesn't read: the same
  const ptdh = (value) => at(value, { ops: OPS(["PTDH_GRANT"]) });
  assert.ok(signOff(ptdh("11")));
  assert.equal(signOff(ptdh("-10")), false);
});

test("a target that joined another identity can only go down; a full rater can't start a new rating", () => {
  const J = "0x" + "d4".repeat(32);
  const joinedTo = TID({ principalId: J, handle: "sample_joined", wallets: [W3] });
  const merged = (value, o = {}) => state({ form: { who: "sample_other", cat: o.cat || "Art", value }, ask: ASK({ "t:handle:sample_other": TID({ status: "merged", mergedInto: J }), [`t:id:${J}`]: joinedTo, ...(o.ask || {}) }) });
  assert.match(words(merged("10")), /That's what you give sample_other now\./);
  assert.match(words(merged("-10")), /sample_other joined another identity, so what you give it can only go down from 10\./);
  assert.ok(signOff(merged("11")));
  assert.equal(signOff(merged("9")), false);
  // maxRatingsPerRater (4,096): a new rating refused, a change to one of them fine
  const rows = Array.from({ length: X.MAX_RATINGS }, (_, i) => rating("0x" + i.toString(16).padStart(64, "0"), ART, "Art", 1, 100));
  rows[0] = rating(T, ART, "Art", 1, 100);
  const full = (cat, value) => state({ form: { who: "sample_other", cat, value }, ask: ASK({ [`rb:${P}:rep`]: X.bookOf(rows) }) });
  assert.match(words(full("Memes", "5")), /You have 4,096 REP ratings, the most the chain allows\. Take one back first\./);
  assert.ok(signOff(full("Memes", "5")));
  assert.equal(signOff(full("Art", "5")), false);
});

test("only a wallet of the identity signs; the screen waits for the chain's rules and for this identity to be able to rate", () => {
  const S = state({ account: OUT, wallet: wallet(OUT), form: { who: "sample_other", cat: "Art", value: "40" } });
  assert.match(words(S), /It isn't in this identity\. Switch in MetaMask to one of its wallets/);
  assert.ok(signOff(S));
  // rule version 5: no RATING_SET, no button on Identity and no form
  const shut = { ...OPS(), ops: OPS().ops.filter((o) => o.name !== "RATING_SET") };
  const closed = state({ ops: shut, form: { who: "sample_other", cat: "Art", value: "40" } });
  assert.match(words(closed), /Ratings open with a chain update\./);
  assert.ok(signOff(closed));
  const links = (o) => { const M = state(o); M.path = "/identity"; return all(view(M).main, "a").filter((a) => a.getAttribute("href") === X.RATE_PATH).length; };
  assert.equal(links({}), 1, "Give REP or NIC on Identity");
  assert.equal(links({ ops: shut }), 0);
  // an identity being merged can't rate (0x2705 in its block, with its fee)
  const merging = state({ mine: ID({ status: "merging" }), form: { who: "sample_other", cat: "Art", value: "40" } });
  assert.match(words(merging), /This identity is joining another, so it can't rate now\./);
  assert.ok(signOff(merging));
});

test("a rating's draft that differs from the request never reaches the wallet", async () => {
  const body = { matter: 1, targetKind: 1, target: T, category: ART, categoryName: "Art", value: "-40", priorVersion: "57000" };
  const check = (change, o = {}) => {
    const d = draftOf({ opType: "RATING_SET", principal: P, signer: ME, body: o.draftBody || body }, change || undefined);
    return X.checkIdentityDraft(d.typedData, { op: "RATING_SET", body, principal: P, signer: ME, networkId: NET, txId: d.txId, maxFee: d.fee.maxFee, now: NOW });
  };
  assert.deepEqual(check(), []);
  for (const [field, value] of [["matter", 2], ["targetKind", 2], ["target", "0x" + "c3".repeat(32)], ["category", X.categoryId("Memes")], ["categoryName", "art"], ["value", "40"], ["value", "-41"], ["priorVersion", "0"]]) {
    assert.match(check(null, { draftBody: { ...body, [field]: value } })[0] || "", new RegExp(`its ${field} isn't the one you chose`), `${field} ${value}`);
  }
  assert.match(check((t) => { t.types.RatingSetBody[5].type = "int128"; })[0], /RatingSetBody type isn't the chain's/);
  assert.match(check((t) => { t.message.header.principal = "0x" + "b2".repeat(32); })[0], /another identity/);
  // through the screen: a node that drafts another value is refused, and no wallet opens
  serve();
  // a new tab: no change of an earlier test still on its way (pending.js)
  window.sessionStorage.clear();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf({ ...b, body: { ...b.body, value: "4000" } }) }];
  const S = state({ wallet: w, form: { who: "sample_other", cat: "Art", value: "40" } });
  const A = actions();
  // the fee shown first (the background draft), then Sign
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0, "the wallet never saw it");
  // one sentence, the reason under Details
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.idf.why, "one of its details isn't the one you asked for");
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 0);
});

test("the node's refusals of a rating in plain words", () => {
  const e = (message) => ({ status: 422, data: { read: {}, error: { code: "inadmissible", message } } });
  assert.equal(X.refusalWords(e("0x2702 OVER_RATING_BUDGET, detail 6")), "That's more than your TDH lets you give in all.");
  assert.equal(X.refusalWords(e("0x2704 RATING_LIMIT, detail 0")), "You have 4,096 ratings of that kind, the most the chain allows. Take one back first.");
  assert.equal(X.refusalWords(e("0x210C MERGED, detail 0")), "That identity joined another, so what you give it can only go down.");
  assert.equal(X.resultWords("REDUCTION_UNDER_WAY"), "Your ratings are being adjusted, after a TDH drop or a merge. Try again in a few minutes.");
  assert.equal(X.resultWords("SELF_RATING"), "An identity can't rate itself.");
});

test("what this identity gives is read page by page, from its own node at the head", async () => {
  serve();
  const page = (rows, next) => [200, { read: {}, data: rows, next }];
  reply[`/api/v1/chain/id/ratings/by-rater/${P}?matter=rep&limit=1000&at=head`] = () => page([rating(T, ART, "Art", 10, 57000)], "0x01");
  reply[`/api/v1/chain/id/ratings/by-rater/${P}?matter=rep&limit=1000&at=head&after=0x01`] = () => page([rating("0x" + "c3".repeat(32), X.categoryId("Music"), "Music", -300, 56000)], null);
  reply["/api/v1/chain/id/identities/by-handle/sample_other?at=head"] = () => [200, { read: {}, data: TID() }];
  reply[`/api/v1/chain/id/ratings/totals/${T}?matter=rep&at=head`] = () => [200, { read: {}, data: TOTALS }];
  const S = state({ form: { who: "sample_other", cat: "Art", value: "40" }, ask: {} });
  view(S);
  await settle();
  view(S);
  await settle();
  assert.match(words(S), /Now: 10 REP At most 349,700, above or below 0\./);
  for (const [p] of sent) assert.match(p, /^\/api\/v1\/chain\/id\//);
});

test("merges as the chain follows them: two steps to this identity is its own; a merged target with no rating from you offers the one it joined", () => {
  const J = "0x" + "d4".repeat(32);
  // sample_other joined J, and J joined this identity: rating it is rating yourself (0x2701)
  const two = state({ form: { who: "sample_other", cat: "Art", value: "5" }, ask: ASK({ "t:handle:sample_other": TID({ status: "merged", mergedInto: J }), [`t:id:${J}`]: TID({ principalId: J, handle: "sample_joined", status: "merged", mergedInto: P }), [`t:id:${P}`]: ID() }) });
  assert.match(words(two), /That identity joined yours, so it counts as your own\./);
  assert.ok(signOff(two));
  // the step between not read yet: nothing to sign
  const asking = state({ form: { who: "sample_other", cat: "Art", value: "5" }, ask: ASK({ "t:handle:sample_other": TID({ status: "merged", mergedInto: J }) }) });
  assert.match(words(asking), /Identity Checking…/);
  assert.ok(signOff(asking));
  // no rating from you in that category: no new one, and the one it joined is offered
  const fresh = state({ form: { who: "sample_other", cat: "Memes", value: "5" }, ask: ASK({ "t:handle:sample_other": TID({ status: "merged", mergedInto: J }), [`t:id:${J}`]: TID({ principalId: J, handle: "sample_joined" }) }) });
  assert.match(words(fresh), /sample_other joined sample_joined\. Rate sample_joined instead/);
  assert.match(words(fresh), /sample_other joined another identity, so it takes no new rating\./);
  assert.ok(signOff(fresh));
  all(view(fresh).main, "button").find((b) => textOf(b) === "Rate sample_joined instead").click();
  assert.equal(fresh.idf.form.who, "sample_joined");
});

test("under the pTDH row the room counts what this identity gives there: checked until its summary is read, then with the figures", () => {
  const book = X.bookOf([rating(T, ART, "Art", 10, 57000)]);
  const S = state({ ops: OPS(["PTDH_GRANT"]), form: { who: "sample_other", cat: "Art", value: "11" }, ask: ASK({ [`rb:${P}:rep`]: book }) });
  assert.match(words(S), /Checking the proxy TDH you have granted…/);
  assert.doesNotMatch(words(S), /can't read your TDH now/);
  assert.equal(signOff(S), true);
  // its summary (ptdh.js): a TDH of 350,000, 300,000 given as proxy TDH for REP, 10 given in its own name
  S.idv.ptdh = { holder: { gave: { rep: "300000", nic: "0", waveRep: "0", used: { rep: "0", nic: "0", waveRep: "0" } } }, lent: [] };
  assert.match(words(S), /At most 50,000, above or below 0\./);
  assert.equal(signOff(S), false);
  S.idf.form.value = "50001";
  assert.match(words(S), /The most you can give here is 50,000, above or below 0\. Your TDH is 350,000\. You give 10 REP yourself and grant 300,000 as proxy TDH for REP\./);
  assert.equal(signOff(S), true);
});

test("the draft check takes integers as decimal digits only: no 0x, no empty value", () => {
  const body = { matter: 1, targetKind: 1, target: T, category: ART, categoryName: "Art", value: "40", priorVersion: "57000" };
  const check = (draftBody) => {
    const d = draftOf({ opType: "RATING_SET", principal: P, signer: ME, body }, (t) => Object.assign(t.message.body, draftBody));
    return X.checkIdentityDraft(d.typedData, { op: "RATING_SET", body, principal: P, signer: ME, networkId: NET, maxFee: d.fee.maxFee, now: NOW });
  };
  assert.deepEqual(check({}), []);
  assert.match(check({ priorVersion: "0xdea8" })[0] || "", /its priorVersion isn't the one you chose/);
  assert.match(check({ value: "0x28" })[0] || "", /its value isn't the one you chose/);
  assert.match(check({ value: "" })[0] || "", /its value isn't the one you chose/);
  assert.match(check({ matter: "" })[0] || "", /its matter isn't the one you chose/);
  // and a request of none is never taken as 0
  const zero = { ...body, value: "0" };
  const d = draftOf({ opType: "RATING_SET", principal: P, signer: ME, body: zero }, (t) => { t.message.body.value = ""; });
  assert.match(X.checkIdentityDraft(d.typedData, { op: "RATING_SET", body: zero, principal: P, signer: ME, networkId: NET, maxFee: d.fee.maxFee, now: NOW })[0] || "", /its value isn't the one you chose/);
});

test("a rating taken back is said as that on its page", () => {
  const id = "0x" + "7e".repeat(32);
  const S = state({ path: `/identity/tx/${id}` });
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  S.idSent = { [id]: { op: "RATING_BACK", what: "0 REP for Art to sample_other", at: NOW, until: NOW + 3600000 } };
  assert.match(words(S), /^Rating taken back\./);
  // the change's ID links to its page on Chain, in a block or not yet
  S.idv.tx[id] = { txId: id, status: "pending" };
  assert.equal(all(view(S).main, "a").filter((a) => a.getAttribute("href") === `/chain/tx/${id}`).length, 1);
});
