// 6529 AI's providers on the validator's page (assets/providers.js,
// assets/aikeys.js): one input screen for each of PROVIDER_REGISTER,
// PROVIDER_UPDATE and SERVING_GRANT (both forms of the last), one record
// for each, listed on Transactions and drawn on Chain's transaction page,
// and shown only while this node's rule set runs the three. The keys,
// proofs, wallets and signatures are 6529 AI's fixed test values
// (crates/chain-tx/vectors/ai), on its devnet; every other figure
// is made up.
//
//   node --test crates/node-ui/tools/providers30.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.:])/g, "$1");
installDom();
// each case its own browser: no number an earlier case's change holds
beforeEach(() => clearNonces());
const P = await import("../assets/providers.js");
const K = await import("../assets/aikeys.js");
const C = await import("../assets/chain.js");
const R = await import("../assets/records.js");
const T = await import("../assets/transactions.js");
const E = await import("../assets/explorer.js");
const LIB = await import("../assets/lib.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const VEC = JSON.parse(src("../../chain-tx/vectors/ai/chain-transactions-vectors.json"));
const ROUTES_RS = src("../src/routes.rs");
const ASSETS_RS = src("../src/assets.rs");
const APP = src("../assets/app.js");
const vector = (name) => { const v = VEC.vectors.find((x) => x.name === name); assert.ok(v, name); return v; };

// ---------------------------------------------------------------- 6529 AI's test values
const NET = VEC.networkId;
const COW = VEC.accounts.cow.address;
const POSTER = VEC.accounts.secret1.address;
const TWO = vector("SERVING_GRANT accepted: two new keys, posted by another account");
const KEPT = vector("SERVING_GRANT accepted: one key kept, one new, one left out");
const [K1, K2] = TWO.body.keys;
const [P1, P2] = TWO.body.keyProofs;
const K3 = KEPT.body.keys[1], P3 = KEPT.body.keyProofs[0];
const REG = vector("PROVIDER_REGISTER accepted: the first provider, inference and VMs, one onion contact");
const ONION = REG.body.contact[0];
// A signed list's point of the chain (GET anchor): when a list naming epoch
// e can be posted until, on the vectors' slot clock, a week after e ended.
// e can be posted until, as GET anchor gives it: at the chain's 7-day keep,
// 7 days after e began, when its random number is deleted, an epoch before
// the week after it ended.
const epochStart = (e) => VEC.slotClock.genesisMs + Number(e) * VEC.slotClock.slotMs * VEC.slotClock.slotsPerEpoch;
const untilOf = (e) => epochStart(e) + 7 * 86_400_000;
const ANCHOR = (b) => ({ epoch: b.anchorEpoch, mix: b.anchorMix, endedAt: epochStart(b.anchorEpoch + 1), until: untilOf(b.anchorEpoch) });
const Z = "0x" + "0".repeat(64);
const lc = (x) => String(x).toLowerCase();
// the node's answers, and a draft made in the background after its timer
const settle = async () => { for (let i = 0; i < 4; i++) { await new Promise((r) => setTimeout(r, 2)); for (let j = 0; j < 4; j++) await new Promise((r) => setImmediate(r)); } };

// A wallet's ECDSA signature, made here for 6529 AI's "cow" wallet (its
// secret is keccak256("cow")): r || s || v, s in the lower half as the
// chain takes it. Affine arithmetic: slow and plain, for a few signatures.
const SPm = 2n ** 256n - 2n ** 32n - 977n, SN = K.SECP_N;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const md = (a, m) => ((a % m) + m) % m;
const inv = (a, m) => { let [r0, r1, s0, s1] = [md(a, m), m, 1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return md(s0, m); };
function padd(p, q) {
  if (!p) return q; if (!q) return p;
  const [x1, y1] = p, [x2, y2] = q;
  if (x1 === x2 && md(y1 + y2, SPm) === 0n) return null;
  const l = x1 === x2 ? md(3n * x1 * x1 * inv(2n * y1, SPm), SPm) : md((y2 - y1) * inv(x2 - x1, SPm), SPm);
  const x3 = md(l * l - x1 - x2, SPm);
  return [x3, md(l * (x1 - x3) - y1, SPm)];
}
const pmul = (k, p) => { let r = null; for (let n = k; n > 0n; n >>= 1n) { if (n & 1n) r = padd(r, p); p = padd(p, p); } return r; };
const w32 = (n) => n.toString(16).padStart(64, "0");
const COW_KEY = BigInt("0x" + C.keccak256([..."cow"].map((c) => c.charCodeAt(0))));
function ecdsa(digest, d, k = 0x6529a1n) {
  const R0 = pmul(k, [GX, GY]), r = md(R0[0], SN);
  let s = md(inv(k, SN) * (BigInt(digest) + r * d), SN), odd = R0[1] & 1n;
  if (s > SN / 2n) { s = SN - s; odd ^= 1n; }
  return "0x" + w32(r) + w32(s) + (27n + odd).toString(16);
}

// ---------------------------------------------------------------- the node
const NOW = KEPT.block.timeMs;
const CHAIN = (o = {}) => ({ state: "live", rule_version: 10, network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, ...o });
const OPS = (names = P.PROVIDER_OPS) => ({ ruleVersion: 10, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", ...names].map((name) => ({ name })) });
// the cow wallet's provider record after "two new keys": grant number 1, keys 1 and 2
const KEY = (i, k, o = {}) => ({ index: i, publicKey: k, activeFrom: 1797336000000, retiredAt: 0, ...o });
const RECORD = (o = {}) => ({ provider: COW, providerId: C.addressWord(COW), version: 1, status: "active", offers: 3, classes: 1, docCid: REG.body.docCid, docHash: REG.body.docHash, contact: [ONION], grantVersion: "1", registeredAt: 1797330930000, nextKeyIndex: 2, keys: [KEY(0, K1), KEY(1, K2)], retired: [], ...o });
const SMALL = /^uint(8|16|32)$/;
function draftOf(req, o = {}) {
  const spec = req.opType === "SERVING_GRANT" ? (req.variantCase === 2 ? P.SPECS.OWN : P.SPECS.POST) : req.opType === "PROVIDER_REGISTER" ? P.SPECS.REGISTER : P.SPECS.UPDATE;
  const header = { ruleVersion: 10, principal: Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.maxFee || "12000000000000000", maxWork: "524700", tipPerRU: "0" };
  const body = Object.fromEntries(spec.fields.map(([n, t]) => [n, t.endsWith("[]") ? req.body[n].map(lc) : /^uint/.test(t) ? (SMALL.test(t) ? Number(req.body[n]) : String(req.body[n])) : lc(req.body[n])]));
  if (o.tamper) o.tamper(body);
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.fields.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  return { txId: C.eip712Digest(typedData), typedData, unsigned: "0x01", fee: { maxWork: header.maxWork, worst: "5600000000000000", maxFee: header.maxFee, sizeBytes: 576 } };
}
let sent = [];
let reply = {};
const TXID = "0x" + "7e".repeat(32);
function serve(extra = {}) {
  sent = [];
  reply = {
    [`/api/v1/chain/id/providers/${COW}?at=head`]: () => [200, { read: {}, data: RECORD() }],
    [`/api/v1/chain/account/${COW}`]: () => [200, { available: "5000000000000000000" }],
    [`/api/v1/chain/account/${POSTER}`]: () => [200, { available: "2000000000000000000" }],
    "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b) }],
    "/api/v1/chain/id/submit": () => [200, { read: {}, data: { txId: TXID, accepted: true } }],
    // the newest final point, the one the vectors' key list names; and each
    // signed vector's point, at the head
    "/api/v1/chain/id/anchor": () => [200, { read: {}, data: ANCHOR(KEPT.body) }],
    [`/api/v1/chain/id/anchor/${KEPT.body.anchorEpoch}?at=head`]: () => [200, { read: {}, data: ANCHOR(KEPT.body) }],
    [`/api/v1/chain/id/anchor/${TWO.body.anchorEpoch}?at=head`]: () => [200, { read: {}, data: ANCHOR(TWO.body) }],
    ...extra,
  };
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p.endsWith("/submit")).map(([, b]) => b);
function wallet(account, o = {}) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => {
    w.calls.push([method, params]);
    if (method === "eth_requestAccounts") return [w.account];
    if (o.sign) return o.sign(JSON.parse(params[1]));
    return "0x" + "11".repeat(32) + "22".repeat(32) + "1b";
  } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
// the cow wallet signs as itself, the poster with a stand-in the mock node takes
const cowSigns = () => wallet(COW, { sign: (typed) => ecdsa(C.eip712Digest(typed), COW_KEY) });
function state(path, o = {}) {
  // a fresh tab: no change an earlier test sent is still on its way in it (pending.js)
  window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent");
  return {
    pvPreMs: 0, path, session: { admin: true, mode: "node", network: "devnet" }, chain: "chain" in o ? o.chain : CHAIN(), now: () => NOW / 1000,
    pv: { ops: "ops" in o ? o.ops : OPS(), tx: o.tx || {}, ex: o.ex || {} },
    pvf: { wallet: o.wallet === undefined ? wallet(o.account || COW) : o.wallet, account: o.account || COW, phase: "idle", msg: null, req: 0, form: o.form || {}, ask: {}, pre: null, draft: null, handover: null, seen: {} },
  };
}
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(m) { A.flashed = m; } }; return A; };
const view = (S, A = actions()) => P.providersPage(S, A);
const words = (S) => textOf(view(S).main);
const signButton = (S) => all(view(S).main, "button").find((b) => /^Sign (the list )?with MetaMask$/.test(textOf(b)));
const signOff = (S) => { const b = signButton(S); return !b || b.hasAttribute("disabled"); };
// draws five times with the node's answers in between: the record, the owners, the draft, the balance
const ready = async (S) => { for (let i = 0; i < 5; i++) { view(S); await settle(); } return S; };
const checkRows = (S) => [...new Set(all(view(S).main, "table.idchecktab").filter((t) => !t.classList.contains("pvdiff")).flatMap((t) => all(t, "tr")).filter((r) => r.children[0] && r.children[0].tagName === "TD").map((r) => textOf(r)))];

// ---------------------------------------------------------------- the chain's rules, in the page
test("SHA-512 and the tagged hashes: published values and 6529 AI's", () => {
  const b = (s) => [...new TextEncoder().encode(s)];
  assert.equal(K.toHex(K.sha512(b("abc"))), "0xddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  assert.equal(K.toHex(K.sha512([])), "0xcf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
  // two blocks: 112 bytes and more pad into a second
  assert.equal(K.toHex(K.sha512(b("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"))), "0x8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
  assert.equal(K.REGISTRY_DOMAIN_AI, VEC.grant.domain.salt);
});

test("a key list's wallet signature: rebuilt as the chain rebuilds it, and recovered to the provider's wallet", () => {
  const g = (b) => ({ account: b.account, authVersion: b.authVersion, keys: b.keys, keyProofs: b.keyProofs, postBefore: b.postBefore, anchorEpoch: b.anchorEpoch, anchorMix: b.anchorMix });
  for (const v of [TWO, KEPT]) {
    const typed = K.grantTypedData(NET, g(v.body));
    assert.equal(typed.message.purpose, VEC.grant.purpose);
    assert.equal(typed.message.postBeforeSeconds, K.secs(v.body.postBefore));
    assert.deepEqual([typed.message.anchorEpoch, typed.message.anchorMix], [String(v.body.anchorEpoch), v.body.anchorMix]);
    assert.equal(K.recoverAddress(K.grantDigest(NET, g(v.body)), v.body.signature), COW, v.name);
  }
  // a millisecond moved, another network, the keys reordered: another wallet
  assert.notEqual(K.recoverAddress(K.grantDigest(NET, { ...g(TWO.body), postBefore: TWO.body.postBefore + 1 }), TWO.body.signature), COW);
  assert.notEqual(K.recoverAddress(K.grantDigest("0x" + "11".repeat(32), g(TWO.body)), TWO.body.signature), COW);
  assert.notEqual(K.recoverAddress(K.grantDigest(NET, { ...g(TWO.body), keys: [K2, K1] }), TWO.body.signature), COW);
  // another point of the chain, or another random number for it: another wallet
  assert.notEqual(K.recoverAddress(K.grantDigest(NET, { ...g(TWO.body), anchorEpoch: TWO.body.anchorEpoch - 1 }), TWO.body.signature), COW);
  assert.notEqual(K.recoverAddress(K.grantDigest(NET, { ...g(TWO.body), anchorMix: Z }), TWO.body.signature), COW);
  // the typed data's type string is the vectors' ChainServingGrant's
  const t = K.grantTypedData(NET, g(TWO.body)).types.ChainServingGrant.map((f) => `${f.type} ${f.name}`).join(",");
  assert.equal(`ChainServingGrant(${t})ServingKey(bytes pubkey)`, VEC.grant.encodeType);
  // the forms the chain refuses (step 6): high s, v 29, r zero, 64 bytes
  for (const n of ["SERVING_GRANT refused: a high-s signature", "SERVING_GRANT refused: v 29", "SERVING_GRANT refused: a signature whose r is zero", "SERVING_GRANT refused: a signature of 64 bytes"]) {
    assert.ok(K.signatureProblem(vector(n).body.signature), n);
    assert.equal(K.recoverAddress(K.grantDigest(NET, g(TWO.body)), vector(n).body.signature), null, n);
  }
  // the tests' own signer is the same cow
  assert.equal(K.recoverAddress(K.toHex(Array(32).fill(7)), ecdsa(K.toHex(Array(32).fill(7)), COW_KEY)), COW);
});

test("serving keys and their proofs: the chain's enrollment rule, and ZIP-215", () => {
  for (const k of VEC.servingKeys) assert.ok(K.enrollable(k.publicKey), k.label);
  assert.ok(K.enrollable(VEC.mixedOrderKey.publicKey), "a key of mixed order is taken (1.17)");
  assert.equal(K.enrollable(vector("SERVING_GRANT refused: a small-order key").body.keys[0]), false);
  assert.equal(K.enrollable(vector("SERVING_GRANT refused: a key encoded with y not below p").body.keys[0]), false);
  assert.equal(K.enrollable("0x01" + "00".repeat(30) + "80"), false, "x = 0 with the sign bit: not the canonical encoding");
  assert.equal(K.enrollable("0x01" + "00".repeat(31)), false, "the identity");
  const holds = (k, p, a = COW, n = NET) => K.verifyEd25519(k, K.popDigest(n, k, a), p);
  assert.ok(holds(K1, P1) && holds(K2, P2) && holds(K3, P3));
  assert.equal(holds(K2, P1), false, "another key's proof");
  assert.equal(holds(K1, P1, POSTER), false, "made for another wallet");
  assert.equal(holds(K1, P1, COW, "0x" + "11".repeat(32)), false, "made for another network");
  const other = vector("SERVING_GRANT refused: a proof made for another network").body;
  assert.equal(holds(other.keys[1], other.keyProofs[0], other.account), false);
  // ZIP-215 takes a proof whose R isn't canonical, as the chain does
  const odd = vector("SERVING_GRANT accepted: a proof whose R is not canonical").body;
  assert.ok(odd.keyProofs.length >= 1);
  assert.ok(odd.keyProofs.some((p) => odd.keys.some((k) => holds(k, p, odd.account))));
});

test("contact addresses, the provider document and the offers: the chain's forms, in words", () => {
  const text = K.contactText(ONION);
  assert.match(text, /^\/onion3\/[a-z2-7]{56}:4529$/);
  assert.equal(K.toHex(K.contactBytes(text).bytes), ONION);
  assert.equal(K.toHex(K.contactBytes(text.replace(/^\/onion3\/(.*):/, "$1.onion:")).bytes), ONION);
  for (const t of ["/ip4/192.0.2.10/tcp/443", "/ip6/2001:db8::10/udp/4529/quic-v1", "/ip4/192.0.2.10/udp/9/quic-v1", "/ip6/::1/tcp/1"]) assert.equal(K.contactText(K.contactBytes(t).bytes), t);
  assert.match(K.contactBytes("/ip4/192.0.2.10/tcp/443/p2p/12D3Koo").problem, /Leave out \/p2p\//);
  assert.match(K.contactBytes("/ip4/192.0.2.10/udp/443/quic").problem, /quic-v1/);
  assert.match(K.contactBytes("/ip4/192.0.2.10/tcp/0").problem, /port is a number from 1 to 65535/);
  assert.match(K.contactBytes("/ip4/192.0.2.300/tcp/80").problem, /four numbers from 0 to 255/);
  const v2 = text.replace(/:4529$/, "").replace(/.$/, "c"); // the version byte's bits changed
  assert.ok(K.contactBytes(`${v2}:4529`).problem);
  assert.equal(K.contactList("").problem, "Add at least one address.");
  assert.match(K.contactList(`${text}\n${text}`).problem, /Address 2 is listed twice/);
  assert.match(K.contactList("/ip4/198.51.100.4/tcp/1\n/ip4/198.51.100.4/tcp/2\n/ip4/198.51.100.4/tcp/3\n/ip4/198.51.100.4/tcp/4").problem, /at most 3/);
  assert.deepEqual(K.contactList(`${text}\n/ip4/192.0.2.10/tcp/443`).list.length, 2);
  // the document: a CIDv1 with SHA-256, as text; a raw one's fingerprint is its own hash
  const cid = K.cidText(REG.body.docCid);
  assert.match(cid, /^b[a-z2-7]+$/);
  assert.equal(K.toHex(K.cidBytes(cid).bytes), REG.body.docCid);
  assert.equal(K.rawCidHash(K.cidBytes(cid).bytes), REG.body.docHash);
  assert.match(K.cidBytes("bafkqaaa").problem, /isn't a document ID this chain takes/);
  assert.deepEqual(K.cidBytes("").bytes, []);
  // offers and kinds of AI (step 6, checks 1 and 2)
  assert.equal(K.offersProblem(0, 0), "Choose at least one thing to offer.");
  assert.equal(K.offersProblem(1, 0), "Choose at least one kind of AI.");
  assert.equal(K.offersProblem(2, 1), "Kinds of AI go with AI models only.");
  assert.equal(K.offersProblem(32, 0), "That isn't an offer the chain knows.");
  assert.equal(K.offersProblem(3, 1), null);
  assert.equal(K.offerWords(3), "AI models and virtual machines");
  assert.equal(K.offerWords(31), "AI models, virtual machines, app hosting, file storage (IPFS) and internet access");
  assert.equal(K.classWords(5), "standard and secure hardware");
});

// ---------------------------------------------------------------- the gate
test("shown only when the node's rule set runs the three: GET ops, never a date or a version number", () => {
  // the screens' gate: every one of the three, never some
  const open = (ops) => LIB.opListed(ops, ...P.PROVIDER_OPS);
  assert.equal(open(OPS()), true);
  assert.equal(open(OPS(["PROVIDER_REGISTER", "PROVIDER_UPDATE"])), false);
  assert.equal(open(null), false);
  // Transactions reads GET ops itself (S.idv.ops), as every family's entries do
  const tx = (ops, chain = CHAIN()) => { const S = { path: "/transactions", session: { admin: true }, chain, idv: { ops, tx: {} } }; return textOf(T.transactionsPage(S, actions()).main); };
  // a later rule version without the row: shut; an earlier number with it: open
  assert.doesNotMatch(tx(OPS([]), CHAIN({ rule_version: 99 })), /6529 AI|Become an AI provider|serving keys/);
  assert.doesNotMatch(tx(undefined), /6529 AI|Become an AI provider/, "not before GET ops answers");
  assert.doesNotMatch(tx(null), /6529 AI|Become an AI provider/, "nor with no such route");
  // two of the three: none of the four, not a closed entry
  for (const missing of P.PROVIDER_OPS) assert.doesNotMatch(tx(OPS(P.PROVIDER_OPS.filter((n) => n !== missing))), /6529 AI|Become an AI provider|serving keys|key list/, missing);
  // under the page's heading for 6529 AI (transactions.js GROUP_LABELS)
  assert.match(tx(OPS(), CHAIN({ rule_version: 1 })), /6529 AI Become an AI provider Lists a wallet as a 6529 AI provider\. That wallet signs and pays the fee\. Change your provider listing .* Publish serving keys .* Post a signed key list One a provider's wallet signed and gave you\. Your wallet pays the fee\./);
  // each entry names the operation it sends, and opens its screen empty
  assert.deepEqual(P.txEntries({ idv: { ops: OPS() } }).entries.map((e) => [e.route, e.op, e.start === P.resetProviderFlow]), [[P.PV.register, "PROVIDER_REGISTER", true], [P.PV.listing, "PROVIDER_UPDATE", true], [P.PV.keys, "SERVING_GRANT", true], [P.PV.post, "SERVING_GRANT", true]]);
  // the screens keep their own read of GET ops; Transactions doesn't ask it
  assert.ok(APP.includes("if (node && isProviderPath(S.path)) providerReads(S, get, () => { lastKey = \"\"; });"));
  const links = all(T.transactionsPage({ path: "/transactions", session: { admin: true }, chain: CHAIN(), idv: { ops: OPS(), tx: {} } }, actions()).main, "a").map((a) => a.getAttribute("href"));
  for (const p of Object.values(P.PV)) {
    assert.ok(links.includes(p), p);
    assert.ok(ROUTES_RS.includes(`"${p}",`), `${p} is served (routes.rs PAGES)`);
  }
  assert.match(ROUTES_RS, /strip_prefix\("\/providers\/tx\/"\)/);
  assert.ok(ASSETS_RS.includes('"providers.js"') && ASSETS_RS.includes('"aikeys.js"'));
  // each screen's states before it opens
  const say = (o) => words(state(P.PV.keys, o));
  assert.match(say({ ops: OPS([]) }), /^AI providers aren't open yet\. They open with a chain update\./);
  assert.match(say({ ops: null }), /doesn't read AI providers\. They come with an update\./);
  assert.match(say({ ops: undefined }), /Reading the 6529 chain/);
  // GET ops failing with anything but a 404: said, never "Reading" for good
  const failing = { path: P.PV.keys, pv: { ops: undefined, tx: {}, ex: {} } };
  let drawn = 0;
  P.providerReads(failing, (name, path, ms, apply, onErr) => { if (name === "pv:ops") onErr({ status: 503 }); }, () => { drawn++; });
  assert.deepEqual([failing.pv.opsFailed, drawn], [true, 1]);
  const nf = state(P.PV.keys, { ops: undefined });
  nf.pv.opsFailed = true;
  assert.match(words(nf), /^AI providers This validator didn't answer\. This page asks it again every few seconds\./);
  assert.match(say({ chain: null }), /doesn't run the 6529 chain/);
  assert.match(say({ chain: CHAIN({ state: "catching_up" }) }), /catching up/);
  assert.equal(P.screenOf(state(P.PV.keys)), "open");
  // a page opened without the one-time link only shows
  const ro = state(P.PV.register);
  ro.session.admin = false;
  assert.match(words(ro), /can only show things/);
  assert.ok(signOff(ro));
});

// ---------------------------------------------------------------- PROVIDER_REGISTER
const NEW = "0x" + "5eed".repeat(10);
const registerState = (form, o = {}) => {
  serve({ [`/api/v1/chain/id/providers/${NEW}?at=head`]: () => [404, { error: { code: "not_found", message: "none" } }], [`/api/v1/chain/account/${NEW}`]: () => [200, { available: o.balance || "5000000000000000000" }], ...(o.serve || {}) });
  return state(P.PV.register, { account: NEW, wallet: wallet(NEW), form });
};
const ONION_TEXT = K.contactText(ONION);

test("Become an AI provider: checks the listing as the chain does, shows the fee, who pays, and what the wallet shows", async () => {
  const S = await ready(registerState({ offers: 3, classes: 1, contacts: ONION_TEXT, cid: K.cidText(REG.body.docCid) }));
  const w = words(S);
  assert.match(w, /^Become an AI provider\. Lists a wallet as a 6529 AI provider: what it offers and where it's reached\. Serving keys come next\./);
  assert.match(w, /0x5eed…5eed becomes a 6529 AI provider offering AI models and virtual machines \(standard\), reached at 1 address\. It takes no requests until you publish serving keys\./);
  assert.match(w, /Fee: up to 0\.02 \$fake6529\. Paid by this wallet, 0x5eed…5eed, which holds 5\.00\./);
  assert.match(w, /Standard runs open models on your machines\. Proved gives answers anyone can check\. Secure hardware keeps prompts hidden, even from you\. Another company's AI passes requests on to that company, which can read them\./);
  assert.equal(signOff(S), false);
  assert.deepEqual(checkRows(S), ["offers 3 AI models and virtual machines", "classes 1 Standard", `docCid ends ${REG.body.docCid.slice(-8)} the document`, `docHash ends ${REG.body.docHash.slice(-8)} the document's fingerprint`, "contact 1 address, written as hex", "maxFee 12000000000000000 at most 0.012 $fake6529, written with 18 decimal places"]);
  // Sign: the node drafts exactly this listing, the draft is checked, the wallet signs, the node sends it
  const A = actions();
  all(view(S, A).main, "button").find((b) => textOf(b) === "Sign with MetaMask").click();
  await settle();
  assert.equal(A.went, P.txPath(TXID), "on to the change's own page");
  const d = drafts().at(-1);
  assert.deepEqual(d, { opType: "PROVIDER_REGISTER", principal: null, signer: NEW, body: { offers: 3, classes: 1, docCid: REG.body.docCid, docHash: REG.body.docHash, contact: [ONION] } });
  assert.equal(submits().length, 1);
  assert.equal(S.pvf.phase, "idle");
});

test("Become an AI provider: what the chain refuses is said, and Sign stays off", async () => {
  const cases = [
    [{ offers: 0, contacts: ONION_TEXT }, /Choose at least one thing to offer\./],
    [{ offers: 1, contacts: ONION_TEXT }, /Choose at least one kind of AI\./],
    [{ offers: 2, contacts: "/ip4/192.0.2.10/tcp/443/p2p/x" }, /Leave out \/p2p\/ and anything after the port\./],
    [{ offers: 2, contacts: `${ONION_TEXT}\n${ONION_TEXT}` }, /Address 2 is listed twice\./],
    [{ offers: 2, contacts: ONION_TEXT, cid: "bafkqaaa" }, /isn't a document ID this chain takes/],
  ];
  for (const [form, re] of cases) {
    const S = await ready(registerState(form));
    assert.match(words(S), re, JSON.stringify(form));
    assert.ok(signOff(S), JSON.stringify(form));
  }
  // a document that isn't raw needs its fingerprint; a raw one carries it
  const pb = K.cidBytes(K.cidText(REG.body.docCid)).bytes.slice();
  pb[1] = 0x70; // dag-pb
  const S = await ready(registerState({ offers: 2, contacts: ONION_TEXT, cid: K.cidText(pb) }));
  assert.match(words(S), /Add the document's fingerprint\./);
  assert.match(words(S), /The document your 6529 AI app publishes about your provider\. Copy its ID from the app\./);
  assert.ok(signOff(S));
  // a wallet that is a provider already: Change its listing instead (the chain's 0x1003)
  serve();
  const again = await ready(state(P.PV.register, { form: { offers: 2, contacts: ONION_TEXT } }));
  assert.match(words(again), /This wallet is already an AI provider\. Change its listing instead\./);
  assert.ok(all(view(again).main, "a").some((a) => a.getAttribute("href") === P.PV.listing));
  assert.ok(signOff(again));
  // a wallet that holds less than the fee
  const poor = await ready(registerState({ offers: 2, contacts: ONION_TEXT }, { balance: "1000000000000000" }));
  assert.match(words(poor), /This wallet holds 0\.00 \$fake6529, less than the fee\. Send it a little \$fake6529 from another wallet\./);
  assert.ok(signOff(poor));
});

test("a draft that isn't the listing asked for never reaches the wallet", async () => {
  const S = await ready(registerState({ offers: 3, classes: 1, contacts: ONION_TEXT }));
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b, { tamper: (body) => { body.offers = 31; } }) }];
  signButton(S).click();
  await settle();
  assert.match(S.pvf.msg, /prepared a different transaction from the one you asked for, so it never reached MetaMask: its offers isn't the one you chose\. Nothing was changed\./);
  assert.equal(S.pvf.wallet.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
  // the node's refusal in words
  reply["/api/v1/chain/id/draft"] = () => [422, { error: { code: "inadmissible", message: "0x1003 ALREADY_EXISTS, detail 0" } }];
  S.pvf.msg = null;
  signButton(S).click();
  await settle();
  assert.equal(S.pvf.msg, "This wallet is already an AI provider. Nothing was changed.");
});

// ---------------------------------------------------------------- PROVIDER_UPDATE
test("Change your provider listing: starts from the chain's, pauses or resumes as the status allows, and refuses no change", async () => {
  serve();
  const S = await ready(state(P.PV.listing));
  assert.equal(S.pvf.form.contacts, ONION_TEXT, "the listing on the chain, as text");
  assert.match(words(S), /Nothing would change\. Change a field, or pause or resume\./);
  assert.ok(signOff(S));
  assert.match(words(S), /Keep taking requests Pause/);
  assert.doesNotMatch(words(S), /Resume/, "an active provider can't resume (the chain's 0x305C)");
  S.pvf.form.pause = 1;
  await ready(S);
  assert.match(words(S), /Your provider pauses: the network sends it no requests until you resume\./);
  assert.match(words(S), /Requests Taking them Paused/);
  assert.equal(signOff(S), false);
  assert.ok(checkRows(S).includes("expectedVersion 1 the listing you're changing"));
  assert.ok(checkRows(S).includes("pause 1 pause"));
  signButton(S).click();
  await settle();
  assert.deepEqual(drafts().at(-1).body, { expectedVersion: 1, offers: 3, classes: 1, docCid: REG.body.docCid, docHash: REG.body.docHash, pause: 1, contact: [ONION] });
  // paused: stay paused or resume, never pause again
  serve({ [`/api/v1/chain/id/providers/${COW}?at=head`]: () => [200, { read: {}, data: RECORD({ status: "paused", version: 2 }) }] });
  const p = await ready(state(P.PV.listing));
  assert.match(words(p), /Stay paused Resume/);
  assert.doesNotMatch(words(p), /\bPause\b/);
  // a field alone is a change
  p.pvf.form.contacts = `${ONION_TEXT}\n/ip4/192.0.2.10/udp/4529/quic-v1`;
  await ready(p);
  assert.match(words(p), /Your listing changes\. Your serving keys stay as they are\./);
  assert.match(words(p), /Reached at .* \/ip4\/192\.0\.2\.10\/udp\/4529\/quic-v1/);
  assert.equal(signOff(p), false);
  // a wallet that isn't a provider
  serve({ [`/api/v1/chain/id/providers/${COW}?at=head`]: () => [404, { error: { code: "not_found", message: "none" } }] });
  const none = await ready(state(P.PV.listing));
  assert.match(words(none), /This wallet isn't an AI provider yet\./);
  assert.ok(signOff(none));
});

// ---------------------------------------------------------------- SERVING_GRANT, the own form
const keysState = (form, o = {}) => { serve(o.serve || {}); return state(P.PV.keys, { form, wallet: o.wallet }); };

test("Publish serving keys, the own form: kept, new and stopped keys, the times, the fee, and the body the chain checks", async () => {
  const S = await ready(keysState({ stop: { [K1]: true }, added: `${K3} ${P3}` }));
  const w = words(S);
  assert.match(w, /^Publish serving keys\. Serving keys are the keys your AI computers sign their work with\./);
  assert.match(w, /Your keys on the chain 2 of 60/);
  assert.match(w, /0x9d947e…eee41d Stops/);
  assert.match(w, /0x07d6b3…c19d1f Kept/);
  assert.match(w, /1 new key, each with its proof\./);
  assert.match(w, /Your serving keys become these 2: 1 kept, 1 new\. 1 key stops serving\./);
  assert.match(w, /Keys left out stop at the next full hour after it's in a block, about .*\. New keys start an hour after that, about /);
  assert.match(w, /Fee: up to 0\.02 \$fake6529\. Paid by this wallet, 0xcd2a…d826, which holds 5\.00\./);
  assert.equal(signOff(S), false);
  const rows = checkRows(S);
  assert.ok(rows.includes("account ends d826 your provider's wallet"));
  assert.ok(rows.includes("authVersion 2 key list number 2"));
  assert.ok(rows.includes("keyCount 2 2 keys"));
  assert.ok(rows.some((r) => /^postBefore \d+ posted before /.test(r)));
  // the copy button copies the whole key
  assert.ok(all(view(S).main, "button").some((b) => b.getAttribute("aria-label") === `Copy ${K1}`));
  signButton(S).click();
  await settle();
  const d = drafts().at(-1);
  assert.equal(d.variantCase, 2);
  assert.equal(d.opType, "SERVING_GRANT");
  assert.deepEqual({ ...d.body, postBefore: undefined, postBeforeSeconds: undefined }, { account: COW, authVersion: "2", keys: [K2, K3], keyProofs: [P3], keyCount: 2, postBefore: undefined, postBeforeSeconds: undefined });
  assert.equal(Number(d.body.postBefore) % 1000, 0, "whole seconds, so the date shown is exact");
  assert.equal(d.body.postBeforeSeconds, String(Number(d.body.postBefore) / 1000));
  assert.ok(Number(d.body.postBefore) - NOW <= 86_400_000 && Number(d.body.postBefore) > NOW, "a day after drafting, never past the chain's 7 days");
  assert.equal(submits().length, 1);
});

test("a wallet's announcement is only read: a frozen wallet, info and provider still sign", async () => {
  const w = wallet(COW);
  w.provider.on = () => {};
  Object.freeze(w.info); Object.freeze(w.provider); Object.freeze(w);
  const S = await ready(keysState({ stop: { [K1]: true }, added: `${K3} ${P3}` }, { wallet: w }));
  assert.match(words(S), /Your keys on the chain 2 of 60/);
  assert.equal(signOff(S), false);
  signButton(S).click();
  await settle();
  assert.equal(submits().length, 1);
});

test("Publish serving keys: what the chain refuses is said, line by line, and Sign stays off", async () => {
  const cases = [
    [{ added: `${K1} ${P1}` }, /This key already serves\. Keep it in the list above instead of adding it\./],
    [{ added: `${K3} ${P1}` }, /This proof wasn't made by this key for this wallet on this chain\. Make it again on the serving computer\./],
    [{ added: `${K3}` }, /A serving key is 0x and 64 characters, digits and a to f, then its proof, 0x and 128 characters\./],
    [{ added: `${K3} ${P3.slice(0, -2)}` }, /A proof is 0x and 128 characters/],
    [{ added: `${K3} ${P3}\n${K3} ${P3}` }, /Line 2: this key is in the list twice\./],
    // the counts come first: 25 new keys is said before any line is checked
    [{ added: Array.from({ length: 25 }, (_, i) => `0x${(i + 1).toString(16).padStart(64, "0")} ${P3}`).join("\n") }, /Add at most 24 new keys at once\. Publish the rest in a second list\./],
    // the same key twice is said as such, not counted twice
    [{ added: Array.from({ length: 25 }, () => `${K3} ${P3}`).join("\n") }, /Line 2: this key is in the list twice\./],
    [{ added: `${vector("SERVING_GRANT refused: a small-order key").body.keys[0]} ${P3}` }, /this isn't a key the chain takes/i],
  ];
  for (const [form, re] of cases) {
    const S = await ready(keysState(form));
    assert.match(words(S), re, JSON.stringify(form).slice(0, 80));
    assert.ok(signOff(S));
  }
  // another provider's key (the chain's 0x3008): the node's owner record says so
  const theirs = await ready(keysState({ added: `${K3} ${P3}` }, { serve: { [`/api/v1/chain/id/providers/keys/${K3}?at=head`]: () => [200, { read: {}, data: { publicKey: K3, provider: POSTER, keyIndex: 0, listed: true } }] } }));
  assert.match(words(theirs), /this key belongs to another provider\. A key serves one provider for good\./i);
  assert.ok(signOff(theirs));
  // its own retired key comes back with its proof
  const back = await ready(keysState({ added: `${K3} ${P3}` }, { serve: { [`/api/v1/chain/id/providers/keys/${K3}?at=head`]: () => [200, { read: {}, data: { publicKey: K3, provider: COW, keyIndex: 0, listed: false } }] } }));
  assert.equal(signOff(back), false);
  // stopping every key asks first
  const allOff = await ready(keysState({ stop: { [K1]: true, [K2]: true } }));
  assert.match(words(allOff), /This stops every serving key\. Your provider can't serve until you publish keys again\./);
  assert.ok(signOff(allOff));
  all(view(allOff).main, "button").find((b) => textOf(b) === "Stop every key").click();
  await ready(allOff);
  assert.equal(signOff(allOff), false);
  assert.match(words(allOff), /Every serving key stops\./);
  // 60 keys in all (the chain's step 1): a 61st is refused
  const fake = (i) => `0x${i.toString(16).padStart(64, "0")}`;
  const big = keysState({});
  const L = P.keyList(big, actions(), RECORD({ keys: Array.from({ length: 60 }, (_, i) => KEY(i, fake(i))) }), { added: `${K3} ${P3}` }, COW);
  assert.equal(L.problem, "A key list holds at most 60 keys. Stop some first.");
  // a full list and a typed key it already lists: that key's own words, never the count
  const again = P.keyList(big, actions(), RECORD({ keys: Array.from({ length: 60 }, (_, i) => KEY(i, fake(i))) }), { added: `${fake(7)} ${P3}` }, COW);
  assert.equal(again.problem, "This key already serves. Keep it in the list above instead of adding it.");
  // and a list handed on: 61 keys, or 25 new ones, before anything else
  const g = (n, p) => ({ network: NET, account: COW, authVersion: "2", keys: Array.from({ length: n }, (_, i) => fake(i + 1)), keyProofs: Array.from({ length: p }, () => P3), postBefore: String(KEPT.body.postBefore), signature: KEPT.body.signature });
  assert.equal(P.listProblem(big, actions(), g(61, 0), RECORD(), NOW), "It lists more than 60 keys, so the chain refuses it.");
  assert.equal(P.listProblem(big, actions(), g(30, 25), RECORD(), NOW), "It adds more than 24 keys at once, so the chain refuses it.");
  assert.equal(P.listProblem(big, actions(), { ...g(0, 2), keys: [K1] }, RECORD(), NOW), "It has more proofs than keys, so the chain refuses it.");
});

// ---------------------------------------------------------------- SERVING_GRANT, the signed form
test("the signed form, step one: the provider's wallet signs the list, pays nothing, and gets text to hand on", async () => {
  const S = await ready(keysState({ added: `${K3} ${P3}`, form: "signed", days: 3 }, { wallet: cowSigns() }));
  const w = words(S);
  assert.match(w, /This wallet signs the list and pays nothing\. Whoever posts it pays the fee, such as one of your computers\./);
  assert.match(w, /It can be posted for A day 3 days A week Until /);
  assert.doesNotMatch(w, /Fee: up to/, "no fee for the provider's wallet");
  const rows = checkRows(S);
  assert.ok(rows.includes("purpose These keys may serve 6529 AI offers… the fixed sentence: nothing else"));
  assert.ok(rows.includes(`networkId ends ${NET.slice(-4)} this chain`));
  assert.ok(rows.includes("authVersion 2 key list number 2"));
  assert.ok(rows.includes("keyCount 3 3 keys"));
  // its point of the chain, in plain words: the epoch in full, the random number by its end
  assert.ok(rows.includes(`anchorEpoch (Chain epoch) ${KEPT.body.anchorEpoch} a recent point of the chain: the list can be posted only within 7 days after it`));
  assert.ok(rows.includes(`anchorMix (not every wallet shows it) ends ${KEPT.body.anchorMix.slice(-4)} the chain's random number at that point, so the list fits this chain alone`));
  assert.match(w, /The list is tied to the chain's latest final point, so it can be posted only within a week of it\./);
  assert.ok(all(view(S).main, "button").find((b) => textOf(b) === "Sign the list with MetaMask"));
  all(view(S).main, "button").find((b) => textOf(b) === "Sign the list with MetaMask").click();
  await settle();
  assert.equal(drafts().length, 0, "no transaction, no draft");
  assert.ok(S.pvf.handover);
  const t = words(S);
  assert.match(t, /Signed\. Hand this text to whoever posts it\./);
  assert.match(t, /Anyone with this text can post it once, until .*, on Post a signed key list\. They pay the fee; your wallet pays nothing\./);
  // what it hands on reads back, checks out, and is the list signed
  const r = P.readHandover(S.pvf.handover.text);
  assert.deepEqual({ ...r.list, postBefore: undefined, signature: undefined }, { network: NET, account: COW, authVersion: "2", keys: [K1, K2, K3], keyProofs: [P3], postBefore: undefined, anchorEpoch: String(KEPT.body.anchorEpoch), anchorMix: KEPT.body.anchorMix, signature: undefined });
  assert.ok(Number(r.list.postBefore) - NOW <= 3 * 86_400_000);
  assert.ok(Number(r.list.postBefore) <= untilOf(KEPT.body.anchorEpoch));
  assert.equal(K.recoverAddress(K.grantDigest(NET, r.list), r.list.signature), COW);
  // a wallet that signs as another wallet: nothing is handed on
  const wrong = await ready(keysState({ added: `${K3} ${P3}`, form: "signed" }));
  all(view(wrong).main, "button").find((b) => textOf(b) === "Sign the list with MetaMask").click();
  await settle();
  assert.equal(wrong.pvf.handover, null);
  assert.match(wrong.pvf.msg, /signed as another wallet, or in a form the chain can't use\. Nothing was handed on\./);
  // a week asked for: no later than a week after its point of the chain
  const week = await ready(keysState({ added: `${K3} ${P3}`, form: "signed", days: 7 }, { wallet: cowSigns() }));
  all(view(week).main, "button").find((b) => textOf(b) === "Sign the list with MetaMask").click();
  await settle();
  assert.equal(Number(P.readHandover(week.pvf.handover.text).list.postBefore), Math.floor(untilOf(KEPT.body.anchorEpoch) / 1000) * 1000);
  // no point the node can name, or one that has nearly run out: no list to sign
  for (const [reply, re] of [
    [() => [404, { error: { code: "not_found", message: "none" } }], /This node can't name a recent final point of the chain yet, so a signed list can't be made now\./],
    [() => [200, { read: {}, data: { ...ANCHOR(KEPT.body), until: NOW + 30_000 } }], /can't name a recent final point/],
    [() => [503, { error: { code: "unavailable", message: "busy" } }], /This node didn't answer\. It's asked again in a moment\./],
  ]) {
    const none = await ready(keysState({ added: `${K3} ${P3}`, form: "signed" }, { wallet: cowSigns(), serve: { "/api/v1/chain/id/anchor": reply } }));
    assert.match(words(none), re, re.source);
    assert.ok(!all(view(none).main, "button").find((b) => textOf(b) === "Sign the list with MetaMask") || all(view(none).main, "button").find((b) => textOf(b) === "Sign the list with MetaMask").hasAttribute("disabled"), re.source);
  }
});

const postState = (list, o = {}) => {
  serve({ [`/api/v1/chain/id/providers/${COW}?at=head`]: () => [200, { read: {}, data: o.record || RECORD() }], ...(o.serve || {}) });
  const by = o.account || POSTER;
  return state(P.PV.post, { account: by, wallet: wallet(by), form: { list }, ...(o.chain ? { chain: o.chain } : {}) });
};
const listText = (b, o = {}) => JSON.stringify({ type: "6529-ai-key-list", network: NET, account: b.account, authVersion: String(b.authVersion), keys: b.keys, keyProofs: b.keyProofs, postBefore: String(b.postBefore), anchorEpoch: String(b.anchorEpoch), anchorMix: b.anchorMix, signature: b.signature, ...o });

test("the signed form, step two: anyone posts it, sees what it sets and that their own wallet pays", async () => {
  const S = await ready(postState(listText(KEPT.body)));
  const w = words(S);
  assert.match(w, /^Post a signed key list\. Posts serving keys a provider's wallet signed and handed to you\. Your wallet pays the fee\./);
  assert.match(w, /Signed by the provider's wallet, 0xcd2a…d826\. Key list number 2\./);
  assert.match(w, /0x07d6b3…c19d1f Kept/);
  assert.match(w, /0xd05c04…23327d New/);
  assert.match(w, /1 key the provider has now stops serving\./);
  assert.match(w, /You post serving keys for 0xcd2a…d826: 2 keys, 1 new\./);
  assert.match(w, /Fee: up to 0\.02 \$fake6529\. Your wallet pays it: 0x7e5f…5bdf, which holds 2\.00\. The provider's wallet pays nothing\./);
  assert.equal(signOff(S), false);
  // the wallet's lines name the list's point of the chain
  assert.ok(checkRows(S).includes(`anchorEpoch (Chain epoch) ${KEPT.body.anchorEpoch} a recent point of the chain: the list can be posted only within 7 days after it`));
  signButton(S).click();
  await settle();
  const d = drafts().at(-1);
  assert.equal(d.variantCase, 1);
  assert.equal(d.signer, POSTER);
  assert.deepEqual(d.body, { account: COW, authVersion: "2", keys: KEPT.body.keys, keyProofs: KEPT.body.keyProofs, keyCount: 2, postBefore: String(KEPT.body.postBefore), anchorEpoch: String(KEPT.body.anchorEpoch), anchorMix: KEPT.body.anchorMix, signature: KEPT.body.signature });
  assert.equal(submits().length, 1);
  // the provider's own wallet posts its list: it pays, and no line says the provider pays nothing
  const own = await ready(postState(listText(KEPT.body), { account: COW }));
  const ow = words(own);
  assert.match(ow, /Fee: up to 0\.02 \$fake6529\. Paid by this wallet, the provider's own, 0xcd2a…d826, which holds 5\.00\./);
  assert.match(ow, /The provider's own wallet\. It posts the list and pays the fee\./);
  assert.match(ow, /You post your provider's serving keys: 2 keys, 1 new\./);
  assert.doesNotMatch(ow, /pays nothing/);
  assert.equal(signOff(own), false);
  signButton(own).click();
  await settle();
  assert.deepEqual([drafts().at(-1).variantCase, drafts().at(-1).signer], [1, COW]);
  // nothing pasted yet: what to paste, and nothing to sign
  const empty = postState("");
  assert.match(words(empty), /Paste the whole text the provider's wallet made on Publish serving keys\./);
  assert.ok(signOff(empty));
  // the first list, both keys new, on a record with none
  const first = await ready(postState(listText(TWO.body), { record: RECORD({ grantVersion: "0", keys: [], nextKeyIndex: 0 }) }));
  assert.match(words(first), /You post serving keys for 0xcd2a…d826: 2 keys, 2 new\./);
  assert.equal(signOff(first), false);
});

test("the signed form, step two: every list the chain refuses is said, and nothing is drafted", async () => {
  const highS = (sig) => { const b = sig.slice(2), s = BigInt("0x" + b.slice(64, 128)), v = parseInt(b.slice(128), 16); return "0x" + b.slice(0, 64) + w32(SN - s) + (v === 27 ? 28 : 27).toString(16); };
  assert.equal(K.recoverAddress(K.grantDigest(NET, { ...KEPT.body }), KEPT.body.signature), COW);
  assert.equal(K.signatureProblem(highS(KEPT.body.signature)), "isn't in the form the chain takes");
  const cases = [
    [listText(KEPT.body, { network: "0x" + "11".repeat(32) }), {}, /It was signed for another network, so this chain can't take it\./],
    [listText(KEPT.body), { record: RECORD({ grantVersion: "2" }) }, /It's key list number 2, and the provider has published number 2 already, so it can't be posted\./],
    [listText(KEPT.body), { record: RECORD({ grantVersion: "0" }) }, /the provider's next is number 1\. It can be posted only once number 1 is on the chain\./],
    [listText({ ...KEPT.body, postBefore: KEPT.body.postBefore + 1 }), {}, /Its signature isn't the provider wallet's, so the chain refuses it\./],
    [listText({ ...KEPT.body, keys: [...KEPT.body.keys].reverse() }), {}, /Its signature isn't the provider wallet's/],
    [listText(KEPT.body), { record: RECORD({ keys: [KEY(0, K1)] }) }, /lists a key as kept that the provider no longer has/],
    [listText(KEPT.body), { record: RECORD({ keys: [KEY(0, K1), KEY(1, K2), KEY(2, K3)] }) }, /carries a proof for a key the provider already has/],
    [listText(KEPT.body), { record: false, serve: { [`/api/v1/chain/id/providers/${COW}?at=head`]: () => [404, { error: { code: "not_found", message: "none" } }] } }, /That wallet isn't an AI provider/],
    // the same signature with s in the upper half, v flipped: the same wallet, a form the chain refuses
    [listText(KEPT.body, { signature: highS(KEPT.body.signature) }), {}, /Its signature isn't in the form the chain takes, so the chain refuses it\./],
    [listText(KEPT.body, { signature: vector("SERVING_GRANT refused: v 29").body.signature }), {}, /Its signature doesn't end in 27 or 28, so the chain refuses it\./],
    [listText({ ...KEPT.body, keys: [K2, K2] }), {}, /Key 2 is listed twice/],
    // its point of the chain: one this node doesn't hold (not final, or
    // gone); another branch's random number; past its week
    [listText({ ...KEPT.body, anchorEpoch: KEPT.body.anchorEpoch + 1 }), {}, /This node hasn't reached that point of the chain yet, or it is more than a week old\. Wait a minute, or ask the provider for a new list\./],
    [listText(KEPT.body), { serve: { [`/api/v1/chain/id/anchor/${KEPT.body.anchorEpoch}?at=head`]: () => [200, { read: {}, data: { ...ANCHOR(KEPT.body), mix: Z } }] } }, /It's tied to a point on another branch of the chain, so the chain refuses it\./],
    [listText(KEPT.body), { serve: { [`/api/v1/chain/id/anchor/${KEPT.body.anchorEpoch}?at=head`]: () => [200, { read: {}, data: { ...ANCHOR(KEPT.body), until: NOW } }] } }, /It could be posted only until .*, a week after its point of the chain\./],
    [listText(KEPT.body, { anchorMix: "0x12" }), {}, /Part of that key list is damaged\./],
    [listText({ ...KEPT.body, anchorMix: Z }), { serve: { [`/api/v1/chain/id/anchor/${KEPT.body.anchorEpoch}?at=head`]: () => [200, { read: {}, data: { ...ANCHOR(KEPT.body), mix: Z } }] } }, /Its signature isn't the provider wallet's/],
    // within 2 minutes of its real end, its point's here: too soon to reach a block
    [listText(KEPT.body), { serve: { [`/api/v1/chain/id/anchor/${KEPT.body.anchorEpoch}?at=head`]: () => [200, { read: {}, data: { ...ANCHOR(KEPT.body), until: NOW + 119_000 } }] } }, /It can be posted only until .*, too soon to reach a block\. Ask the provider for a new one\./],
    // a list an older release made, with no point of the chain
    [JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(listText(KEPT.body))).filter(([k]) => !k.startsWith("anchor")))), {}, /This list was made by an older release and can't be posted\. Ask the provider for a new one\./],
    ['{"type":"something else"}', {}, /That isn't a signed key list\. Copy the whole text again\./],
    ["not json", {}, /That isn't a signed key list/],
  ];
  for (const [text, o, re] of cases) {
    const S = await ready(postState(text, o));
    assert.match(words(S), re, re.source);
    assert.ok(signOff(S), re.source);
    assert.equal(drafts().length, 0, re.source);
  }
  // past its end, or more than 7 days before it (the chain's check 1)
  const late = await ready(postState(listText(KEPT.body)));
  late.now = () => (KEPT.body.postBefore + 1000) / 1000;
  assert.match(words(late), /It could be posted only until .*\. Ask the provider for a new one\./);
  const early = await ready(postState(listText(KEPT.body)));
  early.now = () => (KEPT.body.postBefore - 8 * 86_400_000) / 1000;
  assert.match(words(early), /It can be posted only in its last 7 days, from /);
  // another provider's key
  const theirs = await ready(postState(listText(KEPT.body), { serve: { [`/api/v1/chain/id/providers/keys/${K3}?at=head`]: () => [200, { read: {}, data: { publicKey: K3, provider: POSTER, keyIndex: 4, listed: true } }] } }));
  assert.match(words(theirs), /Key 2 belongs to another provider/);
});

// ---------------------------------------------------------------- records
const txOf = (kind, op, o = {}) => ({ id: TXID, kind, from: o.from || COW, to: null, amount: null, asset: null, fee: "5600000000000000", max_fee: "12000000000000000", computation: 156700, nonce: 2, result: o.failed ? { ok: false, code: o.failed, detail: 0, words: "x" } : { ok: true, code: "0x0000", detail: 0, words: "It went through." }, state: o.failed ? "failed" : "final", block: { height: 1075, root: "0x" + "ab".repeat(32), time: KEPT.block.timeMs, position: 0, of: 1, final: true, safe: true }, final_time: KEPT.block.timeMs + 600000, final_eta: null, own: null, op, as_of: { height: 1100, time: KEPT.block.timeMs + 700000, final: true } });
// The node's `op` for a provider change, as chain-api's tx_ops writes it: its
// type and its fields by snake_case names, from a vector's body.
const bitNames = (n, names) => names.filter((_, i) => n & (1 << i));
const listingOp = (type, b, more = {}) => ({ type, offers: b.offers, offer_names: bitNames(b.offers, ["inference", "vm", "hosting", "ipfs", "egress"]), classes: b.classes, class_names: bitNames(b.classes, ["float", "proved", "tee", "upstream"]), doc_cid: b.docCid && b.docCid !== "0x" ? b.docCid : null, doc_hash: /^0x0*$/.test(b.docHash) ? null : b.docHash, contact: b.contact, ...more });
const grantOp = (form, b, more) => ({ type: "serving_grant", form, provider: b.account, number: String(b.authVersion), keys: b.keys, key_proofs: b.keyProofs, key_count: b.keyCount, post_before: Number(b.postBefore), ...more });
const REGISTER_OP = listingOp("provider_register", REG.body);
const update = (pause) => listingOp("provider_update", REG.body, { version: 1, pause: ["keep", "pause", "resume"][pause] });
const KEPT_OP = grantOp("signed", KEPT.body, { signature: KEPT.body.signature });
const OWN_OP = grantOp("own", { account: COW, authVersion: 2, keys: [K2, K3], keyProofs: [P3], keyCount: 2, postBefore: KEPT.body.postBefore }, { post_before_s: K.secs(KEPT.body.postBefore) });
const ctx = { unit: "$fake6529", mine: () => false, name: () => null };

test("one plain-word sentence for each type, never a code or a field's name", () => {
  const say = (t) => R.sentence(R.txRecord(t, ctx), ctx);
  assert.equal(say(txOf("0x1004", REGISTER_OP)), "0xcd2a…d826 became a 6529 AI provider.");
  assert.equal(say(txOf("0x1005", update(0))), "0xcd2a…d826 changed its AI provider listing.");
  assert.equal(say(txOf("0x1005", update(1))), "0xcd2a…d826 paused as an AI provider.");
  assert.equal(say(txOf("0x1005", update(2))), "0xcd2a…d826 resumed as an AI provider.");
  assert.equal(say(txOf("0x1009", OWN_OP)), "0xcd2a…d826 set its serving keys.");
  assert.equal(say(txOf("0x1009", KEPT_OP, { from: POSTER })), "0x7e5f…5bdf posted serving keys for 0xcd2a…d826.");
  assert.equal(say(txOf("0x1009", KEPT_OP, { from: POSTER, failed: "0x3043" })), "0x7e5f…5bdf tried to post serving keys for 0xcd2a…d826.");
  // this computer's own: "you" and "your"
  const mine = { ...ctx, mine: (a) => lc(a) === COW };
  assert.equal(R.sentence(R.txRecord(txOf("0x1005", update(1)), mine), mine), "You paused as an AI provider.");
  // a node before the row's fields: the kind alone
  assert.equal(say(txOf("0x1009", null)), "0xcd2a…d826 set its serving keys.");
  for (const k of ["0x1004", "0x1005", "0x1009"]) assert.equal(R.txRecord(txOf(k, null), ctx).type, k);
  // fields of another type than the kind's are not read as its own: the
  // kind alone again, never a pause or a provider taken from them
  assert.equal(say(txOf("0x1005", { ...update(1), type: "provider_register" })), "0xcd2a…d826 changed its AI provider listing.");
  assert.equal(say(txOf("0x1009", { ...KEPT_OP, type: "balance_transfer" }, { from: POSTER })), "0x7e5f…5bdf set its serving keys.");
});

test("the record: the listing or the keys it set, who signed and who paid", () => {
  const S = { chain: CHAIN(), session: { admin: true } };
  const reg = textOf(P.providerRecord(S, actions(), txOf("0x1004", REGISTER_OP)));
  assert.match(reg, /^The listing it set Provider 0xcd2a…d826 Offers AI models and virtual machines \(standard\) Reached at \/onion3\/[a-z2-7]{56}:4529 Document b[a-z2-7]{9}…[a-z2-7]{6} Requests It takes them once it has serving keys Paid by 0xcd2a…d826, the signing wallet$/);
  assert.match(textOf(P.providerRecord(S, actions(), txOf("0x1005", update(1)))), /Requests Paused: it takes none until it resumes/);
  // a list another account posted: the new key told by its proof, the key it left out by the provider's record
  const now = RECORD({ grantVersion: "2", keys: [KEY(1, K2), KEY(2, K3)], retired: [KEY(0, K1, { retiredAt: (Math.floor(KEPT.block.timeMs / 3_600_000) + 1) * 3_600_000 })] });
  const post = textOf(P.providerRecord(S, actions(), txOf("0x1009", KEPT_OP, { from: POSTER }), now));
  assert.match(post, /^What it set Provider 0xcd2a…d826 Sent Signed by the provider's wallet, posted by 0x7e5f…5bdf Key list Number 2 Keys after 0x07d6b3…c19d1f Kept 0xd05c04…23327d New Stopped at \d\d:\d\d UTC 0x9d947e…eee41d Keys left out by this list, or by another key list posted in the same hour\./);
  assert.match(post, /New keys start .* Paid by 0x7e5f…5bdf, not the provider$/);
  // two lists in one hour: both stop their keys at the same time, and the
  // record says when and that either list may have stopped them, never that
  // this one stopped both
  const hour = (Math.floor(KEPT.block.timeMs / 3_600_000) + 1) * 3_600_000;
  const K6 = VEC.servingKeys[5].publicKey;
  const two = RECORD({ grantVersion: "2", keys: [KEY(1, K2), KEY(2, K3)], retired: [KEY(5, K6, { retiredAt: hour }), KEY(0, K1, { retiredAt: hour })] });
  const both = textOf(P.providerRecord(S, actions(), txOf("0x1009", KEPT_OP, { from: POSTER }), two));
  assert.match(both, /Stopped at \d\d:\d\d UTC 0x[0-9a-f]{6}…[0-9a-f]{6}, 0x9d947e…eee41d Keys left out by this list, or by another key list posted in the same hour\./);
  assert.equal(P.STOPPED_BY, "Keys left out by this list, or by another key list posted in the same hour.");
  // none at that hour: it stopped none; another hour's keys aren't this list's
  const none = RECORD({ grantVersion: "2", keys: [KEY(1, K2), KEY(2, K3)], retired: [KEY(0, K1, { retiredAt: hour + 3_600_000 })] });
  assert.match(textOf(P.providerRecord(S, actions(), txOf("0x1009", KEPT_OP, { from: POSTER }), none)), /Stopped None New keys start/);
  // the provider's retired keys at the route's most (60): older ones may be left out, so the rule alone
  const full = RECORD({ grantVersion: "2", keys: [KEY(1, K2), KEY(2, K3)], retired: Array.from({ length: 60 }, (_, i) => KEY(100 + i, K6, { retiredAt: hour })) });
  assert.match(textOf(P.providerRecord(S, actions(), txOf("0x1009", KEPT_OP, { from: POSTER }), full)), /Stopped Any key it left out stopped at \d\d:\d\d UTC New keys start/);
  // not read yet: the rule alone
  assert.match(textOf(P.providerRecord(S, actions(), txOf("0x1009", KEPT_OP, { from: POSTER }))), /Stopped Any key it left out stopped at \d\d:\d\d UTC/);
  // read before this list reached it (its number one below this list's): it
  // can't say yet, never "None"
  const early = RECORD({ grantVersion: "1", keys: [KEY(0, K1), KEY(1, K2)], retired: [] });
  assert.match(textOf(P.providerRecord(S, actions(), txOf("0x1009", KEPT_OP, { from: POSTER }), early)), /Stopped Any key it left out stopped at \d\d:\d\d UTC New keys start/);
  // its own form; and one the chain refused, which set nothing
  assert.match(textOf(P.providerRecord(S, actions(), txOf("0x1009", OWN_OP))), /Sent By the provider's own wallet .* Paid by 0xcd2a…d826, the signing wallet$/);
  const failed = textOf(P.providerRecord(S, actions(), txOf("0x1009", KEPT_OP, { from: POSTER, failed: "0x3043" })));
  assert.match(failed, /^What it asked for/);
  assert.match(failed, /Why it failed The key list's signature isn't the provider wallet's\. Only the fee was paid\./);
  assert.doesNotMatch(failed, /\bNew\b|\bKept\b|Stopped|start/);
  // never a code, a field's name or a spec word
  for (const t of [reg, post, failed]) assert.doesNotMatch(t, /0x10|0x30|authVersion|keyCount|postBefore|key_count|post_before|key_proofs|principal|opType|\bms\b|\bCE\b/);
  // another kind's transaction, or a provider kind whose fields are of
  // another type: no provider and no record, nothing read for it
  const transfer = txOf("0x0901", { type: "balance_transfer", recipient: POSTER, recipient_kind: "address", amount: "1", asset: Z, memo: null });
  assert.equal(P.providerOf(transfer), null);
  assert.equal(P.providerRecord(S, actions(), transfer), null);
  const mixed = txOf("0x1009", { ...REGISTER_OP }, { from: POSTER });
  assert.equal(P.providerOf(mixed), null);
  assert.equal(P.providerRecord(S, actions(), mixed), null);
  // a key list names its provider; a listing, its signer
  assert.equal(P.providerOf(txOf("0x1009", KEPT_OP, { from: POSTER })), lc(COW));
  assert.equal(P.providerOf(txOf("0x1004", REGISTER_OP, { from: POSTER })), lc(POSTER));
  assert.equal(P.providerRecord(S, actions(), txOf("0x0901", null)), null);
});

test("the keys a list stopped, exactly, from the provider's record just before its block", async () => {
  const hour = (Math.floor(KEPT.block.timeMs / 3_600_000) + 1) * 3_600_000;
  const K6 = VEC.servingKeys[5].publicKey;
  // at the head: this list's stop and another list's, in the same hour
  const two = RECORD({ grantVersion: "2", keys: [KEY(1, K2), KEY(2, K3)], retired: [KEY(5, K6, { retiredAt: hour }), KEY(0, K1, { retiredAt: hour })] });
  const tx = txOf("0x1009", KEPT_OP, { from: POSTER });
  const H1 = tx.block.height - 1;
  const PARENT = "0x" + "cd".repeat(32), OTHER = "0x" + "ef".repeat(32);
  const BEFORE = `/api/v1/chain/id/providers/${COW}?height=${H1}`;
  const BLOCK = `/api/v1/chain/block/${tx.block.root}`;
  // the explorer's block route names the block's parent; the pinned read says which block it read
  const block = () => [200, { height: tx.block.height, root: tx.block.root, parent: { height: H1, root: PARENT } }];
  const at = (data, root = PARENT, height = H1) => () => [200, { read: { at: "head", height, root }, data }];
  const drawn = async (reply, S = { chain: CHAIN(), session: { admin: true } }) => {
    serve({ [BEFORE]: reply, [BLOCK]: block });
    P.providerRecord(S, actions(), tx, two);
    await settle();
    return textOf(P.providerRecord(S, actions(), tx, two));
  };
  const LISTED = RECORD({ grantVersion: "1", keys: [KEY(0, K1), KEY(1, K2)] });
  // the record just before it, read at its block's parent, is the one this
  // list was the next number of: what it listed then and this list leaves
  // out, the key 6 of another list not among them
  const exact = await drawn(at(LISTED));
  assert.ok(sent.some(([p]) => p === BEFORE) && sent.some(([p]) => p === BLOCK));
  assert.match(exact, /Stopped at \d\d:\d\d UTC 0x9d947e…eee41d New keys start/);
  assert.doesNotMatch(exact, /or by another key list/);
  // read on another branch at that height (a reorg the node still holds the
  // loser of): never taken, whatever its number; the head's words
  const fork = await drawn(at(LISTED, OTHER));
  assert.match(fork, /Stopped at \d\d:\d\d UTC .* Keys left out by this list, or by another key list posted in the same hour\./);
  assert.match(await drawn(at(LISTED, PARENT, H1 - 1)), /or by another key list posted in the same hour\./, "read at another height");
  // the block's parent not known (the block route doesn't say): the head's words
  serve({ [BEFORE]: at(LISTED), [BLOCK]: () => [200, { height: tx.block.height, root: tx.block.root, parent: null }] });
  const S0 = { chain: CHAIN(), session: { admin: true } };
  P.providerRecord(S0, actions(), tx, two);
  await settle();
  assert.match(textOf(P.providerRecord(S0, actions(), tx, two)), /or by another key list posted in the same hour\./);
  // just before it the record was further back (two lists in one block): the head's words
  assert.match(await drawn(at(RECORD({ grantVersion: "0", keys: [] }))), /Stopped at \d\d:\d\d UTC .* Keys left out by this list, or by another key list posted in the same hour\./);
  // the node no longer holds that height (409): the head's words
  assert.match(await drawn(() => [409, { error: { code: "height_gone", message: "none" } }]), /Keys left out by this list, or by another key list posted in the same hour\./);
  // nothing stopped: exactly none
  assert.match(await drawn(at(RECORD({ grantVersion: "1", keys: [KEY(1, K2)] }))), /Stopped None New keys start/);
  // a read the node didn't answer (503) is asked again after 15 s, not an hour
  const S = { chain: CHAIN(), session: { admin: true } };
  assert.match(await drawn(() => [503, { error: { code: "unavailable", message: "busy" } }], S), /or by another key list posted in the same hour\./);
  const real = Date.now;
  try {
    Date.now = () => real() + 16_000;
    assert.match(await drawn(at(LISTED), S), /Stopped at \d\d:\d\d UTC 0x9d947e…eee41d New keys start/);
  } finally { Date.now = real; }
});

test("Chain's transaction page draws the record, and a change's own page links to it", async () => {
  const S = { path: `/chain/tx/${TXID}`, session: { admin: true, mode: "node" }, chain: CHAIN(), ex: { block: {}, tx: { [TXID]: txOf("0x1009", KEPT_OP, { from: POSTER }) }, account: {}, transfers: {}, seen: {}, find: {}, names: {}, pool: {}, prov: { [COW]: RECORD() } } };
  const page = textOf(E.explorerPage(S, actions()).main);
  assert.match(page, /0x7e5f…5bdf posted serving keys for 0xcd2a…d826\./);
  assert.match(page, /What it set Provider 0xcd2a…d826/);
  assert.match(page, /Paid by 0x7e5f…5bdf, not the provider/);
  // the change's own page: where it is, then the record once a block holds it
  const C2 = state(`/providers/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "in_block", height: 1075, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } } } });
  assert.match(words(C2), /^The key list is posted\. Final in a few minutes\./);
  assert.ok(all(view(C2).main, "a").some((a) => a.getAttribute("href") === `/chain/tx/${TXID}`));
  const fin = state(`/providers/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "final", height: 1075 } }, ex: { [TXID]: txOf("0x1009", OWN_OP) } });
  fin.pvSent = { [TXID]: { op: "GRANT" } };
  assert.match(words(fin), /^Your serving keys are set\. Keys left out stop at the next hour, and new keys start an hour after that\./);
  assert.match(words(fin), /What it set Provider 0xcd2a…d826/);
  const bad = state(`/providers/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "failed", height: 1075, result: { code: "0x305c", name: "STATUS", feePaid: "5600000000000000" } } } });
  bad.pvSent = { [TXID]: { op: "UPDATE" } };
  assert.match(words(bad), /^The listing didn't change\. This provider is already paused, or already taking requests\. Only the fee was paid: 0\.0056 \$fake6529, from the signing wallet, in block 1,075\./);
});

test("the screens' words: no codes, field names or spec words outside the wallet's own table", async () => {
  const screens = [
    await ready(registerState({ offers: 3, classes: 1, contacts: ONION_TEXT })),
    await ready(state(P.PV.listing, { form: {} })),
    await ready(keysState({ stop: { [K1]: true }, added: `${K3} ${P3}` })),
    await ready(postState(listText(KEPT.body))),
  ];
  for (const S of screens) {
    const main = view(S).main;
    // the wallet's own table names its fields, and a pasted list is the holder's own text
    let w = textOf(main);
    for (const t of [...all(main, "table.idchecktab"), ...all(main, "textarea")]) w = w.split(textOf(t)).join("");
    assert.ok(w.length > 200, S.path);
    assert.doesNotMatch(w, /opType|principal|\bCE\b|\bms\b|profile|0x10\d\d|0x30\d\d|ServingGrant|PROVIDER_/i, S.path);
  }
});

// ---------------------------------------------------------------- done once in a block (txstate.js)
test("a change's own page: done once in a block with the note; seen there and then waiting again", () => {
  const C2 = state(`/providers/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "in_block", height: 1075, block: "0x" + "3b".repeat(32), result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } } } });
  C2.pvSent = { [TXID]: { op: "REGISTER", until: NOW + 3600000 } };
  assert.match(words(C2), /^You're an AI provider\. Final in a few minutes\. Publish your serving keys next, so your computers can serve\./);
  // its result not recorded: only where it is
  C2.pv.tx[TXID] = { txId: TXID, status: "in_block", height: 1075, block: "0x" + "3b".repeat(32), result: null };
  assert.match(words(C2), /^Your listing is on its way\. It's in a block\. Final in a few minutes\. You can close this page\./);
  C2.pv.tx[TXID] = { txId: TXID, status: "in_block", height: 1075, block: "0x" + "3b".repeat(32), result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } };
  words(C2);
  C2.pv.tx[TXID] = { txId: TXID, status: "pending" };
  assert.match(words(C2), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block until [^.]+\./);
  C2.pv.tx[TXID] = null;
  assert.match(words(C2), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block until /);
  C2.now = () => (NOW + 3600000) / 1000;
  assert.match(words(C2), /^It hasn't shown up yet\. The block it was in wasn't kept\. Check whether it appears here before you send it again\./);
});
