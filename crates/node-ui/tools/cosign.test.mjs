// Signing requests whose first signer is a 6529 wallet (assets/cosign.js,
// 0.31.2): the version 2 code that carries a passkey's or a recovery
// code's signature with its proof, read back exactly, version 1 still
// read, and an app that reads only version 1 told it comes from a newer
// release; the node's reading accepted for key types 1, 5 and 6; and the
// Sign a request page, where a wallet this computer holds approves first
// with its passkey or its recovery code, checked here as the chain checks
// it before the request grows, and MetaMask signs only Ethereum wallets.
// The node's answers follow describe v2's contract (chain-api policy.rs);
// every key, wallet and figure is made up, the passkeys a software
// authenticator's.
//
//   node --test crates/node-ui/tools/cosign.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", credentials: { create: async () => null, get: async () => null } }, configurable: true });

const P = await import("../assets/p256.js");
const PK = await import("../assets/passkey.js");
const C = await import("../assets/chain.js");
const K = await import("../assets/cosign.js");
const RU = await import("../assets/rules.js");
const { NEVER_ASKS: NEVER_ASKS_WORDS } = await import("../assets/wallet-words.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ID = "0x" + "1d".repeat(32);
const NOW = 1797000000000;
// this computer's clock reads the node's time (requestLimits holds the
// node's time to this computer's within ten minutes)
Date.now = () => NOW;
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const OUT = "0x6c2a0000000000000000000000000000000019e7";
const SIG_B1 = "0x" + "b2".repeat(32) + "12".repeat(32) + "1c";
const UNSIGNED = "0x" + "01" + "ab".repeat(180);
// A request's own bytes as the fake node reads them: chain-tx
// Envelope::unsigned_bytes up to the header's expiresAt, the header its
// reading names (the whole draft check holds a reading to them), then
// bytes of the rest. `served()`: the served node's request.
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
const unsignedOf = (hd) => "0x" + "4001" + "0001" + NET.slice(2) + hex(hd.ruleVersion, 4) + hd.principal.slice(2) + hex(hd.keyType, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane, 4) + hex(hd.nonce, 8) + hex(hd.notBefore, 8) + hex(hd.expiresAt, 8) + "ab".repeat(120);
let SERVED = null;
const served = () => SERVED.unsigned;
const lc = (x) => String(x).toLowerCase();
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- a software authenticator
// Signs as a browser's platform authenticator does, for rpId localhost on
// port 3101 (wallet.test.mjs's). `kept` is the record this browser keeps.
function authenticator(d, { flags = PK.UP | PK.UV, hold = false } = {}) {
  const q = P.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  let release = () => {};
  const held = hold ? new Promise((r) => { release = r; }) : null;
  const get = async (o) => {
    calls.push(o);
    if (held) await held;
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${PK.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P.concat(P.sha256(new TextEncoder().encode("localhost")), [flags], [0, 0, 0, 7]);
    const { r, s } = P.signRaw(d, P.concat(ad, P.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  const keyAddress = PK.keyAddress(6, PK.keyDesc6(q, 1, "localhost"));
  return { q, get, calls, keyAddress, release: () => release(), kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress, rpId: "localhost", label: "This computer" } };
}
const useAuthenticator = (au) => { globalThis.navigator.credentials.get = au.get; };
// This browser's record of its 6529 wallets (wallet-api.js loadMemory's).
const remember = (wallets) => store.setItem("6529.wallets.v1", JSON.stringify({ wallets }));

// ---------------------------------------------------------------- the transaction
const TX_TYPES = (primary, body) => ({
  EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
  [primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${primary}Body` }],
  TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
  [`${primary}Body`]: body.map(([name, type]) => ({ name, type })),
});
function typedFor(keyType, wallet, principal = ID, header = {}) {
  const hd = { ruleVersion: 9, principal, keyType, keyId: C.addressWord(wallet), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "600000", tipPerRU: "0", ...header };
  const body = { assetId: "0x" + "80".repeat(32), amount: "5000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer", types: TX_TYPES("BalanceTransfer", C.TRANSFER_BODY), message: { header: hd, body } };
}

// ---------------------------------------------------------------- the fake node
// describe v2 as the contract has it: each item proved (a passkey's and a
// code's for real, B1's by its made-up signature), entry 0 the first item
// of the header's key type whose key is the wallet's (no rules of its own)
// or one its rules name; `o.kind`: "one" (the wallet alone), "rule" (an
// identity's any 2 of the wallet and B1) or "wallet" (its own rules, which
// `o.alone` says one approval meets or not).
const fromWire = (s) => (typeof s === "string" ? s : s.keyType && Number(s.keyType) !== 1 ? { keyType: s.keyType, sig: s.sig, proof: s.proof } : s.sig);
function prove(txId, x) {
  if (typeof x === "string") return { keyType: 1, address: x === SIG_B1 ? B1 : null };
  try {
    const t = P.fromHex(txId), s = P.fromHex(x.sig), pr = P.fromHex(x.proof);
    return { keyType: x.keyType, address: lc(x.keyType === 6 ? PK.verify6(t, s, pr).keyAddress : PK.verify5(t, s, pr)) };
  } catch (_) { return { keyType: x.keyType, address: null }; }
}
function node(o) {
  const principal = o.principal === undefined ? ID : o.principal;
  const W = lc(o.wallet);
  const typed = typedFor(o.k, W, principal, o.header || {});
  if (o.salt) typed.domain.salt = o.salt;
  // a node that names another ID than the typed data's own digest
  const txId = o.wrongTxId ? "0x" + "9e".repeat(32) : C.eip712Digest(typed);
  const members = o.members || [];
  const answer = (b) => {
    const items = (b.signatures || []).map(fromWire);
    const proved = items.map((x) => prove(txId, x));
    const counts0 = (p) => p.address && p.keyType === o.k && (o.kind === "wallet" ? members.some((m) => !m.helper && m.address === p.address) : p.address === W);
    const i0 = proved.findIndex(counts0);
    const rows = proved.map((p, i) => {
      if (!p.address) return { address: null, keyType: p.keyType, wallet: null, ok: false, problem: "bad", code: "0x0201" };
      if (proved.findIndex((x) => x.address === p.address) < i) return { address: p.address, keyType: p.keyType, wallet: null, ok: false, problem: "twice" };
      if (i === i0 && o.refuseRow) return { address: p.address, keyType: p.keyType, wallet: null, ok: false, problem: "bad", code: "0x0201" };
      if (i === i0) return { address: p.address, keyType: p.keyType, wallet: W, role: 0, ok: true, problem: null };
      if (o.kind === "rule" && p.address === B1) return { address: B1, keyType: 1, wallet: null, role: 2, ok: true, problem: null };
      return { address: p.address, keyType: p.keyType, wallet: null, ok: false, problem: "not_member" };
    });
    const has0 = i0 >= 0 && !o.refuseRow, hasB = rows.some((r) => r.ok && r.role === 2 && r.address === B1);
    let rule, complete;
    if (o.kind === "one") {
      rule = { kind: "one", signer: W };
      complete = has0;
    } else if (o.kind === "rule") {
      const n = (has0 ? 1 : 0) + (hasB ? 1 : 0);
      rule = { kind: "rule", class: "money", tree: { op: "atLeast", k: 2, of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] },
        members: [{ index: 0, address: W, signed: has0, helps: !has0, entry0: true }, { index: 1, address: B1, signed: hasB, helps: !hasB, entry0: false }],
        entry0Member: true, meets: n >= 2, canComplete: true, fewestMore: 2 - n, fewest: 2, most: 2 };
      complete = n === 2;
    } else {
      const key = b.entry0Key ? lc(b.entry0Key) : null;
      const judged = (ok) => (ok ? { ok: true, code: null, name: null, detail: 0, path: "money" } : { ok: false, code: "0x0212", name: "SIGNER_THRESHOLD", detail: 0, path: null });
      const verdict = has0 ? judged(o.alone) : null;
      rule = { kind: "wallet", wallet: W, class: "money",
        members: members.map((m, i) => ({ index: i, address: m.address, helper: !!m.helper, signed: rows.some((r) => r.ok && r.address === m.address), entry0: has0 && proved[i0].address === m.address })),
        verdict, path: verdict && verdict.ok ? "money" : null, everyday: null, principalAlone: principal === Z ? null : { ok: true, code: null },
        entry0Alone: !key ? null : members.some((m) => !m.helper && m.address === key) ? { key, ...judged(o.alone) } : { key, ok: false, problem: "not_member" },
        needed: has0 ? o.needed || [] : [] };
      complete = has0 && !!o.alone && !(o.needed || []).length;
    }
    const e0 = has0 ? items[i0] : null;
    const submit = !complete ? [] : [typeof e0 === "string" ? { role: 0, keyType: 1, sig: e0 } : { role: 0, keyType: e0.keyType, sig: e0.sig, proof: e0.proof }, ...(hasB ? [{ role: 2, keyType: 1, sig: SIG_B1 }] : [])];
    return {
      txId, opType: 2305, opName: o.opName || "BALANCE_TRANSFER", opVersion: o.opVersion || 1, typedData: typed, header: typed.message.header, admission: null,
      principal: principal === Z ? { id: null, kind: "wallet" } : { id: ID, kind: "identity", status: "active", handle: null },
      entry0: W, entry0KeyType: o.k, walletPolicy: o.kind === "wallet", joiner: null, class: "money", rule,
      signatures: rows, complete, submit, room: 2, roomPasskey: 1, workOk: true,
      window: o.over ? { notBefore: String(NOW - 90000000), expiresAt: String(NOW - 3600000), nowMs: String(NOW), state: "over" } : { notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), nowMs: String(NOW), state: "open" },
      nonce: { lane: 0, nonce: "3", next: "3", state: "ready" },
      fee: { maxFee: "640000000000000000", maxWork: "600000", sizeBytes: 900, payer: principal === Z ? { kind: "wallet", account: W } : { kind: "identity", account: ID } },
      effect: { kind: "transfer", asset: "0x" + "80".repeat(32), currency: true, amount: "5000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT) },
      ready: complete,
    };
  };
  return { txId, typed, answer, unsigned: unsignedOf(typed.message.header) };
}

let sent = [];
let reply = {};
function serve(fake) {
  SERVED = fake;
  sent = [];
  reply = {
    "/api/v1/chain/id/describe": (b) => [200, { read: {}, data: fake.answer(b) }],
    "/api/v1/chain/id/submit": () => [200, { read: {}, data: { txId: fake.txId, accepted: true } }],
  };
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
const describes = () => sent.filter(([p]) => p.endsWith("/describe")).map(([, b]) => b);
function metamask(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return SIG_B1; } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
// the chain's rule version and base fees (GET /chain)
const CHAIN = { state: "live", network_id: NET, rule_version: 9, fees: { base: [{ kind: "ru", per_unit: "1000000000000" }, { kind: "bytes", per_unit: "1000000000" }] }, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const state = () => ({ path: "/transactions/sign", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: OUT }, now: () => NOW / 1000, idv: { tx: {} }, rulesPreMs: 0 });
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(t) { A.flashed = t; } }; return A; };
const buttons = (main, text) => all(main, "button").filter((x) => textOf(x).includes(text) && !x.hasAttribute("disabled"));
const press = (main, text) => { const b = buttons(main, text)[0]; assert.ok(b, `a button ${text}`); b.click(); };
// The request's page, from a pasted code: read, then drawn on its own path.
async function open(S, A, code) {
  K.cos(S).code = code;
  press(K.signPage(S, A).main, "Read the request");
  await settle();
  assert.match(String(A.went), /^\/transactions\/sign\/0x[0-9a-f]{64}$/);
  S.path = A.went;
  K.cos(S).sent[A.went.slice(-66)] = null;
  K.signPage(S, A);
  await settle();
  return K.signPage(S, A).main;
}
const codeOn = (main) => { const m = /6529sign\d\.[A-Za-z0-9_-]+\.[0-9a-f]{8}/.exec(textOf(main)); return m ? m[0] : null; };

// ---------------------------------------------------------------- the code
test("version 2 carries each signature's key type and proof, reads back exactly, and version 1 still reads", async () => {
  const au = authenticator(424242n);
  const [one] = await PK.approve({ credentialId: "0909", q: au.q, rpId: "localhost" }, ["0x" + "77".repeat(32)], { port: 3101, get: au.get });
  const pass = { keyType: 6, sig: one.sig, proof: one.proof };
  const code5 = PK.recoverySigner(Uint8Array.from({ length: 16 }, (_, i) => i + 1)).sign("0x" + "77".repeat(32));
  const rec = { keyType: 5, sig: code5.sig, proof: code5.proof };
  const code = K.encodeRequest(UNSIGNED, [pass, SIG_B1, rec]);
  assert.match(code, /^6529sign2\.[A-Za-z0-9_-]+\.[0-9a-f]{8}$/);
  assert.deepEqual(K.decodeRequest(code), { unsigned: UNSIGNED, sigs: [pass, SIG_B1, rec] });
  // a chat app's line breaks and spaces are dropped
  assert.deepEqual(K.decodeRequest(code.slice(0, 40) + "\n " + code.slice(40)), { unsigned: UNSIGNED, sigs: [pass, SIG_B1, rec] });
  // the bytes: per signature its key type, its length, the signature, the
  // proof's length (2 bytes) and the proof
  const bytes = P.fromHex("0x" + [...Buffer.from(code.split(".")[1], "base64url")].map((x) => x.toString(16).padStart(2, "0")).join(""));
  const at = 6 + 181;
  assert.equal(bytes[0], 2);
  assert.equal(bytes[5 + 181], 3);
  assert.deepEqual([bytes[at], bytes[at + 1]], [6, 64]);
  const pl = P.fromHex(pass.proof).length;
  assert.deepEqual([bytes[at + 66], bytes[at + 67]], [pl >> 8, pl & 255]);
  assert.deepEqual([bytes[at + 68 + pl], bytes[at + 69 + pl]], [1, 65]);
  assert.deepEqual([bytes[at + 135 + pl], bytes[at + 136 + pl]], [0, 0], "a wallet's signature has no proof");
  // wallet signatures alone are still written as version 1, so an app
  // from before reads them; and a version 1 code reads as before
  const v1 = K.encodeRequest(UNSIGNED, [SIG_B1]);
  assert.match(v1, /^6529sign1\./);
  assert.deepEqual(K.decodeRequest(v1), { unsigned: UNSIGNED, sigs: [SIG_B1] });
  // read from storage or a node in either case
  assert.equal(K.sigItem({ keyType: 6, sig: pass.sig.toUpperCase().replace("0X", "0x"), proof: pass.proof }).sig, pass.sig);
  assert.equal(K.sigItem({ keyType: 1, sig: SIG_B1 }), SIG_B1);
});

test("a version 2 code that was changed, cut or misshapen is refused, and a later version says to update", () => {
  const sig64 = "0x" + "5a".repeat(64), proof = "0x" + "02" + "cd".repeat(32);
  const code = K.encodeRequest(UNSIGNED, [{ keyType: 5, sig: sig64, proof }]);
  const [pre, b64, check] = code.split(".");
  const flip = b64.slice(0, 30) + (b64[30] === "A" ? "B" : "A") + b64.slice(31);
  assert.match(K.decodeRequest(`${pre}.${flip}.${check}`).problem, /missing or changed/);
  assert.match(K.decodeRequest(`${pre}.${b64.slice(0, -8)}.${check}`).problem, /missing or changed/);
  // a well-checksummed payload of the wrong shape: each is refused
  const enc = (body) => { const p = [2, 0, 0, 0, 1, 0xab, ...body]; return `6529sign2.${Buffer.from(p).toString("base64url")}.${C.keccak256(p).slice(0, 8)}`; };
  const s64 = Array(64).fill(7), s65 = Array(65).fill(7), pr = Array(33).fill(2);
  assert.deepEqual(K.decodeRequest(enc([1, 5, 64, ...s64, 0, 33, ...pr])), { unsigned: "0xab", sigs: [{ keyType: 5, sig: "0x" + "07".repeat(64), proof: "0x" + "02".repeat(33) }] });
  for (const [why, body] of [
    ["a key type the chain doesn't sign with", [1, 2, 64, ...s64, 0, 33, ...pr]],
    ["a passkey's signature of 65 bytes", [1, 6, 65, ...s65, 0, 33, ...pr]],
    ["a passkey's signature with no proof", [1, 6, 64, ...s64, 0, 0]],
    ["a wallet's signature with a proof", [1, 1, 65, ...s65, 0, 33, ...pr]],
    ["a proof longer than the bytes left", [1, 5, 64, ...s64, 0, 34, ...pr]],
    ["a recovery code's proof that isn't its 33-byte key", [1, 5, 64, ...s64, 0, 32, ...pr.slice(1)]],
    ["a byte past the last signature", [1, 5, 64, ...s64, 0, 33, ...pr, 9]],
    ["fewer signatures than counted", [2, 5, 64, ...s64, 0, 33, ...pr]],
  ]) assert.match(K.decodeRequest(enc(body)).problem, /missing or changed/, why);
  // version 1's bytes under version 2's prefix: the version byte says 1
  assert.match(K.decodeRequest(K.encodeRequest(UNSIGNED, [SIG_B1]).replace(/^6529sign1/, "6529sign2")).problem, /missing or changed/);
  assert.match(K.decodeRequest(code.replace(/^6529sign2/, "6529sign3")).problem, /newer release/);
  assert.match(K.decodeRequest(code.replace(/^6529sign2/, "6529sign02")).problem, /missing or changed/);
  // what the chain wouldn't take is never written into a code
  assert.throws(() => K.encodeRequest(UNSIGNED, [{ keyType: 6, sig: sig64, proof: "0x" }]), /isn't one the chain takes/);
  assert.throws(() => K.encodeRequest(UNSIGNED, [{ keyType: 5, sig: "0x" + "5a".repeat(65), proof }]), /isn't one the chain takes/);
  assert.throws(() => K.encodeRequest(UNSIGNED, [{ keyType: 2, sig: sig64, proof }]), /isn't one the chain takes/);
  assert.throws(() => K.encodeRequest(UNSIGNED, [{ keyType: 5, sig: sig64, proof: "0x02" }]), /isn't one the chain takes/);
  assert.throws(() => K.encodeRequest(UNSIGNED, Array(18).fill(SIG_B1)), /more signatures/);
});

// 0.31.1's reader, as shipped: decodeRequest's first checks, its lines in
// 52067b2bd word for word, with CODE_VERSION (1 there) written in. It
// compares the prefix's number with its version before it reads any of
// the payload.
function readBy0311(text) {
  const t = String(text || "").replace(/\s+/g, "");
  if (!t) return { problem: "Paste the code first." };
  const m = /^6529sign(\d+)\.([A-Za-z0-9_-]+)\.([0-9a-f]{8})$/.exec(t);
  if (!m) {
    if (!/^6529sign/.test(t)) return { problem: "That isn't a signing request. A request starts with 6529sign." };
    return { problem: "Part of the code is missing. Copy all of it again." };
  }
  if (Number(m[1]) !== 1) return { problem: "This request comes from a newer release of the app. Update this validator to sign it." };
  // (0.31.1 reads the payload from here)
  return { read: true };
}
test("an app that reads only version 1 says a version 2 code comes from a newer release, rather than misreading it", () => {
  const code = K.encodeRequest(UNSIGNED, [{ keyType: 5, sig: "0x" + "5a".repeat(64), proof: "0x02" + "cd".repeat(32) }]);
  assert.match(readBy0311(code).problem, /newer release of the app/);
  assert.deepEqual(readBy0311(K.encodeRequest(UNSIGNED, [SIG_B1])), { read: true });
});

test("the node's reading reaches a signer with a first signer of key type 1, 5 or 6 where the caller allows it, and never a session key", () => {
  const W = "0x" + "7e".repeat(20);
  const check = (t, firstSigners) => K.checkRequestTyped(t, { opName: "BALANCE_TRANSFER", txId: C.eip712Digest(t), networkId: NET, firstSigners });
  for (const k of [1, 5, 6]) assert.deepEqual(check(typedFor(k, W), [1, 5, 6]), [], `key type ${k}, a member signing`);
  assert.deepEqual(check(typedFor(6, W), [6]), [], "a passkey wallet signing first");
  // by default, as before: an Ethereum wallet signs first (rules.js's drafts)
  assert.deepEqual(check(typedFor(1, W)), []);
  for (const k of [5, 6]) assert.deepEqual(check(typedFor(k, W)), ["its first signer isn't a wallet"], `key type ${k} by default`);
  assert.deepEqual(check(typedFor(1, W), [6]), ["its first signer isn't a wallet"], "MetaMask's header for a passkey's approval");
  for (const [k, header] of [[2, {}], [6, { authRef: "0x" + "11".repeat(32) }], [3, {}]]) {
    assert.deepEqual(check(typedFor(k, W, ID, header), [1, 5, 6]), ["its first signer isn't a wallet"], `key type ${k}`);
  }
});

test("this browser keeps each signature once, in both forms, and drops what it can't read", () => {
  store.clear();
  const pass = { keyType: 6, sig: "0x" + "ab".repeat(64), proof: "0x" + "cd".repeat(70) };
  const txId = "0x" + "99".repeat(32);
  const r = K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [pass, { ...pass, sig: pass.sig.toUpperCase().replace("0X", "0x") }, SIG_B1, SIG_B1.toUpperCase().replace("0X", "0x"), 7, { keyType: 2, sig: "0x00" }], until: NOW + 1000, at: NOW });
  assert.deepEqual(r.sigs, [pass, SIG_B1]);
  assert.deepEqual(K.addSignatures(txId, UNSIGNED, [pass], NOW + 1000, NOW).sigs, [pass, SIG_B1]);
  // what an earlier release kept: hex strings, read as before
  store.setItem("validator.requests", JSON.stringify({ [txId]: { unsigned: UNSIGNED, sigs: [SIG_B1], until: NOW + 1000, at: NOW } }));
  assert.deepEqual(K.keptRequest(txId).sigs, [SIG_B1]);
});

// ---------------------------------------------------------------- the page
test("a 6529 wallet signs first with this computer's passkey, never MetaMask; the next member signs with MetaMask, and it is sent", async () => {
  store.clear();
  const au = authenticator(1357913579n);
  const W = au.keyAddress;
  remember([{ address: W, handle: null, signers: [au.kept, { keyType: 5, keyAddress: "0x" + "c5".repeat(20), label: "Recovery code" }] }]);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: W, kind: "rule" });
  serve(fake);
  const S = state(), A = actions();
  const main = await open(S, A, K.encodeRequest(served(), []));
  const t = textOf(main);
  assert.match(t, /6529 wallet/);
  assert.match(t, /The wallet this request was made for, so it signs first\./);
  assert.match(t, /Approve only what you started in this app\./);
  assert.doesNotMatch(t, /Wallets in this browser|No wallet in this browser|Sign with/, "no MetaMask for a 6529 wallet");
  assert.doesNotMatch(t, /signs first and hasn't signed it yet/, "this computer holds it: it is asked to approve, not warned about");
  press(main, "Approve on this computer");
  await settle();
  // one prompt, for this request's id, with this wallet's passkey
  assert.equal(au.calls.length, 1);
  assert.deepEqual([...new Uint8Array(au.calls[0].publicKey.challenge)], [...P.fromHex(fake.txId)]);
  assert.deepEqual([...new Uint8Array(au.calls[0].publicKey.allowCredentials[0].id)], [9, 9]);
  // the node judged the key before the prompt, then read the new set
  const ds = describes();
  assert.equal(ds.at(-2).entry0Key, lc(W));
  assert.equal(ds.at(-1).signatures.length, 1);
  const item = ds.at(-1).signatures[0];
  assert.equal(item.keyType, 6);
  assert.equal(P.fromHex(item.sig).length, 64);
  assert.equal(lc(PK.verify6(P.fromHex(fake.txId), P.fromHex(item.sig), P.fromHex(item.proof)).keyAddress), lc(W));
  // the request grew: a version 2 code to pass on, read back to the same
  const after = K.signPage(S, A).main;
  const code = codeOn(after);
  assert.match(code, /^6529sign2\./);
  assert.deepEqual(K.decodeRequest(code).sigs, [{ keyType: 6, sig: lc(item.sig), proof: lc(item.proof) }]);
  assert.match(textOf(after), /1 more signature: 0x5eed…a1b2\./);
  assert.doesNotMatch(textOf(after), /signs first and hasn't signed it yet/);
  // B1 signs with MetaMask: the passkey's signature goes to the node with
  // its key type and proof, B1's as before; the rule met, it is sent
  const mm = metamask(B1);
  Object.assign(K.cos(S), { wallet: mm, account: B1 });
  press(K.signPage(S, A).main, "Sign with MetaMask");
  await settle();
  assert.equal(mm.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 1);
  assert.equal(JSON.parse(mm.calls.find(([m]) => m === "eth_signTypedData_v4")[1][1]).message.header.keyType, 6);
  assert.deepEqual(describes().at(-1).signatures, [{ sig: lc(item.sig), keyType: 6, proof: lc(item.proof) }, { sig: SIG_B1 }]);
  const sub = sent.find(([p]) => p.endsWith("/submit"));
  assert.ok(sub, "sent");
  assert.deepEqual(sub[1].signatures.map((s) => [s.role, s.keyType, !!s.proof]), [[0, 6, true], [2, 1, false]]);
  assert.equal(au.calls.length, 1, "no second prompt");
  assert.match(textOf(K.signPage(S, A).main), /^Sent\./);
});

test("an Ethereum wallet that signs first signs with MetaMask, even where this browser holds a 6529 wallet", async () => {
  store.clear();
  const au = authenticator(97531n);
  remember([{ address: au.keyAddress, signers: [au.kept] }]);
  useAuthenticator(au);
  const fake = node({ k: 1, wallet: B1, kind: "one", principal: Z });
  serve(fake);
  const S = state(), A = actions();
  const main = await open(S, A, K.encodeRequest(served(), []));
  assert.doesNotMatch(textOf(main), /Approve on this computer|6529 wallet/);
  const mm = metamask(B1);
  Object.assign(K.cos(S), { wallet: mm, account: B1 });
  press(K.signPage(S, A).main, "Sign with MetaMask");
  await settle();
  assert.equal(au.calls.length, 0);
  assert.deepEqual(describes().at(-1).signatures, [{ sig: SIG_B1 }]);
  const sub = sent.find(([p]) => p.endsWith("/submit"));
  assert.deepEqual(sub[1].signatures, [{ role: 0, keyType: 1, sig: SIG_B1 }]);
});

test("where the 6529 wallet that signs first isn't held, a member signs with MetaMask, and the code stays version 1", async () => {
  store.clear();
  const au = authenticator(5050505n);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: au.keyAddress, kind: "rule" });
  serve(fake);
  const S = state(), A = actions();
  const main = await open(S, A, K.encodeRequest(served(), []));
  const t = textOf(main);
  assert.doesNotMatch(t, /Approve on this computer/);
  assert.match(t, /signs first and hasn't signed it yet\. Nothing is sent until it does\./);
  const mm = metamask(B1);
  Object.assign(K.cos(S), { wallet: mm, account: B1 });
  press(K.signPage(S, A).main, "Sign with MetaMask");
  await settle();
  assert.deepEqual(describes().at(-1).signatures, [{ sig: SIG_B1 }]);
  assert.match(codeOn(K.signPage(S, A).main), /^6529sign1\./, "an app from before reads it");
  assert.equal(au.calls.length, 0);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")), "the wallet that signs first hasn't");
});

test("a passkey approval of a request the whole check refuses: no prompt, its sentence, the reason under Details", async () => {
  store.clear();
  const au = authenticator(11111n);
  const W = au.keyAddress;
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  // the request's own bytes name another number than the node's reading of it
  const fake = node({ k: 6, wallet: W, kind: "one", principal: Z });
  serve(fake);
  const S = state(), A = actions();
  const main = await open(S, A, K.encodeRequest(unsignedOf({ ...fake.typed.message.header, nonce: "4" }), []));
  press(main, "Approve on this computer");
  await settle();
  assert.equal(au.calls.length, 0, "never prompted");
  const C = K.cos(S);
  assert.equal(C.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  // the reason, which the request's page folds under Details with this sentence
  assert.equal(C.why, "its bytes aren't the change it describes");
  assert.equal(C.whyOf, C.msg);
  assert.deepEqual(K.keptRequest(fake.txId).sigs, []);
});

test("a refused approval stops before the code grows: another key's signature, or one the browser made without checking it's you", async () => {
  for (const [why, au, kept, words] of [
    // the record says this wallet's key, but the passkey that answers is another
    ["another key", authenticator(24680n), (a) => ({ ...a.kept, keyAddress: authenticator(11111n).keyAddress }), /That approval came from another passkey than the one this computer keeps for this wallet, so it wasn't added\. Nothing was sent\./],
    // no user verification: the chain refuses its flags
    ["no user verification", authenticator(11111n, { flags: PK.UP }), (a) => a.kept, /This browser's approval can't be used, so nothing was sent\./],
  ]) {
    store.clear();
    const k = kept(au);
    const W = k.keyAddress;
    remember([{ address: W, signers: [k] }]);
    useAuthenticator(au);
    const fake = node({ k: 6, wallet: W, kind: "one", principal: Z });
    serve(fake);
    const S = state(), A = actions();
    const code = K.encodeRequest(served(), []);
    const main = await open(S, A, code);
    press(main, "Approve on this computer");
    await settle();
    assert.equal(au.calls.length, 1, why);
    const page = K.signPage(S, A).main;
    assert.match(textOf(page), words, why);
    assert.deepEqual(K.keptRequest(fake.txId).sigs, [], why);
    assert.equal(codeOn(page), code, `${why}: the code is as it was`);
    assert.ok(describes().every((b) => b.signatures.length === 0), `${why}: nothing new reached the node`);
    assert.ok(!sent.some(([p]) => p.endsWith("/submit")), why);
  }
});

test("a wallet whose recovery code signs first: a code that isn't the wallet's is refused before it signs; the right one signs and it is sent", async () => {
  store.clear();
  const raw = Uint8Array.from({ length: 16 }, (_, i) => 3 * i + 1);
  const W = PK.recoverySigner(raw).keyAddress;
  remember([{ address: W, signers: [{ keyType: 5, keyAddress: W, label: "Recovery code" }] }]);
  const fake = node({ k: 5, wallet: W, kind: "one", principal: Z });
  serve(fake);
  const S = state(), A = actions();
  let main = await open(S, A, K.encodeRequest(served(), []));
  assert.match(textOf(main), /Type your recovery code\. It's used for this request only and isn't kept\./);
  const type = (m, text) => { const inp = all(m, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code"); assert.ok(inp, "the code's box"); inp.value = text; };
  // a typo
  type(main, "not a code");
  press(main, "Approve with your recovery code");
  await settle();
  assert.match(textOf(K.signPage(S, A).main), /That doesn't match\. Check each group against your paper\./);
  // another wallet's code: the node is asked about its key, never shown a signature
  main = K.signPage(S, A).main;
  type(main, PK.recoveryShown(PK.recoveryCode(Uint8Array.from({ length: 16 }, (_, i) => 200 - i))));
  press(main, "Approve with your recovery code");
  await settle();
  assert.match(textOf(K.signPage(S, A).main), /That's not this wallet's recovery code\. Nothing was signed\./);
  assert.ok(describes().every((b) => b.signatures.length === 0));
  // the wallet's own code
  main = K.signPage(S, A).main;
  type(main, PK.recoveryShown(PK.recoveryCode(raw)));
  press(main, "Approve with your recovery code");
  await settle();
  const item = describes().at(-1).signatures[0];
  assert.equal(item.keyType, 5);
  assert.equal(P.fromHex(item.proof).length, 33);
  assert.equal(lc(PK.verify5(P.fromHex(fake.txId), P.fromHex(item.sig), P.fromHex(item.proof))), lc(W));
  const sub = sent.find(([p]) => p.endsWith("/submit"));
  assert.deepEqual(sub[1].signatures, [{ role: 0, keyType: 5, sig: item.sig, proof: item.proof }]);
});

test("a wallet with rules of its own: no prompt while this computer's approval alone can't meet them; a prompt when it can", async () => {
  for (const alone of [false, true]) {
    store.clear();
    const au = authenticator(8642n);
    const phone = authenticator(7531n);
    const helper = authenticator(9999n);
    const W = "0x" + "7e".repeat(20);
    const codeKey = "0x" + "c5".repeat(20);
    // this computer's passkey, the phone's, and a recovery contact's, kept here
    remember([{ address: W, signers: [{ ...phone.kept, label: "Phone", credentialId: "0808" }, { ...helper.kept, label: "Recovery contact", contact: true, credentialId: "0707" }, au.kept, { keyType: 5, keyAddress: codeKey, label: "Recovery code" }] }]);
    useAuthenticator(au);
    const fake = node({ k: 6, wallet: W, kind: "wallet", alone, members: [{ address: lc(phone.keyAddress) }, { address: lc(au.keyAddress) }, { address: codeKey }, { address: lc(helper.keyAddress), helper: true }] });
    serve(fake);
    const S = state(), A = actions();
    // drawn from the first reading, before the node has judged this computer's key
    const main = await open(S, A, K.encodeRequest(served(), []));
    await settle();
    // the page asked the node about this computer's own passkey
    assert.ok(describes().some((b) => b.entry0Key === lc(au.keyAddress)), "the hint names this computer's passkey");
    assert.ok(!describes().some((b) => b.entry0Key && b.entry0Key !== lc(au.keyAddress)), "never the phone's or a contact's");
    if (!alone) {
      const t = textOf(K.signPage(S, A).main);
      assert.match(t, /This change needs a second approval from this wallet, such as its recovery code\. A signing request carries one approval from a wallet, so it can't be approved here\./);
      assert.doesNotMatch(t, /Wallet page/, "an identity's change: the Wallet page doesn't make it");
      assert.equal(buttons(K.signPage(S, A).main, "Approve on this computer").length, 0);
      // the button drawn before the node's answer: the check before the prompt stops it
      press(main, "Approve on this computer");
      await settle();
      assert.equal(au.calls.length, 0, "no prompt");
      assert.deepEqual(K.keptRequest(fake.txId).sigs, []);
      continue;
    }
    press(K.signPage(S, A).main, "Approve on this computer");
    await settle();
    assert.equal(au.calls.length, 1);
    const item = describes().at(-1).signatures[0];
    assert.equal(lc(PK.verify6(P.fromHex(fake.txId), P.fromHex(item.sig), P.fromHex(item.proof)).keyAddress), lc(au.keyAddress));
    assert.ok(sent.some(([p]) => p.endsWith("/submit")), "met by one approval: sent");
  }
});

test("a wallet whose rules still refuse it after its approval says why, and offers no other wallet", () => {
  const W = "0x" + "7e".repeat(20);
  const d = { entry0: W, entry0KeyType: 6, walletPolicy: true, complete: false, principal: { kind: "identity", id: ID },
    signatures: [{ address: "0x" + "ab".repeat(20), keyType: 6, wallet: W, ok: true, role: 0 }],
    rule: { kind: "wallet", wallet: W, members: [], verdict: { ok: false, code: "0x0217", name: "OVER_DAILY_LIMIT" }, principalAlone: { ok: true } },
    window: { expiresAt: String(NOW + 3600000), state: "open" } };
  const Pr = K.progressOf(d);
  assert.deepEqual([Pr.kind, Pr.stuck, Pr.done, Pr.signed], ["wallet", true, false, [W]]);
  assert.ok(K.entry0Signed(d));
  assert.equal(K.maySign(d, B1, NOW).words, "That's more than this wallet can send with one approval right now, so it needs a second approval too. A signing request carries one approval from a wallet, so it can't be sent.");
  // a payment from the wallet's own balance: the Wallet page takes both approvals
  assert.match(K.walletRuleWords({ ...d, opName: "BALANCE_TRANSFER", principal: { kind: "wallet", id: null } }, { code: "0x0212" }), /such as its recovery code\. A signing request carries one approval from a wallet, so it can't be approved here\. Send it from the Wallet page instead, where both approve together\.$/);
  assert.match(K.walletRuleWords({ ...d, entry0KeyType: 5 }, { code: "0x0212" }), /such as the computer you approve with\./);
  assert.match(K.walletRuleWords({ ...d, rule: { ...d.rule, needed: ["0x" + "ab".repeat(20)] } }), /^This change adds signers to the wallet, and each new one approves it too, so it can't be approved here\. Make it from the Wallet page\.$/);
  assert.equal(K.progressOf({ ...d, rule: { ...d.rule, verdict: { ok: true }, needed: ["0x" + "ab".repeat(20)] } }).stuck, true, "new signers still to approve: never sent from here");
  assert.match(K.walletRuleWords({ rule: { principalAlone: { ok: false } } }), /^Your identity's rules need more than this wallet/);
  assert.match(K.walletRuleWords(d, { problem: "not_member" }), /^This computer's passkey isn't one of this wallet's signers now/);
  assert.match(K.walletRuleWords({ ...d, entry0KeyType: 5 }, { name: "KEY_NOT_BOUND" }), /^That recovery code isn't one of this wallet's signers now/);
  // no word of the spec's on the page
  for (const j of [null, { code: "0x0212" }, { code: "0x0216" }, { problem: "not_member" }, { name: "POLICY_PENDING_CLASS" }]) {
    assert.doesNotMatch(K.walletRuleWords(d, j), /policy|key type|co-signer|principal|entry 0|threshold|pending|class/i);
  }
});

test("a payment past what its wallet's limit lets it send now: the one sentence, with no second approval and no Wallet page", () => {
  const OVER = "That's more than this wallet can send at once, so nothing was sent. Send a smaller amount, or wait until its sending limit refills.";
  const W = "0x" + "7e".repeat(20);
  const d = { entry0: W, entry0KeyType: 6, walletPolicy: true, complete: false, principal: { kind: "wallet", id: null }, opName: "BALANCE_TRANSFER",
    signatures: [{ address: "0x" + "ab".repeat(20), keyType: 6, wallet: W, ok: true, role: 0 }],
    rule: { kind: "wallet", wallet: W, members: [], verdict: { ok: false, code: "0x042f", name: "OVER_WINDOW" }, principalAlone: { ok: true } },
    window: { expiresAt: String(NOW + 3600000), state: "open" } };
  // after the wallet has signed: its verdict, as Sign a request shows it
  assert.equal(K.maySign(d, B1, NOW).words, OVER);
  assert.equal(K.walletRuleWords(d, null, true), OVER);
  // before: this computer's approval alone, either case of the code
  assert.equal(K.walletRuleWords(d, { ok: false, code: "0x042f", name: "OVER_WINDOW" }), OVER);
  assert.equal(K.walletRuleWords(d, { ok: false, code: "0x042F", name: "OVER_WINDOW" }), OVER);
  // 0x0217 keeps its own words and its way to a second approval
  assert.equal(K.walletRuleWords(d, { code: "0x0217" }), "That's more than this wallet can send with one approval right now, so it needs a second approval too. A signing request carries one approval from a wallet, so it can't be approved here. Send it from the Wallet page instead, where both approve together.");
});

test("0x0217 on Sign a request, whatever payment field it names: more than one approval can send now, and no cause it can't tell apart", () => {
  const ONE = "That's more than this wallet can send with one approval right now, so it needs a second approval too.";
  const W = "0x" + "7e".repeat(20);
  const d = { entry0: W, entry0KeyType: 6, walletPolicy: true, complete: false, principal: { kind: "identity", id: ID },
    signatures: [{ address: "0x" + "ab".repeat(20), keyType: 6, wallet: W, ok: true, role: 0 }],
    rule: { kind: "wallet", wallet: W, members: [], verdict: null, principalAlone: { ok: true } },
    window: { expiresAt: String(NOW + 3600000), state: "open" } };
  // body field 2, 4 and 6 (a payment's amount), as the node's check gives
  // it before and after the wallet signs
  for (const detail of [131072, 262144, 393216]) {
    const v = { ok: false, code: "0x0217", name: "OVER_DAILY_LIMIT", detail };
    const before = K.walletRuleWords(d, v);
    const after = K.walletRuleWords({ ...d, rule: { ...d.rule, verdict: v } }, null, true);
    assert.equal(before, `${ONE} A signing request carries one approval from a wallet, so it can't be approved here.`);
    assert.equal(after, `${ONE} A signing request carries one approval from a wallet, so it can't be sent.`);
    for (const s of [before, after]) assert.doesNotMatch(s, /daily limit|today|reserve|keep back/, s);
  }
});

test("another tab's approval, added while this page was drawn: the fresh reading stops a second prompt", async () => {
  store.clear();
  const au = authenticator(31415926n);
  const W = au.keyAddress;
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: W, kind: "rule" });
  serve(fake);
  const S = state(), A = actions();
  const main = await open(S, A, K.encodeRequest(served(), []));
  // the other tab approves and keeps the signature in this browser's storage
  const [one] = await PK.approve({ credentialId: "0909", q: au.q, rpId: "localhost" }, [fake.txId], { port: 3101, get: au.get });
  K.addSignatures(fake.txId, served(), [{ keyType: 6, sig: one.sig, proof: one.proof }], NOW + 3600000, Date.now());
  // this tab's button, drawn before it
  press(main, "Approve on this computer");
  await settle();
  assert.equal(au.calls.length, 1, "no second prompt");
  assert.match(textOf(K.signPage(S, A).main), /This wallet has signed this request already\./);
  assert.equal(K.keptRequest(fake.txId).sigs.length, 1);
});

test("cancel while the passkey prompt is open: nothing is added and no message is drawn over the page", async () => {
  store.clear();
  const au = authenticator(2718281n, { hold: true });
  const W = au.keyAddress;
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: W, kind: "one", principal: Z });
  serve(fake);
  const S = state(), A = actions();
  const main = await open(S, A, K.encodeRequest(served(), []));
  press(main, "Approve on this computer");
  await settle();
  assert.equal(au.calls.length, 1);
  const waiting = K.signPage(S, A).main;
  assert.match(textOf(waiting), /Waiting for this computer's approval… Approve in the prompt that opens\./);
  press(waiting, "Cancel");
  au.release();
  await settle();
  assert.deepEqual(K.keptRequest(fake.txId).sigs, []);
  assert.equal(K.cos(S).msg, null);
  assert.equal(K.cos(S).phase, "idle");
  assert.ok(describes().every((b) => b.signatures.length === 0), "the approval never reached the node");
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
});

test("a recovery code that signs first under the wallet's own rules: the node judges the code's key before it signs", async () => {
  for (const alone of [false, true]) {
    store.clear();
    const raw = Uint8Array.from({ length: 16 }, (_, i) => 5 * i + 2);
    const codeKey = lc(PK.recoverySigner(raw).keyAddress);
    const W = "0x" + "7e".repeat(20);
    remember([{ address: W, signers: [{ keyType: 5, keyAddress: codeKey, label: "Recovery code" }] }]);
    const fake = node({ k: 5, wallet: W, kind: "wallet", alone, members: [{ address: "0x" + "a6".repeat(20) }, { address: codeKey }] });
    serve(fake);
    const S = state(), A = actions();
    const main = await open(S, A, K.encodeRequest(served(), []));
    const inp = all(main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code");
    inp.value = PK.recoveryShown(PK.recoveryCode(raw));
    press(main, "Approve with your recovery code");
    assert.equal(inp.value, "", "the typed code isn't left in the box");
    await settle();
    assert.ok(describes().some((b) => b.entry0Key === codeKey), "the node was asked about the code's key");
    if (!alone) {
      assert.match(textOf(K.signPage(S, A).main), /This change needs a second approval from this wallet, such as the computer you approve with\./);
      assert.ok(describes().every((b) => b.signatures.length === 0), "nothing signed");
      continue;
    }
    const sub = sent.find(([p]) => p.endsWith("/submit"));
    assert.ok(sub, "met by the code alone: sent");
    assert.deepEqual(sub[1].signatures.map((x) => [x.role, x.keyType]), [[0, 5]]);
  }
});

test("an approval the node doesn't count is not added", async () => {
  store.clear();
  const au = authenticator(16180339n);
  const W = au.keyAddress;
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: W, kind: "one", principal: Z, refuseRow: true });
  serve(fake);
  const S = state(), A = actions();
  const code = K.encodeRequest(served(), []);
  press(await open(S, A, code), "Approve on this computer");
  await settle();
  const page = K.signPage(S, A).main;
  assert.match(textOf(page), /That approval doesn't count for this request, so it wasn't added\./);
  assert.deepEqual(K.keptRequest(fake.txId).sigs, []);
  assert.equal(codeOn(page), code);
});

test("away from localhost a passkey can't approve: the page offers the browser instead of a prompt", async () => {
  store.clear();
  const au = authenticator(4242n);
  const W = au.keyAddress;
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: W, kind: "one", principal: Z });
  serve(fake);
  const S = state(), A = actions();
  globalThis.location.hostname = "127.0.0.1";
  try {
    const t = textOf(await open(S, A, K.encodeRequest(served(), [])));
    // the Wallet page's own way there (wallet.js passkeyPlace): this tab at
    // its localhost address, through a one-time link
    assert.match(t, /works with this page only at its localhost address\. Copy the link, then paste it into this tab's address bar: it opens this step there, signed in\. Copy the link/);
    assert.doesNotMatch(t, /Approve on this computer/);
    assert.equal(au.calls.length, 0);
  } finally { globalThis.location.hostname = "localhost"; }
});

test("MetaMask never signs first for a 6529 wallet, and a wallet with rules of its own offers no other wallet", async () => {
  store.clear();
  // a passkey wallet this browser doesn't hold, whose address MetaMask connects as
  serve(node({ k: 6, wallet: B1, kind: "one", principal: Z }));
  let S = state(), A = actions();
  await open(S, A, K.encodeRequest(served(), []));
  const mm = metamask(B1);
  Object.assign(K.cos(S), { wallet: mm, account: B1 });
  const main = K.signPage(S, A).main;
  assert.match(textOf(main), /0x5eed…a1b2 signs first with its passkey on the computer you approve with, not with MetaMask\./);
  assert.equal(buttons(main, "Sign with MetaMask").length, 0);
  // a 6529 wallet with rules of its own, held elsewhere: no wallet chooser
  const W = "0x" + "7e".repeat(20);
  serve(node({ k: 6, wallet: W, kind: "wallet", alone: true, members: [{ address: "0x" + "a6".repeat(20) }] }));
  S = state(); A = actions();
  const t = textOf(await open(S, A, K.encodeRequest(served(), [])));
  assert.match(t, /Only wallet 0x7e7e…7e7e approves this\. Open it on the computer you approve with\./);
  assert.doesNotMatch(t, /Wallets in this browser|No wallet in this browser|Approve on this computer/);
});

test("an Ethereum wallet with rules of its own signs first with MetaMask once the node has judged its key alone", async () => {
  for (const alone of [false, true]) {
    store.clear();
    const fake = node({ k: 1, wallet: B1, kind: "wallet", alone, principal: Z, members: [{ address: B1 }, { address: "0x" + "c5".repeat(20) }] });
    serve(fake);
    const S = state(), A = actions();
    await open(S, A, K.encodeRequest(served(), []));
    const mm = metamask(B1);
    Object.assign(K.cos(S), { wallet: mm, account: B1 });
    // until the node answers for MetaMask's key, Sign waits
    const early = K.signPage(S, A).main;
    assert.match(textOf(early), /Checking this wallet's own rules…/);
    assert.equal(buttons(early, "Sign with MetaMask").length, 0);
    await settle();
    assert.ok(describes().some((b) => b.entry0Key === lc(B1)), "the page asked with MetaMask's key");
    const main = K.signPage(S, A).main;
    if (!alone) {
      assert.match(textOf(main), /This change needs a second approval from this wallet, such as its recovery code\. A signing request carries one approval from a wallet, so it can't be approved here\./);
      assert.equal(buttons(main, "Sign with MetaMask").length, 0);
      assert.equal(mm.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
      continue;
    }
    press(main, "Sign with MetaMask");
    await settle();
    const sub = sent.find(([p]) => p.endsWith("/submit"));
    assert.deepEqual(sub[1].signatures, [{ role: 0, keyType: 1, sig: SIG_B1 }]);
  }
});

test("a change that adds signers to a wallet (its rules' second version) is never approved or sent from a request", async () => {
  store.clear();
  const au = authenticator(8080n);
  const W = "0x" + "7e".repeat(20);
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  // the node says which new signers still approve only once a verdict exists
  serve(node({ k: 6, wallet: W, kind: "wallet", alone: true, opName: "POLICY_SET", opVersion: 2, needed: ["0x" + "ab".repeat(20)], members: [{ address: lc(au.keyAddress) }] }));
  const S = state(), A = actions();
  await open(S, A, K.encodeRequest(served(), []));
  await settle();
  const main = K.signPage(S, A).main;
  assert.match(textOf(main), /This app doesn't sign this kind of transaction, so no wallet here signs it\./);
  assert.equal(buttons(main, "Approve on this computer").length, 0);
  assert.doesNotMatch(textOf(main), /PolicySet2/);
  assert.equal(au.calls.length, 0);
});

test("a recovery code that isn't one of the wallet's signers leaves the box for the right one", async () => {
  store.clear();
  const raw = Uint8Array.from({ length: 16 }, (_, i) => 7 * i + 3);
  const codeKey = lc(PK.recoverySigner(raw).keyAddress);
  const W = "0x" + "7e".repeat(20);
  remember([{ address: W, signers: [{ keyType: 5, keyAddress: codeKey, label: "Recovery code" }] }]);
  const fake = node({ k: 5, wallet: W, kind: "wallet", alone: true, members: [{ address: "0x" + "a6".repeat(20) }, { address: codeKey }] });
  serve(fake);
  const S = state(), A = actions();
  let main = await open(S, A, K.encodeRequest(served(), []));
  const type = (m, raw16) => { const inp = all(m, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code"); assert.ok(inp, "the code's box"); inp.value = PK.recoveryShown(PK.recoveryCode(raw16)); };
  // an old code, no longer one of the wallet's signers
  type(main, Uint8Array.from({ length: 16 }, (_, i) => 250 - i));
  press(main, "Approve with your recovery code");
  await settle();
  main = K.signPage(S, A).main;
  assert.match(textOf(main), /That's not this wallet's recovery code\. Nothing was signed\./);
  assert.doesNotMatch(textOf(main), /isn't one of this wallet's signers now/, "the node's answer about the old code isn't drawn as the page's");
  type(main, raw);
  press(main, "Approve with your recovery code");
  await settle();
  const sub = sent.find(([q]) => q.endsWith("/submit"));
  assert.ok(sub, "the right code signs and it is sent");
  assert.deepEqual(sub[1].signatures.map((x) => [x.role, x.keyType]), [[0, 5]]);
});

test("an Ethereum wallet with rules of its own is told a request ran out, not left checking", async () => {
  store.clear();
  serve(node({ k: 1, wallet: B1, kind: "wallet", alone: true, principal: Z, over: true, members: [{ address: B1 }] }));
  const S = state(), A = actions();
  await open(S, A, K.encodeRequest(served(), []));
  Object.assign(K.cos(S), { wallet: metamask(B1), account: B1 });
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /This request ran out on/);
  assert.doesNotMatch(t, /Checking this wallet's own rules/);
});

test("rules.js asks with the connected wallet's key and stops before MetaMask when its own rules need more, in its own words", () => {
  assert.equal(RU.OWN_RULES_WORDS, "This wallet has its own approval rules on 6529, and they need more than its signature for this change, so it can't sign it here yet.");
  assert.equal(RU.PASSKEY_MEMBER_WORDS, "This wallet has its own approval rules on 6529, so it can't approve for a shared wallet yet and can't be a member. Choose a wallet without its own rules, such as one a wallet app in your browser holds alone.");
  const d = { entry0KeyType: 1, principal: { kind: "identity", id: ID }, rule: { kind: "wallet", entry0Alone: { key: lc(B1), ok: false, code: "0x0212", name: "SIGNER_THRESHOLD" } } };
  assert.equal(RU.signWords(d, B1), RU.OWN_RULES_WORDS, "an identity's change");
  assert.equal(RU.signWords({ ...d, principal: { kind: "shared", id: ID } }, B1), RU.PASSKEY_MEMBER_WORDS, "a shared wallet's");
  assert.equal(RU.signWords({ ...d, rule: { ...d.rule, entry0Alone: { ...d.rule.entry0Alone, ok: true } } }, B1), null);
  assert.equal(RU.signWords({ ...d, rule: { ...d.rule, entry0Alone: null } }, B1), null, "asked without the key: as before");
});

// ---------------------------------------------------------------- what any wallet signs (the request's limits)
// The five bad requests a wallet must never be asked to sign, each alone
// and then all together, for a 6529 wallet's passkey (it signs first) and
// for MetaMask (a member signing after). Each case logs its prompt count.
// COSIGN_MUSTFAIL=1 runs the same cases on a build without these checks
// (the must-fail base), where every case must reach the wallet.
const MUSTFAIL = process.env.COSIGN_MUSTFAIL === "1";
const BAD = {
  "another network": { salt: "0x" + "4f".repeat(32) },
  "lane 15": { header: { nonceLane: 15 } },
  "authRef set": { header: { authRef: "0x" + "11".repeat(32) } },
  "maxFee 10^30": { header: { maxFee: "1000000000000000000000000000000" } },
  "an ended window": { header: { notBefore: String(NOW - 7200000), expiresAt: String(NOW - 60000) } },
};
const together = { salt: BAD["another network"].salt, header: Object.assign({}, ...Object.values(BAD).map((b) => b.header || {})) };
const prompts = (n, label) => {
  console.log(`[limits] ${label}: wallet prompts ${n}`);
  if (MUSTFAIL) assert.ok(n >= 1, `${label}: on the must-fail base the wallet is asked`);
  else assert.equal(n, 0, `${label}: no wallet is asked`);
};
for (const [name, bad] of [...Object.entries(BAD), ["all five together", together]]) {
  test(`a request with ${name} never reaches a passkey or MetaMask`, async () => {
    // a passkey wallet's own payment: this computer approves first
    store.clear();
    const au = authenticator(20261203n);
    const W = au.keyAddress;
    remember([{ address: W, signers: [au.kept] }]);
    useAuthenticator(au);
    const own = node({ k: 6, wallet: W, kind: "one", principal: Z, ...bad });
    serve(own);
    let S = state(), A = actions();
    const main = await open(S, A, K.encodeRequest(served(), []));
    const btns = buttons(main, "Approve on this computer");
    if (btns.length) { btns[0].click(); await settle(); }
    prompts(au.calls.length, `${name}, passkey`);
    if (!MUSTFAIL) {
      assert.deepEqual(K.keptRequest(own.txId).sigs, [], "nothing signed");
      assert.ok(describes().every((b) => b.signatures.length === 0), "no signature reached the node");
    }
    // an identity's payment its 6529 wallet hasn't signed: member B1 signs with MetaMask
    store.clear();
    const idn = node({ k: 6, wallet: au.keyAddress, kind: "rule", ...bad });
    serve(idn);
    S = state(); A = actions();
    await open(S, A, K.encodeRequest(served(), []));
    const mm = metamask(B1);
    Object.assign(K.cos(S), { wallet: mm, account: B1 });
    const mb = buttons(K.signPage(S, A).main, "Sign with MetaMask");
    if (mb.length) { mb[0].click(); await settle(); }
    prompts(mm.calls.filter(([m]) => m === "eth_signTypedData_v4").length, `${name}, MetaMask`);
    if (!MUSTFAIL) assert.deepEqual(K.keptRequest(idn.txId).sigs, [], "nothing signed");
  });
}

test("the passkey approval signs exactly once, over this page's own digest of the request (the real wallet-api.js)", async () => {
  store.clear();
  const au = authenticator(77777n);
  const W = au.keyAddress;
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: W, kind: "one", principal: Z });
  serve(fake);
  const S = state(), A = actions();
  press(await open(S, A, K.encodeRequest(served(), [])), "Approve on this computer");
  await settle();
  assert.equal(au.calls.length, 1, "one prompt");
  assert.deepEqual([...new Uint8Array(au.calls[0].publicKey.challenge)], [...P.fromHex(C.eip712Digest(fake.typed))], "its challenge is the page's own digest");
  const sub = sent.find(([q]) => q.endsWith("/submit"));
  assert.equal(sub[1].signatures.length, 1, "one signature");
  assert.equal(lc(PK.verify6(P.fromHex(C.eip712Digest(fake.typed)), P.fromHex(sub[1].signatures[0].sig), P.fromHex(sub[1].signatures[0].proof)).keyAddress), lc(W));
});

test("a node whose request ID isn't this page's own digest is refused, and nothing is signed", async () => {
  store.clear();
  const au = authenticator(88888n);
  const W = au.keyAddress;
  remember([{ address: W, signers: [au.kept] }]);
  useAuthenticator(au);
  const fake = node({ k: 6, wallet: W, kind: "one", principal: Z, wrongTxId: true });
  serve(fake);
  const S = state(), A = actions();
  const main = await open(S, A, K.encodeRequest(served(), []));
  const btns = buttons(main, "Approve on this computer");
  if (btns.length) { btns[0].click(); await settle(); }
  assert.equal(au.calls.length, 0, "no prompt");
  assert.ok(describes().every((b) => b.signatures.length === 0), "nothing signed");
  assert.ok(!sent.some(([q]) => q.endsWith("/submit")));
});

test("the lines a request may wait in: a wallet's own change by the Wallet page's lines, an identity's or shared wallet's also on 0, 1 and 4 to 7", () => {
  const ZP = Z, IDP = ID;
  // a payment on line 15 is refused either way
  assert.ok(!K.lanesFor(0x0901, ZP).includes(15));
  assert.ok(!K.lanesFor(0x0901, IDP).includes(15));
  assert.deepEqual(K.lanesFor(0x0901, ZP), [0, 3]);
  // an identity's recovery and cancel on line 0, as rules.js drafts them on this line, still pass
  assert.ok(K.lanesFor(0x0106, IDP).includes(0));
  assert.ok(K.lanesFor(0x010b, IDP).includes(0));
  // a wallet's own recovery on line 0 is refused: its recoveries go on 8 to 15
  assert.ok(!K.lanesFor(0x0106, ZP).includes(0));
  assert.deepEqual(K.lanesFor(0x0106, ZP), [8, 9, 10, 11, 12, 13, 14, 15]);
  // a removal from an identity may also take 8 to 15; a nonce skip any line
  assert.ok(K.lanesFor(0x0110, IDP).includes(12));
  assert.equal(K.lanesFor(0x0201, IDP).length, 16);
  // requestLimits says it in words, per line, for a recovery
  const rec = (lane, principal) => ({ message: { header: { ...typedFor(6, "0x" + "7e".repeat(20), principal).message.header, nonceLane: lane } } });
  const lim = (typed) => K.requestLimits(typed, UNSIGNED, { opName: "RECOVERY_START", chain: CHAIN, now: NOW });
  assert.deepEqual(lim(rec(0, IDP)), []);
  assert.deepEqual(lim(rec(0, ZP)), ["it would wait in another line than this kind of change uses"]);
  assert.deepEqual(lim(rec(9, ZP)), []);
});

test("the fee limit is held to the network's ceiling, and refused when the node doesn't say its fees", () => {
  const typed = typedFor(6, "0x" + "7e".repeat(20), Z);
  const lim = (chain, maxFee) => K.requestLimits({ message: { header: { ...typed.message.header, maxFee } } }, UNSIGNED, { opName: "BALANCE_TRANSFER", chain, now: NOW });
  assert.deepEqual(lim(CHAIN, "640000000000000000"), []);
  assert.deepEqual(lim(CHAIN, "1000000000000000000000000000000"), ["its fee limit is far above the network's fees"]);
  assert.deepEqual(lim({ ...CHAIN, fees: undefined }, "1"), ["this validator doesn't say the network's fees, so its fee limit can't be checked"]);
  assert.deepEqual(lim({ ...CHAIN, rule_version: 10 }, "640000000000000000"), ["it is for other rules than the chain's"]);
});

test("the time window: open by the node's time, starting within a minute, a day at most, and the node's clock this computer's to ten minutes", () => {
  const base = typedFor(6, "0x" + "7e".repeat(20), Z).message.header;
  const lim = (h, now = NOW) => K.requestLimits({ message: { header: { ...base, ...h } } }, UNSIGNED, { opName: "BALANCE_TRANSFER", chain: CHAIN, now });
  assert.deepEqual(lim({}), []);
  assert.deepEqual(lim({ notBefore: String(NOW - 7200000), expiresAt: String(NOW - 60000) }), ["its time window has ended"]);
  assert.deepEqual(lim({ notBefore: String(NOW + 120000), expiresAt: String(NOW + 3600000) }), ["it starts more than a minute from now"]);
  assert.deepEqual(lim({ notBefore: String(NOW), expiresAt: String(NOW + 86400001) }), ["its time window is longer than the chain allows"]);
  // the node's time 11 minutes from this computer's (Date.now): refused, with no way round it
  assert.ok(lim({}, NOW + 660000).includes("your validator's clock is more than ten minutes from this computer's"));
});

test("the recovery code is typed only into this app: the line on its box, never sent, kept or logged, and the box never filled", async () => {
  assert.equal(NEVER_ASKS_WORDS, "6529 never asks for your recovery code in a message, an email or another website.");
  store.clear();
  const raw = Uint8Array.from({ length: 16 }, (_, i) => 11 * i + 5);
  const signer = PK.recoverySigner(raw);
  const W = signer.keyAddress;
  remember([{ address: W, signers: [{ keyType: 5, keyAddress: W, label: "Recovery code" }] }]);
  const fake = node({ k: 5, wallet: W, kind: "one", principal: Z });
  serve(fake);
  const logged = [];
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug };
  for (const k of Object.keys(saved)) console[k] = (...a) => { logged.push(a.map(String).join(" ")); };
  const idb = [];
  const hadIdb = Object.prototype.hasOwnProperty.call(globalThis, "indexedDB");
  Object.defineProperty(globalThis, "indexedDB", { value: { open: (...a) => { idb.push(a); return {}; } }, configurable: true });
  const S = state(), A = actions();
  let main;
  try {
    main = await open(S, A, K.encodeRequest(served(), []));
    const box = all(main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code");
    assert.ok(box, "the code's box");
    assert.ok(!box.value && !box.hasAttribute("value"), "never filled in");
    assert.match(textOf(main), /6529 never asks for your recovery code in a message, an email or another website\./);
    // a typo first, then the code with its spaces as the sheet shows it
    box.value = "not a code";
    press(main, "Approve with your recovery code");
    assert.equal(box.value, "", "cleared after a try");
    await settle();
    main = K.signPage(S, A).main;
    const box2 = all(main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code");
    assert.ok(!box2.value, "drawn again empty");
    box2.value = PK.recoveryShown(PK.recoveryCode(raw));
    press(main, "Approve with your recovery code");
    assert.equal(box2.value, "", "cleared after a try");
    await settle();
  } finally {
    for (const [k, f] of Object.entries(saved)) console[k] = f;
    if (hadIdb) { /* left as the DOM gave it */ } else delete globalThis.indexedDB;
  }
  const typed = PK.recoveryCode(raw);
  const privHex = PK.recoveryKey(raw).toString(16).padStart(64, "0");
  const rawHex = [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
  const secrets = [typed, typed.toLowerCase(), PK.recoveryShown(typed), PK.recoveryShown(typed).toLowerCase(), rawHex, privHex];
  const has = (text) => secrets.some((x) => String(text).toLowerCase().includes(x.toLowerCase()));
  // never sent: no request body carries the code, its bytes or its private key
  for (const [path, body] of sent) assert.ok(!has(JSON.stringify(body)), `nothing secret in ${path}`);
  // the proof is the 33-byte public key, nothing else
  const sub = sent.find(([q]) => q.endsWith("/submit"));
  assert.ok(sub, "sent");
  assert.equal(sub[1].signatures[0].proof.toLowerCase(), "0x" + [...signer.keyDesc].map((b) => b.toString(16).padStart(2, "0")).join(""));
  assert.equal(P.fromHex(sub[1].signatures[0].proof).length, 33);
  // never kept: not in this browser's storage, nor IndexedDB
  const kept = [globalThis.window.localStorage, globalThis.window.sessionStorage].flatMap((st) => Array.from({ length: st.length }, (_, i) => [st.key(i), st.getItem(st.key(i))]));
  assert.ok(kept.length > 0, "the request itself is kept");
  for (const [k, v] of kept) assert.ok(!has(k) && !has(v), `nothing secret kept under ${k}`);
  assert.equal(idb.length, 0, "IndexedDB not used");
  // never logged, nor echoed in the page's words
  assert.ok(!logged.some(has), "nothing secret logged");
  assert.ok(!has(textOf(K.signPage(S, A).main)), "nothing secret on the page");
});

test("the check rows say what the wallet shows: whole numbers in the smallest unit", () => {
  assert.equal(K.feeLimitWords("2400000000000000", "$fake6529"), "the most the fee can be, in the smallest unit: 2400000000000000 is 0.0024 $fake6529");
  assert.equal(K.smallestWords("25000000000000000000", "$fake6529"), "25000000000000000000 in the smallest unit is 25 $fake6529");
  assert.equal(RU.BROWSER_SIGN_WORDS, "This opens this page in your default browser, signed in. Your wallet signs there.");
});

// ---------------------------------------------------------------- done once in a block (txstate.js)
test("a request on the chain: done once in a block, with the note; seen there and then waiting again, then looked for first", () => {
  const id = "0x" + "7e".repeat(32);
  const S = state();
  S.path = `/transactions/sign/${id}`;
  const A = actions();
  K.cos(S).sent[id] = { txId: id, status: "in_block", height: 77, block: "0x" + "3b".repeat(32), result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } };
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /^Done\. Final in a few minutes\. Signed In a block Block 77 Final/);
  // its result not recorded: only where it is
  K.cos(S).sent[id] = { txId: id, status: "in_block", height: 77, block: "0x" + "3b".repeat(32), result: null };
  assert.match(textOf(K.signPage(S, A).main), /^Sent\. It's in a block\. Final in a few minutes\. Signed In a block Block 77 Final/);
  K.cos(S).sent[id] = { txId: id, status: "final", height: 77, block: "0x" + "3b".repeat(32) };
  assert.match(textOf(K.signPage(S, A).main), /^Done\. The transaction Signed In a block Block 77 Final/);
  // a second request whose block wasn't kept
  const id2 = "0x" + "7c".repeat(32);
  S.path = `/transactions/sign/${id2}`;
  K.cos(S).sent[id2] = { txId: id2, status: "in_block", height: 78, block: "0x" + "3c".repeat(32), result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } };
  K.signPage(S, A);
  K.cos(S).sent[id2] = { txId: id2, status: "pending" };
  assert.match(textOf(K.signPage(S, A).main), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block\./);
  K.cos(S).sent[id2] = null;
  assert.match(textOf(K.signPage(S, A).main), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block\. See it on Chain/);
});

test("droppedWords names a delegate's two problems", () => {
  assert.equal(K.droppedWords(["not_delegate", "other_role"]), "2 signatures in the code didn't count, so they were left out: a signature from a key that isn't the wallet's delegate and a delegate's signature made for another part of this change.");
  for (const p of ["not_delegate", "other_role"]) assert.doesNotMatch(K.droppedWords([p]), /doesn't read/, p);
});

function committeeFixture(d) {
  const b = d.typedData.message.body;
  const roles = d.opType === 0x1103 ? [3] : b.term ? [1, 2] : [1];
  return {
    candidate: d.txId, parent: ID, source: b.source, champion: b.championId || b.serviceVerdicts[0].champion, slot: "123",
    roles: roles.map((role, i) => ({ role, term: b.term - i, day: 2, attempt: 1, digest: ID, table: ID,
      authority: ID, seats: Array.from({ length: 32 }, (_, j) => j), mask: "0xffffffff", holders: 32, weight: 32, signers: 32 })),
  };
}

test("Champion relay counts repeated seats once per position and rejects wrong masks, roles and stale candidates", () => {
  const make = (mask, sig = "ab") => {
    const d = championRequest("KEY_COMMITTEE_RESHARE", 3, {
      championId: ID, term: 0, revision: 1, rosterDay: 2, keyId: ID, commitmentsRoot: ID,
      source: ID, approval: "0x03" + "ab".repeat(910) + mask + sig.repeat(96),
    });
    const proof = committeeFixture(d);
    Object.assign(proof.roles[0], { mask: "0x" + mask, holders: 2, weight: 22, signers: 1,
      seats: [...Array(22).fill(0), ...Array(10).fill(1)] });
    return { ...d, committee: proof };
  };
  const d = make("01"), check = (req) => K.checkRequestTyped(req.typedData, req);
  assert.deepEqual(check(d), []);
  for (const invalid of [make("05"), make("0100"), make("01", "00"), { ...d, committee: null },
    { ...d, committee: { ...d.committee, candidate: Z } }]) assert.ok(check(invalid).length);
  const { seats } = d.committee.roles[0];
  for (const delta of [{ role: 2 }, { day: 3 }, { mask: "0x03", weight: 32, signers: 2 },
    { seats: seats.slice(1) }, { seats: [...seats, 1] }, { weight: 21, seats: [1, ...seats.slice(1)] },
    { seats: [2, ...seats.slice(1)] }, { weight: 32 }, { signers: 22 }, { table: Z }]) {
    const invalid = structuredClone(d);
    Object.assign(invalid.committee.roles[0], delta);
    assert.ok(check(invalid).length);
  }
});

function championRequest(name, version, body) {
  const spec = C.txTypeOf(name, version);
  const t = typedFor(1, B1, ID, { ruleVersion: 19 });
  t.domain.salt = C.MAINNET_NETWORK_ID;
  t.primaryType = spec.primary;
  t.types = TX_TYPES(spec.primary, spec.body);
  for (const [type, fields] of Object.entries(spec.structs || {})) {
    t.types[type] = fields.map(([name, type]) => ({ name, type }));
  }
  t.message.body = body;
  return { opName: name, opVersion: version, opType: spec.op, typedData: t,
    txId: C.eip712Digest(t), networkId: t.domain.salt };
}

test("Champion ballots and count steps use different schemas and accept only direct wallets", () => {
  const vote = championRequest("CHAMPION_VOTE", 1, { actDigest: ID, choice: 8 });
  const count = championRequest("CHAMPION_VOTE", 2, { actDigest: ID, cut: ID, prior: ID, index: "7" });
  for (const req of [vote, count]) {
    assert.deepEqual(K.checkRequestTyped(req.typedData, req), []);
    for (const change of [{ opVersion: 0 }, { opType: 0x1109 }, { opName: "CHAMPION_FINDING" }]) {
      assert.ok(K.checkRequestTyped(req.typedData, { ...req, ...change }).length);
    }
    const changed = structuredClone(req.typedData);
    for (const keyType of [2, 5, 6]) {
      changed.message.header.keyType = keyType;
      assert.ok(K.checkRequestTyped(changed, { ...req, firstSigners: [keyType], txId: C.eip712Digest(changed) }).length);
    }
  }
  assert.match(K.requestTitle(vote), /choice 8/);
  assert.match(K.requestTitle(count), /one step/);
  assert.ok(K.checkRequestTyped(count.typedData, { ...count, opVersion: 1 }).length);
  assert.equal(C.txTypeOf(0x1109, 1), null);
  assert.equal(C.txTypeOf(0x1103, 3), null);
  assert.equal(C.txTypeOf(0x1112, 4), null);
});

test("A relay keeps the entire approval, with one compact bitmap per draw", () => {
  for (const [term, max] of [[0, 1011], [1, 1111]]) {
    const make = (n) => championRequest("KEY_COMMITTEE_RESHARE", 3, {
      championId: ID, term, revision: 1, rosterDay: 2, keyId: ID, commitmentsRoot: ID,
      source: ID, approval: "0x03" + "ff".repeat(n - 1),
    });
    const d = make(max);
    d.committee = committeeFixture(d);
    assert.deepEqual(K.checkRequestTyped(d.typedData, d), []);
    const spec = C.txTypeOf(0x1112, 3);
    assert.match(C.championReview(d.typedData, spec, null, d.committee, d.txId).lines.join(" "), /22 of 32/);
    assert.notEqual(d.txId, make(max - 1).txId);
    const big = make(max + 1);
    assert.ok(K.checkRequestTyped(big.typedData, big).length);
  }
});

test("Review consent is explicit and limited to one test. Volunteering adds no request.", () => {
  const make = (fields) => championRequest("CHAMPION_FINDING", 1, {
    championId: ID, action: 1, source: 0, actDigest: Z, requestId: Z, sampleBps: 0, quantity: 0,
    maxCost: "0", expiresAt: "0", evidence: "0x0001", ...fields,
  });
  const join = make({});
  assert.deepEqual(K.checkRequestTyped(join.typedData, join), []);
  assert.match(K.requestTitle(join), /Volunteer/);
  const terms = { action: 3, source: 2, actDigest: ID, sampleBps: 10000, quantity: 1,
    maxCost: "9007199254740995", expiresAt: String(NOW + 1000),
    evidence: "0x" + "01".repeat(138) + "00".repeat(12) + "01".repeat(20) + "00".repeat(4) };
  const request = make(terms);
  assert.deepEqual(K.checkRequestTyped(request.typedData, request), []);
  const lines = C.championReview(request.typedData, C.txTypeOf(0x1114, 1)).lines.join(" ");
  assert.match(lines, /two independent reviewers/);
  assert.match(lines, /9007199254740995/);
  for (const change of [{ quantity: 2 }, { sampleBps: 0 }, { evidence: terms.evidence + "00" }, { action: 1 }]) {
    const bad = make({ ...terms, ...change });
    assert.ok(K.checkRequestTyped(bad.typedData, bad).length);
  }
});

test("Champion review reads rule version 19 and every later one", () => {
  const at = (ruleVersion) => {
    const req = championRequest("CHAMPION_FINDING", 1, {
      championId: ID, action: 3, source: 2, actDigest: ID, requestId: Z, sampleBps: 10000, quantity: 1,
      maxCost: "9007199254740995", expiresAt: String(NOW + 1000),
      evidence: "0x" + "01".repeat(138) + "00".repeat(12) + "01".repeat(20) + "00".repeat(4),
    });
    req.typedData.message.header.ruleVersion = ruleVersion;
    return C.championReview(req.typedData, C.txTypeOf(0x1114, 1));
  };
  for (const v of [19, 20, 21, 22]) assert.match(at(v).lines.join(" "), /two independent reviewers/, `rule version ${v}`);
  assert.equal(at(18), null);
});

test("Mandates bind the shared account and show exact limits without rounding", () => {
  const bytes = C.MAINNET_NETWORK_ID.slice(2) + ID.slice(2) + "01".repeat(108);
  const hire = "0x0101" + bytes + "01".repeat(72) + "02".repeat(32) + "01".repeat(48) + "7f".repeat(8);
  const make = (action) => championRequest("MANDATE_SET", 2, { action });
  const good = make(hire);
  assert.deepEqual(K.checkRequestTyped(good.typedData, good), []);
  const lines = C.championReview(good.typedData, C.txTypeOf(0x110d, 2)).lines.join(" ");
  assert.ok(lines.includes(BigInt("0x" + "01".repeat(16)).toString()));
  assert.match(lines, /UTC day/);
  assert.match(K.requestTitle(make("0x0102" + bytes)), /Dismiss/);
  for (const bad of [hire + "00", hire.slice(0, -2), hire.replace(ID.slice(2), Z.slice(2))]) {
    const req = make(bad);
    assert.ok(K.checkRequestTyped(req.typedData, req).length);
  }
});

test("Champion opening requires exact count funding, choices, a zero-padded vote and no session authority", () => {
  const spec = C.txTypeOf(0x1103, 4);
  const fill = (pairs) => Object.fromEntries(pairs.map(([k, t]) =>
    [k, t === "bool" ? false : t === "bytes32" ? ID : t === "bytes" ? "0x" + "01".repeat(64) : 1]));
  const { header } = typedFor(1, B1).message;
  const row = { ...fill(spec.structs.ChampionActVerdict), champion: "0x" + "a3".repeat(32), expires: 91, recipient: C.addressWord(OUT), runner: C.addressWord(B1),
    auditor: Z, auditorSig: "0x" + "00".repeat(64), auditorKey: 0, mandate: 0, amount: "9007199254741001" };
  const body = { ...fill(spec.body), phase: 1, mode: 1, vote: Z, winner: Z, cut: Z, quorumBps: 500,
    opens: 40, closes: 60, deadline: 70, expires: 80, aggregate: "0x" + "04".repeat(96),
    bitmap: "0xffffffff" + "00".repeat(12), serviceVerdicts: [row], terms: {
      asset: ID, maxFee: header.maxFee, maxWork: header.maxWork, tipPerRu: 0, maxBytes: 4096, expiresAt: header.expiresAt,
    } };
  const funding = { plan: ID, prepaid: "234000000000000001", liquidity: "345000000000000002" };
  const req = championRequest("CHAMPION_ACT", 4, body);
  req.committee = committeeFixture(req);
  assert.deepEqual(K.checkRequestTyped(req.typedData, { ...req, championFunding: funding }), []);
  const lines = C.championReview(req.typedData, spec, funding, req.committee, req.txId).lines.join(" ");
  for (const word of [funding.prepaid, funding.liquidity, row.recipient, row.amount, "22 of 32"]) assert.ok(lines.includes(word));
  for (const q of [null, { ...funding, plan: Z }, { ...funding, prepaid: "0" }]) {
    assert.equal(C.championReview(req.typedData, spec, q, req.committee, req.txId), null);
  }
  for (const change of [{ phase: 2 }, { serviceVerdicts: [{ ...row, auditor: ID }] }, { bitmap: "0x" + "ff".repeat(16) }, { serviceVerdicts: [...Array(9)].map(() => row) }]) {
    const t = championRequest("CHAMPION_ACT", 4, { ...body, ...change });
    assert.equal(C.championReview(t.typedData, spec, funding, committeeFixture(t), t.txId), null);
  }
});

test("The wallet rebuilds the Champion ballot from the supplied unsigned bytes before approval", async () => {
  const { checkDescribed } = await import("../assets/wallet-api.js");
  const d = championRequest("CHAMPION_VOTE", 1, { actDigest: ID, choice: 8 });
  const hd = d.typedData.message.header;
  const unsigned = unsignedOf(hd).replace(NET.slice(2), C.MAINNET_NETWORK_ID.slice(2)).slice(0, -240)
    + "000300" + hex(hd.maxFee, 16) + hex(hd.maxWork, 8) + hex(0, 16) + "11130001" + ID.slice(2) + "08";
  const ctx = { chain: { ...CHAIN, network_id: C.MAINNET_NETWORK_ID, rule_version: 19 }, now: NOW, clock: NOW };
  const approved = checkDescribed({ ...d, unsigned }, ctx);
  assert.equal(approved.txId, d.txId);
  for (const changed of [unsigned + "00", unsigned.slice(0, -2) + "07", unsigned.replace("11130001", "11090001")]) {
    assert.throws(() => checkDescribed({ ...d, unsigned: changed }, ctx));
  }
});
