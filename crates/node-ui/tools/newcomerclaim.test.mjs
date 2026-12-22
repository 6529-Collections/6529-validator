// The newcomer's sign-up from rule version 11 (P61 "Held transfers from
// addresses"): money of 1 $fake6529 or more sent to a wallet that has never
// signed waits until the wallet takes it in, so the passkey sign-up takes it
// in with the same one approval as the wallet's rules and its identity. And
// the recovery code on the sign-up's screens: one sentence on every screen
// that asks for it, a box the page never fills in, and nothing of the code
// kept, stored, logged or sent.
//
//   node --test crates/node-ui/tools/newcomerclaim.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { installDom, all, textOf } from "./dom.mjs";
import { honestDraft, CHAIN, NOW } from "./walletdraft.mjs";

const { store, tab } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";

const C = await import("../assets/chain.js");
const K = await import("../assets/passkey.js");
const API = await import("../assets/wallet-api.js");
const Wd = await import("../assets/wallet-words.js");
const WL = await import("../assets/wallet.js");

const draftOf = (req, o) => honestDraft(req, o, C.eip712Digest);
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
Date.now = () => NOW;

// ---------------------------------------------------------------- the node
// POST /draft answers `answer(req)`; every request is kept, with its body.
function node(answer = (req) => draftOf(req)) {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body, o.body || null]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) return reply(200, { data: answer(body) });
    if (path === API.SUBMIT) return reply(200, { data: { txId: "0x" + "00".repeat(32) } });
    return reply(404, {});
  };
  return sent;
}

// ---------------------------------------------------------------- the sign-up's code screens
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 11 * i + 5);
const CODE_TEXT = K.recoveryCode(RAW);
const PK6 = { keyAddress: "0x" + "a7".repeat(20), rpId: "localhost", userName: "6529 wallet, made 3 Dec 2026", credentialId: "0909", q: [1n, 2n] };
const A = { rerender() {}, go() {}, flash() {} };
function signupAt(step) {
  const S = { path: "/wallet/new", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  S.wl.flow.su = { step, handle: "", raw: Uint8Array.from(RAW), pk: PK6, watching: true };
  return S;
}
const box = (v) => all(v.main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code");
const press = (v, label) => { const b = all(v.main, "button").find((x) => textOf(x).trim() === label); assert.ok(b, `a ${label} button`); b.click(); };
// Every way the code could be written: grouped or not, any case, its raw
// bytes in hex, and the key it makes (decimal and hex).
const D = K.recoveryKey(RAW);
const LEAKS = [CODE_TEXT, K.recoveryShown(CODE_TEXT), CODE_TEXT.toLowerCase(), K.recoveryShown(CODE_TEXT).toLowerCase(),
  Array.from(RAW, (x) => x.toString(16).padStart(2, "0")).join(""), D.toString(), D.toString(16), D.toString(16).padStart(64, "0")];
const leaks = (s) => LEAKS.filter((x) => String(s).toLowerCase().includes(x.toLowerCase()));

test("the never-asks sentence, word for word, on both of the sign-up's code screens", () => {
  assert.equal(Wd.NEVER_ASKS, "6529 never asks for your recovery code in a message, an email or another website.");
  for (const step of [4, 5]) {
    const t = textOf(WL.walletPage(signupAt(step), A).main);
    assert.ok(t.includes(Wd.NEVER_ASKS), `step ${step}`);
  }
});

test("the type-back box is never filled in by the page, and every try clears it", () => {
  const S = signupAt(5);
  let v = WL.walletPage(S, A);
  let inp = box(v);
  assert.equal(inp.getAttribute("value"), null, "no value drawn");
  assert.ok(!inp.value, "empty");
  // a wrong try: refused, the box empty, the page keeps nothing of it
  const wrong = K.recoveryShown(K.recoveryCode(Uint8Array.from({ length: 16 }, () => 9)));
  inp.value = wrong;
  press(v, "Next");
  assert.equal(inp.value, "", "cleared after a wrong try");
  assert.equal(S.wl.flow.su.typedBad, true);
  assert.equal(S.wl.flow.su.step, 5);
  v = WL.walletPage(S, A);
  inp = box(v);
  assert.equal(inp.getAttribute("value"), null, "not filled in again after a wrong try");
  assert.ok(!inp.value);
  assert.match(textOf(v.main), /That doesn't match\. Check each group against your paper\./);
  assert.ok(!JSON.stringify(S.wl.flow.su, (k, x) => (x instanceof Uint8Array ? "bytes" : typeof x === "bigint" ? x.toString() : x)).includes(wrong.replace(/ /g, "")), "the wrong try isn't kept");
  // Back to the code and forward again: still empty
  press(v, "Back to the code");
  assert.equal(S.wl.flow.su.step, 4);
});

test("a right try leaves only the code's signer: no text, no bytes, nothing stored or logged, the box cleared", async () => {
  const sent = node();
  const said = [];
  const keep = { log: console.log, warn: console.warn, error: console.error, info: console.info, debug: console.debug };
  for (const k of Object.keys(keep)) console[k] = (...a) => { said.push(a.map(String).join(" ")); };
  try {
    store.clear(); tab.clear();
    const S = signupAt(5);
    const v = WL.walletPage(S, A);
    const inp = box(v);
    inp.value = K.recoveryShown(CODE_TEXT).toLowerCase();
    press(v, "Next");
    assert.equal(inp.value, "", "cleared after a right try");
    const F = S.wl.flow.su;
    assert.equal(F.step, 6);
    assert.equal(F.code.keyType, 5);
    assert.equal(F.code.keyAddress, API.codeSigner(RAW).keyAddress, "the code's signer");
    assert.ok(!("typed" in F) && !("typedRaw" in F), "no copy of what was typed");
    await settle();
    // the page's own state, its storage and its logs hold nothing of the code
    const state = JSON.stringify(F, (k, x) => (k === "raw" ? undefined : x instanceof Uint8Array ? Array.from(x) : typeof x === "bigint" ? x.toString() : x));
    assert.deepEqual(leaks(state), [], "the sign-up's state");
    const kept = (st) => Array.from({ length: st.length }, (_, i) => [st.key(i), st.getItem(st.key(i))]);
    for (const [k, x] of [...kept(store), ...kept(tab)]) assert.deepEqual(leaks(x), [], `storage ${k}`);
    assert.deepEqual(said.flatMap(leaks), [], "the console");
    for (const [path, , raw] of sent) assert.deepEqual(leaks(raw || ""), [], `the body sent to ${path}`);
  } finally {
    Object.assign(console, keep);
  }
});

// ---------------------------------------------------------------- the read of money waiting for a wallet
const P256 = await import("../assets/p256.js");
const ONE = 10n ** 18n;
const idOf = (n) => "0x" + n.toString(16).padStart(2, "0").repeat(32);
// The held read as chain-api api_mode/held.rs documents it, for `address`.
const heldRead = (address, items, o = {}) => ({
  address, usedChain: false, holdsNow: true,
  waitingForYou: items.map(([n, amount, expiresAt]) => ({ pendingId: idOf(n), sender: "0x" + "5e".repeat(20), amount: String(amount), expiresAt: String(expiresAt), sentAt: String(NOW - 60_000), txId: idOf(n + 100) })),
  yourWaitingSends: [], counts: { asSender: 0, asRecipient: items.length, limit: 64, recipientLimit: 64 }, complete: true,
  minPendingAmount: String(ONE), pendingExpiryMs: "2592000000", claimMaxItems: 16, ...o,
});

test("the read: only well-formed money waiting for this address, soonest to go back first; one claim takes at most 16, its IDs ascending", () => {
  const W = "0x" + "a7".repeat(20);
  const r = API.waitingOf(heldRead(W, [[3, 2n * ONE, NOW + 9e8], [1, 3n * ONE, NOW + 5e8], [2, 0n, NOW + 1e8], [1, 3n * ONE, NOW + 5e8]]), W);
  assert.deepEqual(r.items.map((x) => x.pendingId), [idOf(1), idOf(3)], "a zero and a repeat left out, soonest first");
  assert.equal(r.minWaiting, ONE.toString());
  assert.equal(r.days, 30);
  assert.equal(API.waitingOf(heldRead("0x" + "b1".repeat(20), [[1, ONE, NOW + 1]]), W), null, "another address's answer");
  for (const bad of [{ pendingId: "0x12" }, { amount: "-1" }, { amount: "1.5" }, { expiresAt: "soon" }]) {
    const d = heldRead(W, [[1, ONE, NOW + 1]]);
    Object.assign(d.waitingForYou[0], bad);
    assert.equal(API.waitingOf(d, W), null, JSON.stringify(bad));
  }
  assert.equal(API.waitingOf({ address: W }, W), null, "no list");
  const many = API.waitingOf(heldRead(W, Array.from({ length: 20 }, (_, i) => [40 - i, ONE, NOW + 1000 * (i + 1)])), W);
  const pick = API.claimPick(many.items);
  assert.equal(pick.ids.length, API.CLAIM_MOST);
  assert.deepEqual(pick.ids, [...pick.ids].sort(), "ascending, as the chain keeps a set");
  assert.deepEqual(new Set(pick.ids), new Set(many.items.slice(0, 16).map((x) => x.pendingId)), "the 16 soonest to go back");
  assert.equal(pick.total, (16n * ONE).toString());
  assert.equal(pick.soonest, NOW + 1000);
  assert.deepEqual(API.claimPick(many.items, many.items.slice(0, 19).map((x) => x.pendingId)).ids, [many.items[19].pendingId], "what a sent claim takes is left out");
  assert.deepEqual(API.claimBody([idOf(9).toUpperCase().replace("0X", "0x"), idOf(2), idOf(2)]), { pendingIds: [idOf(2), idOf(9)] });
});

test("the claim is the chain's PENDING_CLAIM, on the everyday line, with rule version 11's figures", () => {
  assert.equal(API.OP.PENDING_CLAIM, C.TX_TYPES.PENDING_CLAIM.op);
  assert.deepEqual(C.txTypeOf(API.OP.PENDING_CLAIM, 1).body, [["pendingIds", "bytes32[]"]]);
  assert.deepEqual(API.LANES[API.OP.PENDING_CLAIM], [API.LANE.EVERYDAY]);
  assert.equal(API.CLAIM_MOST, 16);
  assert.equal(API.MIN_WAITING, ONE);
  assert.equal(API.WAITING_DAYS, 30);
  assert.equal(API.WAITING, "/api/v1/chain/id/held");
});

// Where the line carries held transfers (chain-tx held_transfers.rs and
// chain-api held.rs), the page's figures are theirs.
const HELD_RS = new URL("../../chain-tx/src/held_transfers.rs", import.meta.url), HELD_API = new URL("../../chain-api/src/api_mode/held.rs", import.meta.url);
test("rule version 11's figures are held_transfers.rs's and held.rs's", { skip: !existsSync(HELD_RS) && "no held transfers on this line yet" }, () => {
  const src = readFileSync(HELD_RS, "utf8");
  const entry = /pub const ENTRY: \[\(u16, u128\); 4\] =\s*\[([^\]]*)\]/.exec(src);
  assert.ok(entry, "ENTRY");
  const v = (k) => BigInt(new RegExp(`\\(${k}, ([0-9_]+)\\)`).exec(entry[1])[1].replace(/_/g, ""));
  assert.equal(v("0x0612"), API.MIN_WAITING, "minPendingAmount");
  assert.equal(v("0x060C"), BigInt(API.WAITING_DAYS) * 86_400_000n, "pendingExpiryMs");
  if (existsSync(HELD_API)) assert.match(readFileSync(HELD_API, "utf8"), new RegExp(`pub const CLAIM_MAX_ITEMS: u32 = ${API.CLAIM_MOST};`));
});

// ---------------------------------------------------------------- the sign-up, end to end
// A software authenticator that signs as a browser does (walletdraft311.test.mjs's).
function authenticator(d) {
  const q = P256.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P256.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  const out = { calls, cancel: false };
  out.get = async (o) => {
    calls.push(o);
    if (out.cancel) throw Object.assign(new Error("The operation either timed out or was not allowed."), { name: "NotAllowedError" });
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [K.UP | K.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  const kd = K.keyDesc6(q, 1, "localhost");
  out.kept = { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd), rpId: "localhost", label: "This computer" };
  return out;
}
// What chain-api's POST /v1/draft refuses of a request's keys
// (api_mode/draft.rs build_draft_with): a `newSigners` key, even an empty
// list, on anything but POLICY_SET or RECOVERY_START at opVersion 2.
const NEW_SIGNERS_REFUSED = "newSigners: only on a POLICY_SET or RECOVERY_START at opVersion 2";
const takesNewSigners = (req) => [API.OP.POLICY_SET, API.OP.RECOVERY_START].includes(Number(req.opType)) && Number(req.opVersion) === 2;
const draftRefusal = (req) => ("newSigners" in req && !takesNewSigners(req) ? NEW_SIGNERS_REFUSED : null);
// The node of a fresh wallet: its spendable, what waits for it, each
// transaction's place (`status(id)`), and `answer` for drafts, which it
// refuses as draft.rs refuses them; a submit refused where `refuse(req)`
// says so.
function wallet(o = {}) {
  const sent = [];
  const st = { spendable: "0", waiting: [], status: () => ({ status: "in_block" }), answer: (req) => draftOf(req), refuse: () => null, ...o };
  globalThis.fetch = async (path, x = {}) => {
    const body = x.body ? JSON.parse(x.body) : null;
    sent.push([path, body, x.body || null]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) {
      const why = draftRefusal(body);
      return why ? reply(400, { error: { message: why } }) : reply(200, { data: st.answer(body) });
    }
    if (path === API.SUBMIT) {
      const why = st.refuse(body);
      return why ? reply(400, { error: { message: why } }) : reply(200, { data: { txId: "0x" + "00".repeat(32) } });
    }
    let m;
    if ((m = /^\/api\/v1\/chain\/account\/(0x[0-9a-f]{40})$/.exec(path))) return reply(200, { address: m[1], spendable: st.spendable });
    if ((m = /^\/api\/v1\/chain\/id\/held\/(0x[0-9a-f]{40})\?at=head$/.exec(path))) return st.waiting === null ? reply(404, {}) : reply(200, { data: heldRead(m[1], st.waiting) });
    if ((m = /^\/api\/v1\/chain\/id\/tx\/(0x[0-9a-f]{64})$/.exec(path))) { const s = st.status(m[1]); return s ? reply(200, { data: { txId: m[1], ...s } }) : reply(404, {}); }
    // what the chain holds of the wallet: its rules (`chainRules`), its identity (`chainIdentity`)
    if (/^\/api\/v1\/chain\/id\/wallets\/0x[0-9a-f]{40}\?at=head$/.test(path)) return st.chainRules ? reply(200, { data: { policy: st.chainRules, lock: null, pending: null } }) : reply(404, { error: { code: "no_rules" } });
    if (/^\/api\/v1\/chain\/id\/identities\/by-wallet\/0x[0-9a-f]{40}\?at=head$/.test(path)) return st.chainIdentity ? reply(200, { data: { principalId: st.chainIdentity } }) : reply(404, {});
    return reply(404, {});
  };
  return { sent, st };
}
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
const NAV = (au) => Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: au.get } }, configurable: true });
// A sign-up on its type-back screen for passkey `au`, its first look made.
async function newcomer(au) {
  NAV(au);
  store.clear();
  const S = { path: "/wallet/new", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  S.wl.flow.su = { step: 5, handle: "", raw: Uint8Array.from(RAW), pk: { ...API.passkeyOf(au.kept), keyAddress: au.kept.keyAddress, userName: "6529 wallet, made 3 Dec 2026" }, watching: true };
  await WL.signupLook(S, A);
  return S;
}
const typeCode = async (S) => { const v = WL.walletPage(S, A); box(v).value = K.recoveryShown(CODE_TEXT); press(v, "Next"); await settle(); };
const ops = (sent, path) => sent.filter(([p]) => p === path).map(([, b]) => b);
const REFUSED = /^What your validator prepared isn't what you asked for: .+\. Nothing was signed\.$/;
const words = (S) => textOf(WL.walletPage(S, A).main);
const approveOf = (S) => all(WL.walletPage(S, A).main, "button").find((x) => textOf(x).trim() === "Approve");

test("a newcomer with nothing spendable and money waiting: one approval takes it in, then sets the rules and makes the identity", async () => {
  const au = authenticator(9091n);
  const W = au.kept.keyAddress.toLowerCase();
  const { sent, st } = wallet({ waiting: [[1, 3n * ONE / 2n, NOW + 30 * 86_400_000]] });
  const S = await newcomer(au);
  await typeCode(S);
  const F = S.wl.flow.su;
  // three drafts: the claim at the node's next number, then the rules and the identity after it
  const drafts = ops(sent, API.DRAFT);
  assert.deepEqual(drafts.map((r) => r.opType), [API.OP.PENDING_CLAIM, API.OP.POLICY_SET, API.OP.IDENTITY_CREATE]);
  assert.deepEqual(drafts[0].body, { pendingIds: [idOf(1)] }, "the page's own body: only the ID came from the read");
  assert.equal(drafts[0].nonce, undefined, "the claim takes the next number");
  assert.deepEqual([drafts[1].nonce, drafts[2].nonce], ["8", "9"], "the rules and the identity after it");
  assert.deepEqual(drafts.map((r) => [r.keyType, r.signer, r.nonceLane, r.proofBytes]), drafts.map(() => [6, W, 0, API.proofBytesOf({ keyType: 6, rpId: "localhost" }, 3)]), "one passkey batch of three");
  assert.deepEqual(drafts[0].cosigners, [], "the code doesn't sign the claim");
  assert.ok(!("newSigners" in drafts[0]) && !("newSigners" in drafts[2]), "no newSigners key where the draft refuses one");
  assert.equal(F.drafts.length, 3);
  // the words: what waits, the fee from it, three steps; Approve open
  const t = words(S);
  assert.ok(t.includes("1.50 $fake6529 sent to you is waiting for this wallet. Approve takes it in, and this wallet's first fees come out of it."), t);
  assert.match(t, /Fees at most [0-9.]+ \$fake6529 in all, paid from the money sent to you\./);
  assert.ok(t.includes("these three steps: taking in the money sent to you, your wallet's rules and your identity"));
  assert.doesNotMatch(t, /Approve opens once it arrives/);
  assert.equal(approveOf(S).getAttribute("disabled"), null, "Approve is open");
  // approve: one prompt over the three IDs; the claim first, the rest once it's in a block
  const want = F.drafts.map((d) => d.txId);
  const shown = F.raw;
  st.spendable = (3n * ONE / 2n - ONE / 100n).toString();
  press(WL.walletPage(S, A), "Approve");
  await settle();
  assert.equal(au.calls.length, 1, "one prompt");
  assert.deepEqual(Array.from(new Uint8Array(au.calls[0].publicKey.challenge)), Array.from(P256.batchChallenge(K.sortIds(want))), "over exactly the three IDs the page computed");
  const order = sent.filter(([p]) => p === API.SUBMIT || p.startsWith(`${API.ID_API}/tx/`) || p.startsWith("/api/v1/chain/account/")).slice(-5).map(([p]) => (p === API.SUBMIT ? "submit" : p.includes("/account/") ? "spendable" : "status"));
  assert.deepEqual(order, ["submit", "status", "spendable", "submit", "submit"], "the claim, its block, what came in, then the rules and the identity");
  assert.ok(shown.every((x) => x === 0), "the code the sign-up showed is dropped");
  const subs = ops(sent, API.SUBMIT);
  assert.deepEqual(subs[0].signatures.map((x) => [x.role, x.keyType]), [[0, 6]], "the claim: the passkey alone");
  assert.deepEqual(subs[1].signatures.map((x) => [x.role, x.keyType]), [[0, 6], [6, 5]], "the rules: the passkey, the code as new signer");
  assert.deepEqual(subs[2].signatures.map((x) => [x.role, x.keyType]), [[0, 6], [2, 5]], "the identity: the passkey, the code as co-signer");
  for (const [i, s] of [[1, subs[1].signatures[1]], [2, subs[2].signatures[1]]]) assert.equal(K.verify5(P256.fromHex(want[i]), P256.fromHex(s.sig), P256.fromHex(s.proof)), API.codeSigner(RAW).keyAddress);
  assert.equal(S.wl.flow.su, null, "the sign-up is over");
  const mem = API.walletOf(S.wl.mem, W);
  assert.deepEqual(mem.activity.map((a) => a.kind), ["identity", "rules", "taken"]);
  assert.equal(Wd.recordWords(mem.activity[2]), "Took in 1.50 $fake6529 sent to you.");
  // nothing of the code in any request
  for (const [path, , raw] of sent) assert.deepEqual(leaks(raw || ""), [], `the body sent to ${path}`);
});

test("no money waiting: the sign-up is today's two transactions, a batch of two", async () => {
  const au = authenticator(9092n);
  const { sent } = wallet({ spendable: (5n * ONE / 100n).toString(), waiting: [] });
  const S = await newcomer(au);
  await typeCode(S);
  const drafts = ops(sent, API.DRAFT);
  assert.deepEqual(drafts.map((r) => r.opType), [API.OP.POLICY_SET, API.OP.IDENTITY_CREATE]);
  assert.equal(drafts[0].nonce, undefined);
  assert.equal(drafts[1].nonce, "8");
  assert.ok(drafts.every((r) => r.proofBytes === API.proofBytesOf({ keyType: 6, rpId: "localhost" }, 2)));
  assert.ok(words(S).includes("these two steps: your wallet's rules and your identity"));
  press(WL.walletPage(S, A), "Approve");
  await settle();
  assert.equal(au.calls.length, 1);
  assert.equal(ops(sent, API.SUBMIT).length, 2);
  assert.equal(sent.filter(([p]) => p.startsWith(`${API.ID_API}/tx/`)).length, 0, "no wait");
  // a node with no held read (404): the same
  const b = wallet({ spendable: (5n * ONE / 100n).toString(), waiting: null });
  const S2 = await newcomer(authenticator(9093n));
  await typeCode(S2);
  assert.deepEqual(ops(b.sent, API.DRAFT).map((r) => r.opType), [API.OP.POLICY_SET, API.OP.IDENTITY_CREATE]);
});

test("money that arrives after the drafts: drafted again with the claim; nothing waits and nothing arrived: Approve stays shut", async () => {
  const au = authenticator(9094n);
  const { sent, st } = wallet({ waiting: [] });
  const S = await newcomer(au);
  await typeCode(S);
  assert.equal(ops(sent, API.DRAFT).length, 2);
  assert.notEqual(approveOf(S).getAttribute("disabled"), null, "shut: nothing to pay with");
  assert.match(words(S), /Approve opens once it arrives\./);
  st.waiting = [[4, 2n * ONE, NOW + 86_400_000]];
  await WL.signupLook(S, A);
  await settle();
  assert.deepEqual(ops(sent, API.DRAFT).slice(2).map((r) => r.opType), [API.OP.PENDING_CLAIM, API.OP.POLICY_SET, API.OP.IDENTITY_CREATE], "drafted again");
  assert.equal(S.wl.flow.su.drafts.length, 3);
  assert.equal(approveOf(S).getAttribute("disabled"), null, "open");
  // the same money read again: not drafted again
  await WL.signupLook(S, A);
  await settle();
  assert.equal(ops(sent, API.DRAFT).length, 5);
});

// A node that answers the claim's request with something else.
const claimLies = {
  "other IDs": (req) => draftOf(req, { change: (t) => { t.message.body.pendingIds = [idOf(7)]; } }),
  "an extra ID": (req) => draftOf(req, { change: (t) => { t.message.body.pendingIds = [...t.message.body.pendingIds, idOf(8)]; } }),
  "a payment in its place": (req) => ({ ...draftOf(API.draftRequest({ op: API.OP.BALANCE_TRANSFER, wallet: req.signer, signer: { keyType: 6, keyAddress: req.signer, rpId: "localhost" }, body: { assetId: "0x" + "0".repeat(64), amount: ONE.toString(), recipientKind: 2, recipient: "0x" + "0".repeat(24) + "ee".repeat(20), memo: "0x" + "0".repeat(64) } })), opType: req.opType, opVersion: req.opVersion }),
  "another line": (req) => draftOf(req, { change: (t) => { t.message.header.nonceLane = 3; } }),
  "a sponsor": (req) => draftOf(req, { change: (t) => { t.message.header.feeMode = 1; t.message.header.sponsorRef = "0x" + "5b".repeat(32); } }),
  "a stray field": (req) => draftOf(req, { change: (t) => { t.message.body.recipient = "0x" + "ee".repeat(20); } }),
  "another signer": (req) => draftOf({ ...req, signer: "0x" + "ee".repeat(20) }),
};
for (const [name, lie] of Object.entries(claimLies)) {
  test(`the claim's draft with ${name} is refused before the passkey or the code signs anything`, async () => {
    const au = authenticator(9095n);
    const { sent } = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]], answer: (req) => (req.opType === API.OP.PENDING_CLAIM ? lie(req) : draftOf(req)) });
    const S = await newcomer(au);
    await typeCode(S);
    assert.equal(S.wl.flow.su.drafts, null, "no drafts kept");
    assert.match(S.wl.msg[1], REFUSED);
    press(WL.walletPage(S, A), "Approve");
    await settle();
    assert.equal(au.calls.length, 0, "the passkey was never asked");
    assert.equal(ops(sent, API.SUBMIT).length, 0, "nothing was sent");
  });
}

test("whole or nothing: a refused third draft, a cancelled prompt and a short signature list send nothing", async () => {
  // the identity's draft lies: nothing is kept, nothing is signed
  let au = authenticator(9096n);
  let n = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]], answer: (req) => (req.opType === API.OP.IDENTITY_CREATE ? draftOf(req, { change: (t) => { t.message.header.tipPerRU = "1"; } }) : draftOf(req)) });
  let S = await newcomer(au);
  await typeCode(S);
  assert.equal(S.wl.flow.su.drafts, null);
  press(WL.walletPage(S, A), "Approve");
  await settle();
  assert.equal(au.calls.length, 0);
  assert.equal(ops(n.sent, API.SUBMIT).length, 0);
  // the prompt cancelled: the code never signs, nothing is sent
  au = authenticator(9097n);
  n = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]] });
  S = await newcomer(au);
  await typeCode(S);
  let codeSigned = 0;
  const signer = S.wl.flow.su.code.code, sign = signer.sign.bind(signer);
  signer.sign = (id) => { codeSigned++; return sign(id); };
  au.cancel = true;
  press(WL.walletPage(S, A), "Approve");
  await settle();
  assert.equal(au.calls.length, 1);
  assert.equal(codeSigned, 0, "the code signed nothing");
  assert.equal(ops(n.sent, API.SUBMIT).length, 0, "nothing was sent");
  assert.equal(S.wl.msg[1], "Not approved. Nothing was sent and nothing was charged.");
  // a signature list short of an entry is never whole
  const pls = [{ signer: {} }, { signer: {}, newSigners: [{}] }, { signer: {}, cosigners: [{}] }];
  const e = { sig: "0x01" };
  assert.equal(API.signedWhole(pls, [[e], [e, e], [e, e]]), true);
  assert.equal(API.signedWhole(pls, [[e], [e], [e, e]]), false);
  assert.equal(API.signedWhole(pls, [[e], [e, e]]), false);
  assert.equal(API.signedWhole(pls, [[e], [e, { sig: "" }], [e, e]]), false);
  assert.match(readFileSync(new URL("../assets/wallet.js", import.meta.url), "utf8").replace(/\r\n/g, "\n"), /if \(!API\.signedWhole\(pls, sigs\)\) return signupAgain\(S, A, F, W\.SIGNUP\.notWhole\);\n  let out;/, "checked before the first submit");
});

test("the claim not in a block: nothing else is sent, and the code is asked for again", async () => {
  for (const status of [() => ({ status: "failed", result: { code: "0x2903", name: "NOT_PENDING_RECIPIENT" } }), () => null]) {
    const au = authenticator(9098n);
    const { sent } = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]], status });
    const S = await newcomer(au);
    await typeCode(S);
    press(WL.walletPage(S, A), "Approve");
    await settle();
    await new Promise((r) => setTimeout(r, 3200));
    await settle();
    assert.equal(ops(sent, API.SUBMIT).length, 1, "the claim alone");
    assert.equal(S.wl.flow.su.step, 5);
    assert.equal(S.wl.flow.su.code, null, "the code's key forgotten");
    assert.equal(S.wl.msg[1], Wd.SIGNUP.takeFailed);
  }
});

test("the claim in, the rules refused: back to the code with the money in; the next try doesn't take the same money again", async () => {
  const au = authenticator(9099n);
  let subs = 0;
  // a refusal other than the fee's (0x0305, which keeps the signed rules for
  // when enough arrives: signupfee.test.mjs)
  const { sent, st } = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]], refuse: () => (++subs === 2 ? "0x0201 BAD_SIGNATURE" : null) });
  const S = await newcomer(au);
  await typeCode(S);
  st.spendable = (19n * ONE / 10n).toString();
  press(WL.walletPage(S, A), "Approve");
  await settle();
  assert.equal(ops(sent, API.SUBMIT).length, 2, "the claim and the refused rules");
  const F = S.wl.flow.su;
  assert.equal(F.step, 5);
  assert.deepEqual(F.taken, [idOf(1)]);
  assert.equal(S.wl.msg[1], "The money sent to you is in this wallet, but setting up its rules and identity didn't finish. Type your recovery code again to finish.");
  // the read still lists it for a moment; the money is spendable now
  await WL.signupLook(S, A);
  await typeCode(S);
  assert.deepEqual(ops(sent, API.DRAFT).slice(3).map((r) => r.opType), [API.OP.POLICY_SET, API.OP.IDENTITY_CREATE], "no second claim");
});

test("the node said more waited than came in: the rules and the identity aren't sent, the money is in, the code is asked again", async () => {
  const au = authenticator(9100n);
  // it said 2 waited; what came in is less than the two fee limits
  const { sent, st } = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]] });
  const S = await newcomer(au);
  await typeCode(S);
  st.spendable = "1000";
  press(WL.walletPage(S, A), "Approve");
  await settle();
  assert.equal(ops(sent, API.SUBMIT).length, 1, "the claim alone");
  assert.equal(S.wl.flow.su.step, 5);
  assert.equal(S.wl.flow.su.code, null);
  assert.equal(S.wl.msg[1], Wd.SIGNUP.halfDone);
});

test("a refused draft on the approval screen has a next step: Try again drafts again with the code still in hand", async () => {
  const au = authenticator(9103n);
  let lie = true;
  const { sent } = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]], answer: (req) => (lie && req.opType === API.OP.PENDING_CLAIM ? draftOf(req, { change: (t) => { t.message.body.pendingIds = [idOf(7)]; } }) : draftOf(req)) });
  const S = await newcomer(au);
  await typeCode(S);
  assert.equal(S.wl.flow.su.drafts, null);
  assert.match(S.wl.msg[1], REFUSED);
  lie = false;
  press(WL.walletPage(S, A), "Try again");
  await settle();
  assert.equal(S.wl.flow.su.drafts.length, 3, "drafted again");
  assert.equal(S.wl.msg, null);
  assert.ok(!all(WL.walletPage(S, A).main, "button").some((x) => textOf(x).trim() === "Try again"), "gone once drafted");
  assert.equal(ops(sent, API.DRAFT).filter((r) => r.opType === API.OP.PENDING_CLAIM).length, 2);
});

test("the sign-up looks every 3 seconds for a minute, then every 15", () => {
  assert.match(readFileSync(new URL("../assets/wallet.js", import.meta.url), "utf8"), /const every = \(\) => \(now\(\) - from < 60_000 \? 3000 : 15_000\);/);
});

// ---------------------------------------------------------------- the sign-up's records: sent, then in a block
// The home page of the wallet a sign-up just made, its records `activity`,
// the node reading the wallet as a node does one with no rules: 404
// `no_rules` (getJson's error for it), or `read` (an answer with `data`,
// or another error), through walletReads. Then the
// node's answers to the records' /tx reads (`look`: `status(txId)`, an
// answer, or null for neither a block nor the pool) fed through walletReads.
const NO_RULES = { status: 404, code: "no_rules" };
function signedUp(au, activity, read = NO_RULES) {
  const S = homeOf(au, []);
  const a = au.kept.keyAddress.toLowerCase();
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...API.walletOf(S.wl.mem, a), activity });
  // the page's read of the wallet is the node's answer below, not a stub
  const { known, policy, ...rest } = S.wl.reads[a];
  S.wl.reads[a] = rest;
  WL.walletReads(S, (key, path, ttl, ok, bad) => { if (path === `${API.WALLETS}/${a}?at=head`) (read.data ? ok : bad)(read); });
  return S;
}
const look = (S, status) => WL.walletReads(S, (key, path, ttl, ok, bad) => {
  const m = /\/tx\/(0x[0-9a-f]{64})$/.exec(path);
  if (!m) return;
  const s = status(m[1]);
  if (s) ok({ data: { txId: m[1], ...s } }); else bad({ status: 404 });
});
const RULES_TX = idOf(0xaa), ID_TX = idOf(0xab), CLAIM_TX = idOf(0xac);
const DONE = /Wallet protected|Your wallet is ready/;

test("the sign-up's rules and identity are sent, and said to be done only once a block has each", async () => {
  // the records a sign-up writes: the claim in a block, the rules and the identity sent
  const au = authenticator(9105n);
  NAV(au);
  const { sent } = wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]] });
  const S0 = await newcomer(au);
  await typeCode(S0);
  wallet({ waiting: [[1, 2n * ONE, NOW + 86_400_000]], spendable: (19n * ONE / 10n).toString() });
  press(WL.walletPage(S0, A), "Approve");
  await settle();
  const rec = API.walletOf(S0.wl.mem, au.kept.keyAddress).activity;
  assert.deepEqual(rec.map((x) => [x.kind, x.state]), [["identity", "sent"], ["rules", "sent"], ["taken", "in"]]);
  void sent;
  // while sent: "Sent. Confirming…" for each, and no done words
  const S = signedUp(au, rec);
  look(S, () => ({ status: "pending" }));
  let t = words(S);
  assert.ok(t.includes("Sent. Confirming your wallet's rules with the 6529 network…"), t);
  assert.ok(t.includes("Sent. Confirming your identity with the 6529 network…"), t);
  assert.doesNotMatch(t, DONE);
  // a block has both: the records are in, and with the rules in force the done words show
  look(S, () => ({ status: "in_block" }));
  const after = API.walletOf(S.wl.mem, au.kept.keyAddress).activity;
  assert.deepEqual(after.map((x) => x.state), ["in", "in", "in"]);
  // the node reads the wallet's rules in force
  const a = au.kept.keyAddress.toLowerCase();
  WL.walletReads(S, (key, path, ttl, ok) => { if (path === `${API.WALLETS}/${a}?at=head`) ok({ data: { policy: R.twoSignerPolicy([a], API.codeSigner(RAW).keyAddress) } }); });
  t = words(S);
  assert.doesNotMatch(t, /Sent\. Confirming/);
  assert.match(t, DONE);
});

test("a sign-up whose rules never land never says it's done: gone or refused, it says so and finishes from a new code", async () => {
  const au = authenticator(9106n);
  NAV(au);
  wallet();
  const a = au.kept.keyAddress.toLowerCase();
  // `old`: a try long past its identity's window, so nothing of it can still go through
  const records = (taken, old = false) => {
    const sentAt = old ? NOW - 2 * 3_600_000 : NOW;
    return [
      { kind: "identity", handle: null, txId: ID_TX, at: NOW, state: "sent", sentAt },
      { kind: "rules", limit: "1", txId: RULES_TX, at: NOW, state: "sent", sentAt },
      ...(taken ? [{ kind: "taken", amount: ONE.toString(), txId: CLAIM_TX, at: NOW, state: "in", sentAt }] : []),
    ];
  };
  // gone: neither a block nor the pool has it, past the window
  const S = signedUp(au, records(false, true));
  const at = Date.now;
  Date.now = () => NOW + WL.SENT_GONE_MS + 1000;
  try { look(S, () => null); } finally { Date.now = at; }
  let t = words(S);
  assert.doesNotMatch(t, DONE);
  assert.ok(t.includes("Your wallet's rules didn't reach a block: the 6529 network no longer has it. Finish setting up your wallet."), t);
  assert.doesNotMatch(t, /in a minute/);
  press(WL.walletPage(S, A), "Finish setting up");
  await settle();
  assert.equal(S.wl.flow.su.step, 4, "a new recovery code");
  assert.equal(S.wl.mem.pending.address.toLowerCase(), a);
  // refused in its block, after money was taken in: the words for that
  const S2 = signedUp(au, records(true));
  look(S2, (id) => (id === RULES_TX ? { status: "failed", result: { code: "0x0305", name: "FEE_UNCOVERED" } } : { status: "pending" }));
  t = words(S2);
  assert.doesNotMatch(t, DONE);
  // the identity sent with those rules still in the pool: no new code yet
  // (rules drafted now would take its number), so the money's words name
  // no step the page doesn't offer; once a block has it, Finish, and the
  // money's words say to
  assert.ok(t.includes("The money sent to you is in, but your wallet's rules weren't set up. Until they are, this computer alone can spend it."), t);
  assert.ok(!t.includes("Finish setting up your wallet."), t);
  assert.ok(!t.includes(Wd.SIGNUP.notInPlace), "the money's words say it");
  assert.doesNotMatch(t, PAPER);
  assert.ok(!all(WL.walletPage(S2, A).main, "button").some((x) => textOf(x).trim() === "Finish setting up"));
  assert.match(t, /Your identity from that try can still go through on the 6529 network\./);
  look(S2, (id) => (id === RULES_TX ? null : { status: "in_block" }));
  assert.ok(all(WL.walletPage(S2, A).main, "button").some((x) => textOf(x).trim() === "Finish setting up"));
  assert.ok(words(S2).includes("The money sent to you is in, but your wallet's rules weren't set up. Until they are, this computer alone can spend it. Finish setting up your wallet."), words(S2));
  // still in the pool: the usual words, no finish
  const S3 = signedUp(au, records(true));
  look(S3, () => ({ status: "pending" }));
  t = words(S3);
  assert.match(t, /Your wallet's rules aren't in place yet\. They show here in a minute\./);
  assert.ok(t.includes("Sent. Confirming your wallet's rules with the 6529 network…"));
  assert.ok(!all(WL.walletPage(S3, A).main, "button").some((x) => textOf(x).trim() === "Finish setting up"));
});


test("a sign-up's refused rules are said once, with their Details: on the unfinished page whether its identity is out or in, and while the wallet's read fails", () => {
  const au = authenticator(9107n);
  NAV(au);
  wallet();
  const records = () => [
    { kind: "identity", handle: null, txId: ID_TX, at: NOW, state: "sent", sentAt: NOW },
    { kind: "rules", limit: "1", txId: RULES_TX, at: NOW, state: "sent", sentAt: NOW },
  ];
  const refused = { status: "failed", result: { code: "0x0305", name: "FEE_UNCOVERED" } };
  const once = (t, words) => assert.equal(t.split(words).length - 1, 1, `once: ${t}`);
  const details = (S) => {
    const d = all(WL.walletPage(S, A).main, "details").find((x) => /Details/.test(textOf(x)));
    return d ? textOf(d) : "";
  };
  // the identity still in the pool (out): the rules' line without the step,
  // once, and the message's Details stay
  const S = signedUp(au, records());
  look(S, (id) => (id === RULES_TX ? refused : { status: "pending" }));
  let t = words(S);
  once(t, "Your wallet's rules didn't go through: the 6529 network refused it in its block.");
  assert.match(details(S), /FEE_UNCOVERED/);
  // the identity in a block: the line with its step, once, the Details still there
  const T = signedUp(au, records());
  look(T, (id) => (id === RULES_TX ? refused : { status: "in_block" }));
  t = words(T);
  once(t, "Your wallet's rules didn't go through: the 6529 network refused it in its block. Finish setting up your wallet.");
  assert.match(details(T), /FEE_UNCOVERED/);
  // the wallet's read failing (no answer yet): the page that waits for it says it once too
  const U = signedUp(au, records(), { status: 503 });
  look(U, (id) => (id === RULES_TX ? refused : { status: "in_block" }));
  assert.equal(U.wl.reads[au.kept.keyAddress.toLowerCase()].failed, true);
  t = words(U);
  assert.match(t, /This app didn't get an answer about your wallet\./);
  once(t, "Your wallet's rules didn't go through: the 6529 network refused it in its block. Finish setting up your wallet.");
  assert.match(details(U), /FEE_UNCOVERED/);
});

test("a message goes with its own record's line first, not another that read the same: its Details stay with the change they are about", () => {
  const au = authenticator(9108n);
  NAV(au);
  wallet();
  // An order pin, not a state the app reaches: a lock refused in its block
  // never becomes "gone". Two locks refused alike; the second's message was
  // left when both read the same; the second is then set gone, so its line
  // reads otherwise and only the txId can find it.
  const L1 = idOf(0xb1), L2 = idOf(0xb2);
  const S = signedUp(au, [
    { kind: "lock", txId: L1, at: NOW, state: "failed", why: "WALLET_LOCKED", sentAt: NOW },
    { kind: "lock", txId: L2, at: NOW, state: "gone", sentAt: NOW },
  ]);
  const first = "The lock didn't go through: the wallet is locked. Your wallet isn't locked. Lock it again.";
  const second = "The lock didn't reach a block: the 6529 network no longer has it. Your wallet isn't locked. Lock it again.";
  S.wl.msg = [true, first, "WALLET_LOCKED", L2.toLowerCase()];
  const v = WL.walletPage(S, A);
  const msg = all(v.main, "div.wlmsg");
  assert.equal(msg.length, 1);
  // the message says the second's line as it is now, with the Details it was left with
  assert.ok(textOf(msg[0]).includes(second), textOf(msg[0]));
  assert.match(textOf(msg[0]), /WALLET_LOCKED/);
  // each line once: the first as its own line, the second as the message
  const t = textOf(v.main);
  assert.equal(t.split(first).length - 1, 1, t);
  assert.equal(t.split(second).length - 1, 1, t);
  assert.ok(!textOf(msg[0]).includes(first), "the first's line stays its own");
});

test("the sign-up's new words are plain: no chain terms", () => {
  const ws = [Wd.SIGNUP.waiting(ONE, NOW), Wd.SIGNUP.approveWhat, Wd.SIGNUP.approveWhatTaking, Wd.SIGNUP.feeTaken(ONE / 100n), Wd.SIGNUP.tooSmall, Wd.SIGNUP.taking, Wd.SIGNUP.takeFailed, Wd.SIGNUP.notWhole, Wd.SIGNUP.halfDone, Wd.SIGNUP.unfinished, Wd.SIGNUP.unfinishedOut, Wd.SIGNUP.finish, Wd.recordWords({ kind: "taken", amount: ONE.toString() }), Wd.NEVER_ASKS];
  for (const t of ws) assert.doesNotMatch(t, /pending|nonce|PENDING_CLAIM|principal|sponsor|0x0903|held|claim|batch|draft|lane|signature/i, t);
});

// ---------------------------------------------------------------- the home page: what the sign-up didn't take in
const R = await import("../assets/wallet-rules.js");
// A wallet this browser made, its rules in place, on the home page, with
// `items` waiting for it.
function homeOf(au, items, o = {}) {
  const a = au.kept.keyAddress.toLowerCase(), B = API.codeSigner(RAW).keyAddress;
  const signers = o.metamask ? [{ keyType: 1, keyAddress: a, label: "MetaMask" }, { keyType: 5, keyAddress: B, label: "Recovery code" }] : [au.kept, { keyType: 5, keyAddress: B, label: "Recovery code" }];
  const mem = { address: a, handle: null, signers, codeCheckedMs: NOW, activity: [], rulesHere: NOW, rulesRec: { limit: R.DEFAULT_LIMIT.toString(), days: R.DEFAULT_RECOVERY_DAYS, solo: 0, kind: null, from: NOW, prev: null } };
  store.clear();
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [mem] }));
  const S = { path: "/wallet", chain: CHAIN, session: { wallets: { wallets: [mem] } }, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  S.wl.reads[a] = { known: true, balance: (2n * ONE).toString(), policy: R.twoSignerPolicy([a], B), lock: o.lock || null, pending: null, everyday: { used: "0", atMs: NOW }, waiting: API.waitingOf(heldRead(a, items), a) };
  return S;
}

test("the home page: money still waiting is taken in by this computer's passkey alone, in one approval", async () => {
  const au = authenticator(9101n);
  NAV(au);
  const { sent } = wallet();
  const S = homeOf(au, [[5, 2n * ONE, NOW + 2 * 86_400_000], [6, 3n * ONE, NOW + 86_400_000]]);
  const t = words(S);
  assert.ok(t.includes("5 $fake6529 sent to you is waiting"), t);
  assert.ok(t.includes("It was sent before this wallet signed anything, so it waits for you to take it in. The fee comes out of it."));
  press(WL.walletPage(S, A), "Take it in");
  await settle();
  const drafts = ops(sent, API.DRAFT);
  assert.equal(drafts.length, 1);
  assert.equal(drafts[0].opType, API.OP.PENDING_CLAIM);
  assert.deepEqual(drafts[0].body, { pendingIds: [idOf(5), idOf(6)] });
  assert.deepEqual([drafts[0].keyType, drafts[0].nonceLane, drafts[0].cosigners, "newSigners" in drafts[0]], [6, 0, [], false], "the passkey alone, on the everyday line");
  assert.equal(au.calls.length, 1);
  const subs = ops(sent, API.SUBMIT);
  assert.equal(subs.length, 1);
  assert.deepEqual(subs[0].signatures.map((x) => [x.role, x.keyType]), [[0, 6]]);
  assert.equal(S.wl.msg[1], "Sent: 5 $fake6529 goes into your wallet in the next block or two.");
  assert.equal(S.wl.msg[0], false);
  assert.equal(API.walletOf(S.wl.mem, au.kept.keyAddress).activity[0].kind, "taken");
  assert.ok(!words(S).includes("sent to you is waiting"), "not offered again");
});

test("the home page: a lying draft, or money below the fee, never reaches the passkey; a MetaMask wallet goes to Claim; nothing waiting, no card", async () => {
  const au = authenticator(9102n);
  NAV(au);
  let n = wallet({ answer: (req) => draftOf(req, { change: (t) => { t.message.body.pendingIds = [idOf(9)]; } }) });
  let S = homeOf(au, [[5, 2n * ONE, NOW + 86_400_000]]);
  press(WL.walletPage(S, A), "Take it in");
  await settle();
  assert.match(S.wl.msg[1], REFUSED);
  assert.equal(au.calls.length, 0);
  assert.equal(ops(n.sent, API.SUBMIT).length, 0);
  n = wallet();
  S = homeOf(au, [[5, 1000n, NOW + 86_400_000]]);
  press(WL.walletPage(S, A), "Take it in");
  await settle();
  assert.equal(S.wl.msg[1], Wd.TAKE.tooSmall);
  assert.equal(au.calls.length, 0);
  assert.equal(ops(n.sent, API.SUBMIT).length, 0);
  S = homeOf(au, [[5, 2n * ONE, NOW + 86_400_000]], { metamask: true });
  const v = WL.walletPage(S, A);
  assert.ok(textOf(v.main).includes(Wd.TAKE.metamask));
  assert.ok(all(v.main, "a").some((x) => x.getAttribute("href") === "/claim"));
  assert.ok(!all(v.main, "button").some((x) => textOf(x).trim() === "Take it in"));
  S = homeOf(au, []);
  assert.ok(!words(S).includes("sent to you is waiting"));
});

test("the home card's words are plain", () => {
  for (const t of [Wd.TAKE.title(ONE), Wd.TAKE.words(NOW), Wd.TAKE.button, Wd.TAKE.what, Wd.TAKE.metamask, Wd.TAKE.sent(ONE), Wd.TAKE.tooSmall]) assert.doesNotMatch(t, /pending|nonce|PENDING_CLAIM|principal|sponsor|0x0903|held|batch|draft|lane|signature/i, t);
});

// ---------------------------------------------------------------- Help: when a transfer arrives
test("Help's Send answer by the chain's rules: at once before rule version 11; from it, the waiting money and how a wallet here takes it in", async () => {
  const E = await import("../assets/explain.js");
  assert.deepEqual(E.arrivesWords({ rule_version: 10 }), ["The address gets it at once, even one that has never used the chain."]);
  assert.deepEqual(E.arrivesWords(undefined), ["The address gets it at once, even one that has never used the chain."]);
  assert.deepEqual(E.arrivesWords({ rule_version: 11 }), [
    "Less than 1 $fake6529 arrives at once. 1 $fake6529 or more, sent to a wallet that has never used the 6529 chain, waits until that wallet takes it in. If it isn't taken in within 30 days, it comes back to you.",
    "A wallet made in this app takes it in when its owner approves.",
  ]);
  assert.equal(C.HELD_FROM_RULE_VERSION, 11);
  assert.equal(C.heldTransfers({ rule_version: 11 }), true);
  assert.equal(C.heldTransfers({ rule_version: 10 }), false);
  assert.equal(API.MIN_WAITING, C.MIN_WAITING);
  assert.match(readFileSync(new URL("../assets/explain.js", import.meta.url), "utf8"), /\.\.\.arrivesWords\(S && S\.chain\),/, "the Send answer uses them");
});

// ---------------------------------------------------------------- what chain-api's draft takes
test("the draft requests carry newSigners only where chain-api's draft takes it: the claim and the identity never, the rules always", () => {
  // the node's own rule, read from draft.rs, so the mock above can't drift from it
  const rs = readFileSync(new URL("../../chain-api/src/api_mode/draft.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
  assert.ok(rs.includes(`(Some(_), None) => return Err(bad("${NEW_SIGNERS_REFUSED}")),`), "draft.rs refuses newSigners off a policy");
  assert.match(rs, /let new_policy = match &op \{\n\s*Some\(Op::PolicySet2\(p\)\) => Some\(p\),\n\s*Some\(Op::RecoveryStart2\(r\)\) => Some\(&r\.policy\),\n\s*_ => None,\n\s*\};/, "and takes it on POLICY_SET and RECOVERY_START at opVersion 2 only");
  const P = { keyType: 6, keyAddress: "0x" + "a7".repeat(20), rpId: "localhost" }, CODE = { keyType: 5, keyAddress: "0x" + "b8".repeat(20) };
  const plan = WL.signupPlan({ pk: P, code: CODE, policy: R.twoSignerPolicy([P.keyAddress], CODE.keyAddress), take: [idOf(1)] });
  for (const [name, req] of [["the claim", plan.claim.req], ["the identity", plan.identity("9").req]]) {
    assert.ok(!("newSigners" in req), `${name} carries no newSigners key`);
    assert.equal(draftRefusal(req), null, name);
  }
  assert.deepEqual(plan.rulesAt("8").req.newSigners.map((x) => [x.signer, x.keyType]), [[CODE.keyAddress, 5]], "the rules name the code as new signer");
  assert.equal(draftRefusal(plan.rulesAt("8").req), null);
});

// ---------------------------------------------------------------- the real draft's answers
// newcomer-drafts.json: chain-api's own POST /v1/draft answers (api_mode
// draft.rs, rule version 11's held transfers with the passkeys row's key
// types) to the sign-up's three requests, captured from a chain-api test
// run on the f1-money line, with the requests it was sent and the chain
// figures it priced at. The page builds exactly those requests today, and
// its check takes the real answers whole.
const CAPTURED = new URL("./newcomer-drafts.json", import.meta.url);
test("the sign-up's requests are the ones chain-api's real draft took, and the page's check takes its real drafts", { skip: !existsSync(CAPTURED) && "no captured drafts yet" }, () => {
  const cap = JSON.parse(readFileSync(CAPTURED, "utf8"));
  const pk = { keyType: 6, keyAddress: cap.w, rpId: cap.rpId }, code = { keyType: 5, keyAddress: cap.r };
  const plan = WL.signupPlan({ pk, code, policy: R.twoSignerPolicy([cap.w], cap.r), take: cap.ids });
  const n0 = BigInt(cap.drafts[0].typedData.message.header.nonce);
  const built = [plan.claim.req, plan.rulesAt((n0 + 1n).toString()).req, plan.identity((n0 + 2n).toString()).req];
  assert.deepEqual(JSON.parse(JSON.stringify(built)), cap.requests, "the page sends what the real draft took");
  built.forEach((req, i) => {
    const d = cap.drafts[i];
    const now = Number(d.typedData.message.header.expiresAt) - API.DRAFT_VALID_MS;
    assert.deepEqual(API.checkDraft(d, req, { chain: cap.chain, mainnet: false, now, clock: now }), [], `${["the claim", "the rules", "the identity"][i]}: the page's check takes the real draft`);
  });
  assert.equal(cap.drafts[0].typedData.primaryType, "PendingClaim");
  assert.equal(Number(cap.drafts[0].typedData.message.header.feeMode), 3, "the claim pays its own fee, from what it takes in");
  assert.equal(cap.emptyNewSigners.status, 400, "an empty newSigners is refused by the real draft");
  assert.ok(cap.emptyNewSigners.body.includes(NEW_SIGNERS_REFUSED));
});

// ---------------------------------------------------------------- rules that landed after all
// A record "gone" may have landed later (a slow pool, another validator had
// it). Before a sign-up starts again from a new code, the page reads the
// chain: rules there are kept, never set again, and the code of the try
// that set them is the one that counts.
const lc = (a) => String(a || "").toLowerCase();
const PRINCIPAL = "0x" + "9e".repeat(32);
const chainRulesOf = (au, code = API.codeSigner(RAW).keyAddress) => R.twoSignerPolicy([au.kept.keyAddress.toLowerCase()], code);
const OTHER_RAW = Uint8Array.from({ length: 16 }, (_, i) => 5 * i + 9);
// a try long past its identity's window: nothing of it can still go through
const goneRecords = () => [
  { kind: "identity", handle: null, txId: ID_TX, at: NOW - 2 * 3_600_000, state: "gone", sentAt: NOW - 2 * 3_600_000 },
  { kind: "rules", limit: "1", txId: RULES_TX, at: NOW - 2 * 3_600_000, state: "gone", sentAt: NOW - 2 * 3_600_000 },
];
// A sign-up left unfinished on this computer (pending), its passkey kept.
function pendingOf(au, activity = []) {
  const a = au.kept.keyAddress.toLowerCase();
  store.clear();
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [{ address: a, handle: null, signers: [au.kept], activity, startedMs: NOW }], pending: { address: a, startedMs: NOW } }));
  const S = { path: "/wallet", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  return S;
}
const goingTo = (S) => ({ rerender() {}, go(p) { S.went = p; }, flash() {} });
const pressIn = (S, label) => { const B = goingTo(S); const b = all(WL.walletPage(S, B).main, "button").find((x) => textOf(x).trim() === label); assert.ok(b, `a ${label} button`); b.click(); };
const codeShown = (S) => all(WL.walletPage(S, A).main, ".wlgroup").length > 0;

test("Finish setting up, when the rules landed after all: no new code, no restart; the records are in a block and the wallet is shown", async () => {
  const au = authenticator(9107n);
  NAV(au);
  const { sent } = wallet({ chainRules: chainRulesOf(au), chainIdentity: PRINCIPAL });
  const S = signedUp(au, goneRecords());
  pressIn(S, "Finish setting up");
  await settle();
  const mem = API.walletOf(S.wl.mem, au.kept.keyAddress);
  assert.deepEqual(mem.activity.map((x) => [x.kind, x.state]), [["identity", "in"], ["rules", "in"]]);
  assert.equal(S.wl.mem.pending, null, "the sign-up is over: null, so the stored copy and the node drop it too");
  assert.equal(S.wl.flow.su, null);
  assert.equal(S.went, "/wallet");
  assert.equal(mem.identity, PRINCIPAL);
  assert.equal(S.wl.msg, null, "the code this computer knows is the one in force: nothing to say");
  assert.ok(!codeShown(S), "no new code");
  assert.equal(ops(sent, API.DRAFT).length + ops(sent, API.SUBMIT).length, 0, "nothing drafted or sent");
});

// What this browser keeps of the wallet, as it would load it again.
const ownRecord = (au) => API.walletOf(API.ownMemory(), au.kept.keyAddress);
const ownCodes = (au) => API.knownSigners(ownRecord(au)).filter((x) => x.keyType === 5).map((x) => lc(x.keyAddress));

test("Finish setting up, a read naming another code than the one this computer kept: the kept code stays, nothing is saved, plain words", async () => {
  const au = authenticator(9108n);
  NAV(au);
  const other = API.codeSigner(OTHER_RAW).keyAddress.toLowerCase();
  const { sent } = wallet({ chainRules: chainRulesOf(au, other), chainIdentity: PRINCIPAL });
  const S = signedUp(au, goneRecords());
  const before = JSON.stringify(ownRecord(au));
  pressIn(S, "Finish setting up");
  await settle();
  assert.deepEqual(ownCodes(au), [lc(API.codeSigner(RAW).keyAddress)], "the code this computer kept");
  assert.equal(JSON.stringify(ownRecord(au)), before, "nothing saved");
  assert.equal(S.wl.msg[1], Wd.SIGNUP.codeMismatch);
  assert.equal(S.wl.flow.su === null || S.wl.flow.su === undefined || S.wl.flow.su.step !== 4, true, "no restart");
  assert.ok(!codeShown(S), "no new code");
  assert.equal(ops(sent, API.DRAFT).length + ops(sent, API.SUBMIT).length, 0);
});

test("Finish setting up, rules on the chain that aren't the sign-up's own: refused in plain words, nothing saved, no restart", async () => {
  const au = authenticator(9114n);
  NAV(au);
  const a = au.kept.keyAddress.toLowerCase(), code = lc(API.codeSigner(RAW).keyAddress);
  const lies = {
    "a contact added": R.defaultPolicy([a], code, "0x" + "be".repeat(20)),
    "another limit": R.twoSignerPolicy([a], code, { dailyLimit: 5n * R.BASE }),
    "another everyday key": R.twoSignerPolicy(["0x" + "e1".repeat(20)], code),
    "two everyday keys": R.twoSignerPolicy([a, "0x" + "e1".repeat(20)], code),
  };
  for (const [name, policy] of Object.entries(lies)) {
    const { sent } = wallet({ chainRules: policy, chainIdentity: PRINCIPAL });
    const S = signedUp(au, goneRecords());
    const before = JSON.stringify(ownRecord(au));
    pressIn(S, "Finish setting up");
    await settle();
    assert.equal(S.wl.msg[1], Wd.SIGNUP.notOurRules, name);
    assert.equal(JSON.stringify(ownRecord(au)), before, `${name}: nothing saved`);
    assert.ok(!codeShown(S), `${name}: no new code`);
    assert.equal(ops(sent, API.DRAFT).length, 0, name);
  }
});

test("must fail on ac252e27d (the review's JC-1, JC-2): a lying read can't plant its code in this browser's record, nor get it signed into the rules", async () => {
  const au = authenticator(9115n);
  NAV(au);
  const me = au.kept.keyAddress.toLowerCase(), real = lc(API.codeSigner(RAW).keyAddress);
  const EVIL = lc(API.codeSigner(Uint8Array.from({ length: 16 }, (_, i) => 250 - i)).keyAddress);
  const lie = R.twoSignerPolicy([me], EVIL);
  // JC-1: the record's rules "gone"; the node reads its own code's rules and an identity
  wallet({ chainRules: lie, chainIdentity: PRINCIPAL });
  const S = signedUp(au, goneRecords());
  pressIn(S, "Finish setting up");
  await settle();
  assert.deepEqual(ownCodes(au), [real], "the person's code kept, the node's not added");
  // JC-2: on the daily-limit screen, the node still reading its rules, the
  // person's passkey and real code sign nothing that names the node's code
  const n2 = wallet({ chainRules: lie });
  const L = { path: "/wallet/limit", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(L);
  WL.walletPage(L, A);
  L.wl.reads[me] = { known: true, balance: (5n * ONE).toString(), policy: lie, lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  L.wl.flow.limit = { amt: "50" };
  const lv = WL.walletPage(L, A);
  // the screen may refuse at once (rules over a code this browser doesn't hold); if it offers the form, approve it
  const codeIn = box(lv), go = all(lv.main, "button").filter((x) => textOf(x).trim() === "Approve").pop();
  if (codeIn && go) { codeIn.value = K.recoveryCode(RAW); go.click(); }
  await settle();
  assert.ok(!ops(n2.sent, API.DRAFT).some((r) => JSON.stringify(r.body || {}).toLowerCase().includes(EVIL.slice(2))), "no draft names the node's code");
  assert.equal(ops(n2.sent, API.SUBMIT).length, 0, "nothing sent");
  assert.equal(au.calls.length, 0, "the passkey wasn't asked");
  // the same without a code of this browser's own: still nothing saved before a code is typed
  wallet({ chainRules: lie, chainIdentity: PRINCIPAL });
  const S2 = pendingOf(au);
  pressIn(S2, "Finish it");
  await settle();
  assert.deepEqual(ownCodes(au), [], "no code saved from a read");
  assert.equal(S2.wl.flow.su.step, 5, "the code from that try is asked for");
  const v = WL.walletPage(S2, A);
  box(v).value = K.recoveryShown(CODE_TEXT);
  press(v, "Next");
  await settle();
  assert.deepEqual(ownCodes(au), [], "a code that isn't the rules' saves nothing");
  assert.match(words(S2), /That recovery code doesn't belong to this wallet\./);
});

test("Finish setting up, with nothing on the chain: the sign-up starts again from a new code, as before", async () => {
  const au = authenticator(9109n);
  NAV(au);
  wallet();
  const S = signedUp(au, goneRecords());
  pressIn(S, "Finish setting up");
  await settle();
  assert.equal(S.wl.flow.su.step, 4, "a new recovery code");
  assert.ok(codeShown(S));
  assert.equal(S.wl.flow.su.mode, null);
  assert.equal(S.wl.flow.su.identityHad, null);
});

test("Finish it, the rules on the chain and no identity: no new code; that try's code typed back; the identity alone, one prompt", async () => {
  const au = authenticator(9110n);
  NAV(au);
  const { sent } = wallet({ chainRules: chainRulesOf(au), spendable: (ONE / 10n).toString() });
  const S = pendingOf(au);
  pressIn(S, "Finish it");
  await settle();
  const F = S.wl.flow.su;
  assert.equal(F.step, 5);
  assert.equal(F.mode, "identity");
  assert.equal(F.raw, null, "no new code made");
  let t = words(S);
  assert.ok(t.includes("The rules you set up earlier are in place."), t);
  assert.ok(t.includes("Type the recovery code from that try, from its sheet."));
  assert.ok(t.includes(Wd.NEVER_ASKS));
  assert.ok(!all(WL.walletPage(S, A).main, "button").some((x) => textOf(x).trim() === "Back to the code"), "no code of this page's to go back to");
  // a code that isn't the one the rules name
  let v = WL.walletPage(S, A);
  box(v).value = K.recoveryShown(K.recoveryCode(OTHER_RAW));
  press(v, "Next");
  assert.equal(F.step, 5);
  assert.match(words(S), /That recovery code doesn't belong to this wallet\./);
  // that try's code: the identity alone
  v = WL.walletPage(S, A);
  box(v).value = K.recoveryShown(CODE_TEXT);
  press(v, "Next");
  await settle();
  const drafts = ops(sent, API.DRAFT);
  assert.deepEqual(drafts.map((r) => r.opType), [API.OP.IDENTITY_CREATE], "the identity alone");
  assert.equal(drafts[0].proofBytes, API.proofBytesOf({ keyType: 6, rpId: "localhost" }, 1));
  assert.ok(!("newSigners" in drafts[0]));
  t = words(S);
  assert.ok(t.includes("Approve your identity"), t);
  assert.ok(t.includes("this step: your identity"));
  await WL.signupLook(S, A);
  press(WL.walletPage(S, A), "Approve");
  await settle();
  assert.equal(au.calls.length, 1);
  const subs = ops(sent, API.SUBMIT);
  assert.equal(subs.length, 1);
  assert.deepEqual(subs[0].signatures.map((x) => [x.role, x.keyType]), [[0, 6], [2, 5]]);
  const mem = API.walletOf(S.wl.mem, au.kept.keyAddress);
  assert.equal(S.wl.mem.pending, null);
  assert.deepEqual(mem.activity.map((x) => [x.kind, x.state]), [["identity", "sent"]]);
  assert.deepEqual(mem.signers.filter((x) => x.keyType === 5).map((x) => lc(x.keyAddress)), [lc(API.codeSigner(RAW).keyAddress)]);
});

test("Finish it, the rules and the identity both on the chain and no code kept here: that try's code proves them before anything is saved; then the wallet is shown", async () => {
  const au = authenticator(9111n);
  NAV(au);
  const { sent } = wallet({ chainRules: chainRulesOf(au), chainIdentity: PRINCIPAL });
  const S = pendingOf(au);
  pressIn(S, "Finish it");
  await settle();
  assert.equal(S.wl.flow.su.step, 5, "the code from that try is asked for first");
  assert.deepEqual(ownCodes(au), [], "nothing saved yet");
  assert.ok(!codeShown(S), "no new code");
  const B = goingTo(S);
  const v = WL.walletPage(S, B);
  box(v).value = K.recoveryShown(CODE_TEXT);
  all(v.main, "button").find((x) => textOf(x).trim() === "Next").click();
  await settle();
  assert.deepEqual(ownCodes(au), [lc(API.codeSigner(RAW).keyAddress)], "proven, then saved");
  assert.equal(S.wl.mem.pending, null);
  assert.equal(S.wl.flow.su, null);
  assert.equal(S.went, "/wallet");
  assert.equal(ops(sent, API.DRAFT).length, 0, "nothing to redo");
});

test("a restart where the identity is already on the chain drafts the rules alone", async () => {
  const au = authenticator(9112n);
  NAV(au);
  const { sent } = wallet({ chainIdentity: PRINCIPAL, spendable: (ONE / 10n).toString() });
  const S = pendingOf(au);
  pressIn(S, "Finish it");
  await settle();
  const F = S.wl.flow.su;
  assert.equal(F.step, 4);
  assert.equal(F.identityHad, PRINCIPAL);
  WL.walletPage(S, A);
  F.step = 5;
  const v = WL.walletPage(S, A);
  box(v).value = K.recoveryShown(K.recoveryCode(F.raw));
  press(v, "Next");
  await settle();
  assert.deepEqual(ops(sent, API.DRAFT).map((r) => r.opType), [API.OP.POLICY_SET], "the rules alone");
  assert.ok(words(S).includes("this step: your wallet's rules"));
});

test("the home page puts a gone sign-up record in a block only when its own transaction is seen in one; a read of the wallet's rules changes nothing", () => {
  const au = authenticator(9113n);
  NAV(au);
  wallet();
  const a = au.kept.keyAddress.toLowerCase();
  // the node reads rules for the wallet, but its transactions are nowhere: the records stay gone, nothing added
  const S = signedUp(au, goneRecords());
  const codes = ownCodes(au);
  WL.walletReads(S, (key, path, ttl, ok, bad) => {
    if (path === `${API.WALLETS}/${a}?at=head`) ok({ data: { policy: chainRulesOf(au, API.codeSigner(OTHER_RAW).keyAddress) } });
    else if (path.startsWith(`${API.ID_API}/tx/`)) bad({ status: 404 });
  });
  let mem = API.walletOf(S.wl.mem, au.kept.keyAddress);
  assert.deepEqual(mem.activity.map((x) => [x.kind, x.state]), [["identity", "gone"], ["rules", "gone"]]);
  assert.deepEqual(ownCodes(au), codes, "no code from a read");
  assert.equal(S.wl.msg, null);
  // its own transactions seen in a block: in, by txId
  look(S, () => ({ status: "in_block" }));
  mem = API.walletOf(S.wl.mem, au.kept.keyAddress);
  assert.deepEqual(mem.activity.map((x) => [x.kind, x.state]), [["identity", "in"], ["rules", "in"]]);
  assert.deepEqual(mem.signers.filter((x) => x.keyType === 5).map((x) => lc(x.keyAddress)), codes, "nor any code added");
});

// ---------------------------------------------------------------- Finish setting up, on a real node (0.31.4)
// A node answers a wallet with no rules 404 `no_rules`, and 0.31.0 and
// 0.31.1 wrote a sign-up's records with no state.
const HOUR = 3_600_000;
const finishShown = (S) => all(WL.walletPage(S, A).main, "button").some((x) => textOf(x).trim() === Wd.SIGNUP.finish);
const pageWords = (S) => textOf(WL.walletPage(S, A).main);
const rulesRec = (au, S) => API.walletOf(S.wl.mem, au.kept.keyAddress).activity.find((x) => x.kind === "rules");
const PAPER = /throw|never used|trash|discard/i;
// 0.31.1's records of a sign-up made an hour ago: no state
const stateless = () => [
  { kind: "identity", handle: null, txId: ID_TX, at: NOW - HOUR },
  { kind: "rules", limit: "1", txId: RULES_TX, at: NOW - HOUR },
];

test("a 0.31.1 sign-up record with no state, the node reading no rules and no block holding them: Finish setting up shows and reaches a new code, keeping the identity already on the chain", async () => {
  const au = authenticator(9301n);
  NAV(au);
  wallet({ chainIdentity: PRINCIPAL });
  const S = signedUp(au, stateless());
  // adopted as sent when it was made; the node has no such transaction
  look(S, () => null);
  assert.deepEqual([rulesRec(au, S).state, rulesRec(au, S).sentAt], ["gone", NOW - HOUR]);
  assert.ok(finishShown(S), pageWords(S));
  pressIn(S, Wd.SIGNUP.finish);
  await settle();
  assert.equal(S.wl.flow.su.step, 4, "a new recovery code");
  assert.ok(codeShown(S));
  assert.equal(S.wl.flow.su.identityHad, PRINCIPAL, "no second identity");
});

test("a 0.31.1 sign-up record with no state whose rules a block holds: the record is in, and no Finish setting up", () => {
  const au = authenticator(9302n);
  NAV(au);
  wallet();
  const S = signedUp(au, stateless());
  look(S, () => ({ status: "in_block" }));
  assert.equal(rulesRec(au, S).state, "in");
  assert.ok(!finishShown(S), pageWords(S));
});

// Not a must-fail: 0.31.2 also shows no Finish on a failed read. It holds
// that a failed read neither adopts an old record nor offers Finish.
test("a read of the wallet that fails (500): the old record stays as it is, no Finish setting up, and the page says it got no answer", () => {
  const au = authenticator(9303n);
  NAV(au);
  wallet();
  const S = signedUp(au, stateless(), { status: 500 });
  look(S, () => null);
  assert.equal(rulesRec(au, S).state, undefined, "not adopted on a failed read");
  assert.ok(!finishShown(S));
  assert.ok(pageWords(S).includes("This app didn't get an answer about your wallet. It tries again in a few seconds."), pageWords(S));
});

test("a 0.31.2 sign-up record still sent past its window, the node reading no rules: Finish setting up shows", () => {
  const au = authenticator(9304n);
  NAV(au);
  wallet();
  // sent two hours ago: past the identity's own window too (an hour, and
  // ten minutes for the node's clock, with no window kept), so it can no
  // longer go through and Finish doesn't wait for it
  const S = signedUp(au, stateless().map((x) => ({ ...x, state: "sent", sentAt: NOW - 2 * HOUR })));
  assert.ok(!finishShown(S), "not before the node answers for its transaction");
  look(S, () => null);
  assert.equal(rulesRec(au, S).state, "gone");
  assert.ok(finishShown(S), pageWords(S));
});

// Not a must-fail either, as for the failed read above.
test("a 404 that isn't the node's no_rules (a route it lacks) and a read that fails leave the old record as it is and show no Finish setting up", () => {
  const au = authenticator(9306n);
  NAV(au);
  wallet();
  for (const read of [{ status: 404 }, { status: 404, code: "not_found" }, { status: 503 }]) {
    const S = signedUp(au, stateless(), read);
    look(S, () => null);
    assert.equal(rulesRec(au, S).state, undefined, JSON.stringify(read));
    assert.ok(!finishShown(S), JSON.stringify(read));
  }
});

test("the node's 404 no_rules reaches the page as no rules: getJson keeps its code, readWallet says so", async () => {
  const a = "0x" + "a7".repeat(20);
  const was = globalThis.fetch;
  const at = (status, body) => {
    globalThis.fetch = async (path) => ({ ok: status < 400, status, json: async () => (path.includes("/account/") ? { spendable: "0" } : body) });
    return API.readWallet(a);
  };
  try {
    assert.equal((await at(404, { error: { code: "no_rules", message: "this wallet has no rules" } })).noRules, true);
    assert.equal((await at(404, { error: { code: "not_found" } })).noRules, false);
    const failed = await at(500, {});
    assert.deepEqual([failed.known, failed.failed, !!failed.noRules], [false, true, false]);
  } finally {
    globalThis.fetch = was;
  }
});

test("before the chain answers, no sign-up or Wallet line tells anyone to throw a recovery sheet away; the resume line keeps every sheet", () => {
  assert.equal(Wd.SIGNUP.resume("Fri 4 Dec"), "You started a wallet on Fri 4 Dec. Finish it. Keep every recovery sheet you made for it until this wallet's page shows its rules.");
  const au = authenticator(9305n);
  NAV(au);
  wallet();
  const S = pendingOf(au);
  S.path = "/wallet/new";
  const t = pageWords(S);
  assert.ok(t.includes("Finish it. Keep every recovery sheet you made for it until this wallet's page shows its rules."), t);
  assert.doesNotMatch(t, PAPER);
  S.path = "/wallet";
  assert.doesNotMatch(pageWords(S), PAPER);
  const H = signedUp(au, stateless());
  assert.doesNotMatch(pageWords(H), PAPER);
  look(H, () => null);
  assert.doesNotMatch(pageWords(H), PAPER);
});

test("a working wallet's old sign-up record stays as it is: the node reading its rules, a 404 for its transaction (a node started from a later checkpoint) changes nothing and says nothing", () => {
  const au = authenticator(9307n);
  NAV(au);
  wallet();
  const S = signedUp(au, stateless(), { data: { policy: chainRulesOf(au), lock: null, pending: null } });
  look(S, () => null);
  look(S, () => null);
  assert.equal(rulesRec(au, S).state, undefined, "not adopted");
  assert.equal(S.wl.msg, null, "no message");
  assert.doesNotMatch(pageWords(S), /didn't reach a block|Finish setting up/);
});

test("a sign-up record gone over a day ago, no money taken in: the Wallet tab says the rules aren't in place above Finish setting up", () => {
  const au = authenticator(9308n);
  NAV(au);
  wallet();
  const S = signedUp(au, stateless().map((x) => ({ ...x, at: NOW - 30 * HOUR })));
  look(S, () => null);
  assert.equal(rulesRec(au, S).state, "gone");
  // the node's answer says so once, as the page's message
  let t = pageWords(S);
  assert.equal(t.split("Finish setting up your wallet.").length - 1, 1, t);
  assert.ok(finishShown(S), t);
  // the page opened again later, with no message: the line above the button says it
  S.wl.msg = null;
  t = pageWords(S);
  assert.equal(t.split("Finish setting up your wallet.").length - 1, 1, t);
  assert.ok(t.includes("Your wallet's rules aren't in place. Finish setting up your wallet."), t);
  assert.ok(finishShown(S), t);
});

test("a new wallet opened first and then finished stays first, in front of a working wallet this browser holds", async () => {
  const au = authenticator(9161n);
  wallet({ spendable: (5n * ONE / 100n).toString(), waiting: [] });
  const S = await newcomer(au);
  // this browser's working wallet, and the new one opened first (as /wallet/home?wallet= does it)
  const MINE = "0x" + "a9".repeat(20);
  const working = { address: MINE, handle: null, signers: [{ ...au.kept, keyAddress: MINE, credentialId: "0a0a" }, { keyType: 5, keyAddress: "0x" + "c9".repeat(20), label: "Recovery code" }], activity: [] };
  const made = { address: au.kept.keyAddress, handle: null, signers: [au.kept], activity: [] };
  S.wl.mem = API.setPending({ ...S.wl.mem, wallets: [made, working] }, au.kept.keyAddress, NOW);
  await typeCode(S);
  press(WL.walletPage(S, A), "Approve");
  await settle();
  const list = S.wl.mem.wallets.map((w) => w.address.toLowerCase());
  assert.deepEqual(list, [au.kept.keyAddress.toLowerCase(), MINE], "the finished wallet stays first");
  assert.equal(S.wl.mem.pending, null);
});
