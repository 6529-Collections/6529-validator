// The passkey sign-up's first fees: the wallet's rules and identity go only
// once the wallet holds what the chain would hold back for them (their fee
// reservations at GET /chain's base fees, a quarter more, never above
// their fee limits), not the sum of their fee limits; while it doesn't,
// the page says what it needs and where to send it, and sends nothing. A
// refusal because the wallet can't yet cover the fee (0x0305) keeps the
// signed rules and identity, and sends the same once enough arrives, with
// no second approval and no code typed again. Finish setting up, when the
// rules never reached the chain, gives one new code and says the older
// sheets won't work.
//
//   node --test crates/node-ui/tools/signupfee.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, all, textOf } from "./dom.mjs";
import { honestDraft, CHAIN, NOW } from "./walletdraft.mjs";

const { store } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";

const C = await import("../assets/chain.js");
const K = await import("../assets/passkey.js");
const P256 = await import("../assets/p256.js");
const API = await import("../assets/wallet-api.js");
const Wd = await import("../assets/wallet-words.js");
const WL = await import("../assets/wallet.js");

const draftOf = (req, o) => honestDraft(req, o, C.eip712Digest);
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
Date.now = () => NOW;
const ONE = 10n ** 18n;
const A = { rerender() {}, go() {}, flash() {} };
// The live base fees of the network the refusal was seen on (bytes and
// ru, base units).
const LIVE = { base: [{ resource: 0, kind: "bytes", per_unit: "1600000000000" }, { resource: 1, kind: "ru", per_unit: "16000000000" }], transfer_max_work: 185300, transfer_most: "6900000000000000" };

// ---------------------------------------------------------------- a software authenticator and a fresh wallet's node
function authenticator(d) {
  const q = P256.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P256.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  const out = { calls };
  out.get = async (o) => {
    calls.push(o);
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
// A fresh wallet's node: its spendable, its drafts, a submit it refuses
// where `refuse(req)` says, and what the chain holds of its sign-up.
function wallet(o = {}) {
  const sent = [];
  const st = { spendable: "0", refuse: () => null, ...o };
  globalThis.fetch = async (path, x = {}) => {
    const body = x.body ? JSON.parse(x.body) : null;
    sent.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) return reply(200, { data: draftOf(body) });
    if (path === API.SUBMIT) { const why = st.refuse(body); return why ? reply(400, { error: { message: why } }) : reply(200, { data: { txId: "0x" + "00".repeat(32) } }); }
    let m;
    if ((m = /^\/api\/v1\/chain\/account\/(0x[0-9a-f]{40})$/.exec(path))) return reply(200, { address: m[1], spendable: st.spendable });
    if (/^\/api\/v1\/chain\/id\/held\/0x[0-9a-f]{40}\?at=head$/.test(path)) return reply(404, {});
    if (/^\/api\/v1\/chain\/id\/wallets\/0x[0-9a-f]{40}\?at=head$/.test(path)) return reply(404, { error: { code: "no_rules" } });
    if (/^\/api\/v1\/chain\/id\/identities\/by-wallet\/0x[0-9a-f]{40}\?at=head$/.test(path)) return st.chainIdentity ? reply(200, { data: { principalId: st.chainIdentity } }) : reply(404, {});
    return reply(404, {});
  };
  return { sent, st };
}
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
const NAV = (au) => Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: au.get } }, configurable: true });
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 11 * i + 5);
const CODE_TEXT = K.recoveryCode(RAW);
// A sign-up on its type-back screen for passkey `au`, at the chain `chain`.
async function newcomer(au, chain = CHAIN) {
  NAV(au);
  store.clear();
  const S = { path: "/wallet/new", chain, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  S.wl.flow.su = { step: 5, handle: "", raw: Uint8Array.from(RAW), pk: { ...API.passkeyOf(au.kept), keyAddress: au.kept.keyAddress, userName: "6529 wallet, made 3 Dec 2026" }, watching: true };
  await WL.signupLook(S, A);
  return S;
}
const box = (v) => all(v.main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code");
const press = (v, label) => { const b = all(v.main, "button").find((x) => textOf(x).trim() === label); assert.ok(b, `a ${label} button`); b.click(); };
const typeCode = async (S) => { const v = WL.walletPage(S, A); box(v).value = K.recoveryShown(CODE_TEXT); press(v, "Next"); await settle(); };
const ops = (sent, path) => sent.filter(([p]) => p === path).map(([, b]) => b);
const words = (S) => textOf(WL.walletPage(S, A).main);
const approveOf = (S) => all(WL.walletPage(S, A).main, "button").find((x) => textOf(x).trim() === "Approve");
const look = async (S) => { await WL.signupLook(S, A); await settle(); };

// ---------------------------------------------------------------- what the chain holds back
test("the gate at the live base fees: 0.1 covers the rules and the identity even where their fee limits add up to more; 0.01 doesn't", () => {
  const W = "0x" + "a7".repeat(20), B = "0x" + "b5".repeat(20);
  const P = { keyType: 6, keyAddress: W, rpId: "localhost" };
  const code = { keyType: 5, keyAddress: B };
  // fee limits of 0.06 each: 0.12 in all, above 0.1
  const big = (6n * ONE / 100n).toString();
  const d1 = draftOf({ ...API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: P, newSigners: [code], batch: 2, body: { version: 2, members: [], nodes: [] } }), maxFee: big });
  const d2 = draftOf({ ...API.draftRequest({ op: API.OP.IDENTITY_CREATE, wallet: W, signer: P, cosigners: [code], batch: 2, nonce: "8", body: { legacyId: null, handle: "", profileDocCid: "0x" } }), maxFee: big });
  const need = API.reservationOf(d1, LIVE, 2) + API.reservationOf(d2, LIVE, 2);
  assert.ok(API.maxFeeOf(d1) + API.maxFeeOf(d2) > ONE / 10n, "the fee limits add up to more than 0.1");
  assert.ok(need <= ONE / 10n, `0.1 covers what the chain holds back (${need})`);
  assert.ok(need > ONE / 100n, `0.01 doesn't (${need})`);
  // never above a fee limit; no base fees read: the fee limit itself
  const small = draftOf({ ...API.draftRequest({ op: API.OP.IDENTITY_CREATE, wallet: W, signer: P, cosigners: [code], body: { legacyId: null, handle: "", profileDocCid: "0x" } }), maxFee: "1000" });
  assert.equal(API.reservationOf(small, LIVE, 2), 1000n);
  assert.equal(API.reservationOf(d1, null, 2), API.maxFeeOf(d1));
  assert.equal(API.reservationOf(d1, { base: [] }, 2), API.maxFeeOf(d1));
});

test("the 0x0305 refusal in plain words, on every screen", () => {
  assert.equal(API.refusalWords({ data: { error: { message: "0x0305 FEE_UNCOVERED" } } }), "This wallet doesn't hold enough $fake6529 for the fee yet. Nothing was sent or charged.");
  assert.equal(API.feeUncovered({ data: { error: { message: "0x0305 FEE_UNCOVERED" } } }), true);
  assert.equal(API.feeUncovered({ data: { error: { message: "0x0212 SIGNER_THRESHOLD" } } }), false);
});

test("the words while the wallet is short: what it needs, who can send it, the address; no drip or paid fees promised", () => {
  assert.equal(Wd.WAITING_FIRST, "Waiting for your first $fake6529 to arrive…");
  assert.equal(Wd.ANYONE_SENDS, "Anyone who has $fake6529 can send it to this address.");
  // rounded up, so it never reads less than it is
  assert.equal(Wd.needFirst(25n * ONE / 1000n), "This wallet needs at least 0.03 $fake6529 for its first fees. Send some to this address, then approve.");
  assert.equal(Wd.FRESH_CODE, "This is your wallet's recovery code from now on. Keep any older recovery sheets until this wallet's page shows its rules; after that they won't work and you can throw them away.");
  for (const t of [Wd.WAITING_FIRST, Wd.ANYONE_SENDS, Wd.needFirst(ONE), Wd.SENT_WHEN_COVERED, Wd.FRESH_CODE]) assert.doesNotMatch(t, /drip|faucet|sponsor|free|we'll send|6529\.io/i, t);
});

// ---------------------------------------------------------------- the sign-up's approval
test("nothing arrived: Approve stays off, the page says it's waiting and where to send, and nothing is sent", async () => {
  const au = authenticator(7101n);
  const { sent } = wallet({ spendable: "0" });
  const S = await newcomer(au, { ...CHAIN, fees: LIVE });
  await typeCode(S);
  assert.equal(S.wl.flow.su.drafts.length, 2, "drafted");
  const t = words(S);
  assert.ok(t.includes("Waiting for your first $fake6529 to arrive…"), t);
  assert.match(t, /This wallet needs at least [0-9.]+ \$fake6529 for its first fees\. Send some to this address, then approve\./);
  assert.ok(t.includes("Anyone who has $fake6529 can send it to this address."));
  assert.ok(t.includes(Wd.groupedCase(au.kept.keyAddress)), "the address");
  assert.notEqual(approveOf(S).getAttribute("disabled"), null, "Approve is off");
  approveOf(S).click();
  await settle();
  assert.equal(au.calls.length, 0, "no prompt");
  assert.equal(ops(sent, API.SUBMIT).length, 0, "nothing sent");
});

test("0.01 arrived at the live base fees: still short, the amount needed shown; 0.1 arrived: Approve opens and both go back to back", async () => {
  const au = authenticator(7102n);
  const { sent, st } = wallet({ spendable: (ONE / 100n).toString() });
  const S = await newcomer(au, { ...CHAIN, fees: LIVE });
  await typeCode(S);
  let t = words(S);
  assert.match(t, /This wallet needs at least [0-9.]+ \$fake6529 for its first fees\./);
  assert.ok(t.includes("0.01 $fake6529 arrived."));
  assert.doesNotMatch(t, /Waiting for your first/);
  assert.notEqual(approveOf(S).getAttribute("disabled"), null, "Approve is off at 0.01");
  st.spendable = (ONE / 10n).toString();
  await look(S);
  t = words(S);
  assert.doesNotMatch(t, /This wallet needs at least/);
  assert.equal(approveOf(S).getAttribute("disabled"), null, "Approve is on at 0.1");
  approveOf(S).click();
  await settle();
  assert.equal(au.calls.length, 1, "one prompt");
  const subs = ops(sent, API.SUBMIT);
  assert.deepEqual(subs.map((b) => b.signatures.map((x) => [x.role, x.keyType])), [[[0, 6], [6, 5]], [[0, 6], [2, 5]]], "the rules, then the identity");
  assert.equal(sent.filter(([p]) => p.startsWith(`${API.ID_API}/tx/`)).length, 0, "back to back: no wait for a block between them");
  assert.equal(S.wl.flow.su, null, "the sign-up is over");
});

test("a stale look says covered but a fresh read is short: the signed pair is kept, nothing is sent, and it goes once enough arrives", async () => {
  const au = authenticator(7103n);
  const { sent, st } = wallet({ spendable: (ONE / 10n).toString() });
  const S = await newcomer(au, { ...CHAIN, fees: LIVE });
  await typeCode(S);
  st.spendable = "1000";
  approveOf(S).click();
  await settle();
  assert.equal(au.calls.length, 1);
  assert.equal(ops(sent, API.SUBMIT).length, 0, "nothing sent on a short read");
  assert.ok(S.wl.flow.su.held, "kept");
  assert.ok(words(S).includes(Wd.SENT_WHEN_COVERED));
  st.spendable = (ONE / 10n).toString();
  await look(S);
  assert.equal(ops(sent, API.SUBMIT).length, 2, "sent once covered");
  assert.equal(au.calls.length, 1, "no second prompt");
});

test("a 0x0305 refusal keeps the signed rules and identity: the words, then the same signatures sent once enough arrives; no second prompt, no code again", async () => {
  const au = authenticator(7104n);
  let refusals = 1;
  const { sent, st } = wallet({ spendable: (ONE / 10n).toString(), refuse: (b) => (b.signatures.length === 2 && b.signatures[1].role === 6 && refusals-- > 0 ? "0x0305 FEE_UNCOVERED" : null) });
  const S = await newcomer(au, { ...CHAIN, fees: LIVE });
  await typeCode(S);
  approveOf(S).click();
  await settle();
  const F = S.wl.flow.su;
  assert.equal(ops(sent, API.SUBMIT).length, 1, "the rules, refused; the identity not sent");
  assert.equal(S.wl.msg[1], "This wallet doesn't hold enough $fake6529 for the fee yet. Nothing was sent or charged.");
  assert.ok(F.held && F.code, "the signed pair and the code kept");
  assert.equal(F.step, 6, "no code typed again");
  assert.notEqual(approveOf(S).getAttribute("disabled"), null, "no second Approve while the pair waits");
  const first = ops(sent, API.SUBMIT)[0];
  await look(S);
  const subs = ops(sent, API.SUBMIT);
  assert.equal(subs.length, 3, "the rules again, then the identity");
  assert.deepEqual(subs[1], first, "the same signed rules");
  assert.equal(au.calls.length, 1, "no second prompt");
  assert.equal(S.wl.flow.su, null, "the sign-up is over");
  void st;
});

test("Finish setting up with no rules on the chain: one new code, the older sheets void, and the same gate", async () => {
  const au = authenticator(7105n);
  NAV(au);
  const { sent } = wallet({ spendable: "0", chainIdentity: "0x" + "1d".repeat(32) });
  const a = au.kept.keyAddress.toLowerCase();
  store.clear();
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [{ address: a, handle: null, signers: [au.kept], activity: [], startedMs: NOW }], pending: { address: a, startedMs: NOW } }));
  const S = { path: "/wallet/new", chain: { ...CHAIN, fees: LIVE }, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  press(WL.walletPage(S, A), "Finish it");
  await settle();
  const F = S.wl.flow.su;
  assert.equal(F.step, 4, "a new recovery code");
  assert.ok(words(S).includes(Wd.FRESH_CODE), "the older sheets void, said plainly");
  // the new code typed back: the rules alone (the identity is on the chain), behind the same gate
  F.step = 5;
  F.raw = Uint8Array.from(RAW);
  await typeCode(S);
  assert.deepEqual(ops(sent, API.DRAFT).map((r) => r.opType), [API.OP.POLICY_SET]);
  assert.ok(words(S).includes("Waiting for your first $fake6529 to arrive…"));
  assert.notEqual(approveOf(S).getAttribute("disabled"), null, "Approve is off until enough arrives");
});
