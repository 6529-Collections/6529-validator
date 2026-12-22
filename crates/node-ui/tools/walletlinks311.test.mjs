// Release 0.31.1: the links between two people's Wallet tabs ask only for
// the changes the tab makes. A recovery contact's reply link (Add a
// recovery contact) is checked for its kind of change, its version, the
// wallet itself rather than an identity, the lane and its signers, not
// only its body and its first signer; a request link for this computer's
// approval (a recovery, a new recovery code) likewise. The draft of either
// is then checked whole (walletdraft311.test.mjs).
//
//   node --test crates/node-ui/tools/walletlinks311.test.mjs
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs it against another
// release's page: against 0.31.0's, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import { honestDraft, CHAIN, NOW } from "./walletdraft.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: async () => null } }, configurable: true });

const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const R = await import(DIR + "wallet-rules.js");
const WL = await import(DIR + "wallet.js");
const K = await import(DIR + "passkey.js");

const W = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20), BEN = "0x" + "c3".repeat(20), NEWP = "0x" + "e5".repeat(20), FRESH = "0x" + "d4".repeat(20);
const ID = "0x" + "61".repeat(32);
const me = { keyType: 6, keyAddress: BEN, rpId: "localhost" };
const reply = (o = {}) => ({ ...WL.contactRequest({ wallet: W, kt: 6, ka: W }, R.twoSignerPolicy([W], B), me, NOW), ...o });
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
function node() {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const ok = (data) => ({ ok: true, status: 200, json: async () => data });
    if (path === API.DRAFT) return ok({ data: honestDraft(body, {}, C.eip712Digest) });
    return ok({});
  };
  return sent;
}

// ---------------------------------------------------------------- the reply link (Add a recovery contact)
test("must fail on 0.31.0: a reply asks for the wallet's own rules, on the everyday lane, signed as this page asked", () => {
  assert.ok(WL.replyAsks(reply(), W, B, BEN), "Ben's honest reply");
  assert.ok(WL.replyAsks(WL.contactRequest({ wallet: W, kt: 1, ka: W }, R.twoSignerPolicy([W], B), me, NOW), W, B, BEN), "drafted for MetaMask");
  const no = [
    ["for an identity", reply({ principal: ID })],
    ["on a safety lane", reply({ nonceLane: API.LANE.SAFETY })],
    ["a recovery", reply({ opType: API.OP.RECOVERY_START })],
    ["opVersion 1", reply({ opVersion: 1 })],
    ["another wallet", reply({ signer: NEWP })],
    ["another co-signer", reply({ cosigners: [{ signer: NEWP, keyType: 5 }] })],
    ["a second co-signer", reply({ cosigners: [...reply().cosigners, { signer: NEWP, keyType: 6 }] })],
    ["no co-signer", reply({ cosigners: [] })],
    ["another new signer", reply({ newSigners: [{ signer: NEWP, keyType: 6 }] })],
    ["a second new signer", reply({ newSigners: [...reply().newSigners, { signer: FRESH, keyType: 5 }] })],
  ];
  for (const [what, req] of no) assert.ok(!WL.replyAsks(req, W, B, BEN), what);
});

test("must fail on 0.31.0: a reply link for an identity is refused before anything is drafted", async () => {
  // the wallet as this browser made it: this computer's passkey and its code
  const RAW = Uint8Array.from({ length: 16 }, (_, i) => 11 * i + 4);
  const CODE = API.codeSigner(RAW).keyAddress;
  const mem = { address: W, handle: null, signers: [{ keyType: 6, keyAddress: W, label: "This computer", credentialId: "0909", x: "0x1", y: "0x2", rpId: "localhost" }, { keyType: 5, keyAddress: CODE, label: "Recovery code" }], codeCheckedMs: NOW, activity: [] };
  const S = { path: "/wallet/contact", chain: CHAIN, session: { wallets: { wallets: [mem] } }, now: () => NOW / 1000 };
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [mem] }));
  WL.resetWallet(S);
  const AA = { rerender() {}, go() {}, flash() {} };
  WL.walletPage(S, AA);
  const policy = R.twoSignerPolicy([W], CODE);
  S.wl.reads[W] = { known: true, balance: "1", policy, lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  const honestReply = WL.contactRequest({ wallet: W, kt: 6, ka: W }, policy, me, NOW);
  const req = WL.pinned({ ...honestReply, principal: ID }, honestDraft(honestReply, {}, C.eip712Digest));
  S.wl.flow.contact = { name: "Ben", answer: WL.encodeAsk({ v: 1, ask: "contact-yes", req, txId: "0x" + "11".repeat(32), contact: { keyType: 6, keyAddress: BEN }, sig: { keyType: 6, sig: "0x00", proof: "0x00" } }) };
  const sent = node();
  const v = WL.walletPage(S, AA);
  const box = all(v.main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code");
  box.value = K.recoveryCode(RAW);
  all(v.main, "button").find((x) => textOf(x).trim() === "Approve").click();
  await settle();
  assert.equal(sent.filter(([p]) => p === API.DRAFT).length, 0, "nothing drafted");
  assert.equal(S.wl.msg[1], "Their reply link asks for a different change from adding them. Nothing was sent.");
});

// ---------------------------------------------------------------- a request for this computer's approval
const asks = {
  recovery: API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: { keyType: 5, keyAddress: B }, cosigners: [me], newSigners: [{ keyType: 6, keyAddress: NEWP, rpId: "localhost" }], lane: API.LANE.SAFETY, expiresAt: NOW + 23 * 3_600_000, body: { ...R.defaultPolicy([NEWP], B, BEN), starters: 0b110 } }),
  "the contact alone": API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: me, newSigners: [{ keyType: 6, keyAddress: NEWP, rpId: "localhost" }, { keyType: 5, keyAddress: FRESH }], lane: API.LANE.SAFETY, expiresAt: NOW + 23 * 3_600_000, body: { ...R.defaultPolicy([NEWP], FRESH, BEN), starters: 0b100 } }),
  "a new recovery code": API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: { keyType: 6, keyAddress: W, rpId: "localhost" }, cosigners: [me], newSigners: [{ keyType: 5, keyAddress: FRESH }], lane: API.LANE.EVERYDAY, expiresAt: NOW + 23 * 3_600_000, body: R.defaultPolicy([W], FRESH, BEN) }),
};
test("must fail on 0.31.0: this computer approves only the request links the Wallet tab makes", () => {
  for (const [what, req] of Object.entries(asks)) assert.ok(WL.cosignAsks(req), what);
  const rec = asks.recovery;
  for (const [what, req] of [["for an identity", { ...rec, principal: ID }], ["on the everyday lane", { ...rec, nonceLane: 0 }], ["opVersion 1", { ...rec, opVersion: 1 }], ["a payment", { ...rec, opType: API.OP.BALANCE_TRANSFER }], ["a lock", { ...rec, opType: API.OP.WALLET_LOCK, opVersion: 1 }], ["new rules on a safety lane", { ...asks["a new recovery code"], nonceLane: API.LANE.SAFETY }], ["nothing", null]]) {
    assert.ok(!WL.cosignAsks(req), what);
  }
});

test("must fail on 0.31.0: a recovery request link for an identity shows no Approve", () => {
  const cur = R.defaultPolicy([W], B, BEN);
  const page = (req) => {
    const S = { path: "/wallet/join", chain: CHAIN, session: {}, now: () => NOW / 1000 };
    // this computer agreed to help W's owner
    window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [], helps: [{ wallet: W, handle: null, name: "Alice", agreedMs: NOW, keyAddress: BEN }] }));
    WL.resetWallet(S);
    globalThis.location.hash = "#" + WL.encodeAsk({ v: 1, ask: "cosign", owner: null, req, txId: "0x" + "11".repeat(32), sigs: [], need: { role: API.ROLE.COSIGNER, keyAddress: BEN } });
    const AA = { rerender() {}, go() {}, flash() {} };
    WL.walletPage(S, AA);
    S.wl.flow.cosign = { cur };
    return all(WL.walletPage(S, AA).main, "button").map((b) => textOf(b).trim());
  };
  assert.ok(page(asks.recovery).includes("Approve"), "the honest recovery link");
  assert.ok(!page({ ...asks.recovery, principal: ID }).includes("Approve"), "one for an identity");
  assert.ok(!page({ ...asks.recovery, nonceLane: 0 }).includes("Approve"), "one on the everyday lane");
  globalThis.location.hash = "";
});
