// Release 0.31.1: the sign-up's "I already use MetaMask" link opens the
// protect page (/wallet/protect) while a wallet's sign-up on this computer
// is unfinished, and a protect visit, or a protect, leaves that sign-up as
// it was: the same wallet, Finish still offered, nothing made for it, its
// stored record unchanged.
//
//   node --test crates/node-ui/tools/walletprotect311.test.mjs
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
Date.now = () => NOW;

const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const WL = await import(DIR + "wallet.js");
const P256 = await import(DIR + "p256.js");
const K = await import(DIR + "passkey.js");

const KEY = "6529.wallets.v1";
const MM = "0x" + "4d".repeat(20);
const PROTECT = "Daily limit";
const STARTED = NOW - 3_600_000;
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const press = (v, label) => { const b = all(v.main, "button").filter((x) => textOf(x).trim() === label).pop(); assert.ok(b, `a ${label} button`); b.click(); };
const inputOf = (v, label) => all(v.main, "input").find((x) => x.getAttribute("aria-label") === label);

// The passkey a sign-up saved before its page closed, and every passkey
// this browser is asked to make.
const made = [];
Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => { made.push(1); return null; }, get: async () => null } }, configurable: true });
const q = P256.publicOf(7n);
const KEPT = { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, K.keyDesc6(q, 1, "localhost")).toLowerCase(), rpId: "localhost", label: "This computer" };
const PENDING = { address: KEPT.keyAddress, startedMs: STARTED };
const SIGNUP = { address: KEPT.keyAddress, handle: null, signers: [KEPT], startedMs: STARTED, activity: [] };

// The node: drafts honestly and takes what is sent; MetaMask answers.
function node() {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) return reply(200, { data: honestDraft(body, {}, C.eip712Digest) });
    if (path === API.SUBMIT) return reply(200, { data: { txId: "0x" + "00".repeat(32) } });
    if (String(path).startsWith("/api/v1/chain/account/")) return reply(200, { spendable: "1000" });
    return reply(200, {});
  };
  return sent;
}
function metamask() {
  const asked = [];
  globalThis.window.ethereum = { request: async (o) => { asked.push(o.method); return o.method === "eth_requestAccounts" ? [MM] : "0x" + "ab".repeat(64) + "1b"; } };
  return asked;
}
// This computer with a sign-up that saved its passkey and then closed,
// before its approval.
function pendingAt(path, go = []) {
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [SIGNUP], pending: PENDING }));
  made.length = 0;
  const S = { path, chain: CHAIN, session: {}, now: () => NOW / 1000 };
  const A = { rerender() {}, go(p) { go.push(p); }, flash() {} };
  WL.resetWallet(S);
  return { S, A };
}
const stored = () => window.localStorage.getItem(KEY);

test("must fail on 0.31.0: with a sign-up unfinished, or no wallet yet, the MetaMask link opens the protect page", () => {
  node();
  metamask();
  const { S, A } = pendingAt("/wallet");
  const home = WL.walletPage(S, A);
  const t = textOf(home.main);
  assert.match(t, /Finish it/, "the unfinished sign-up first");
  const link = all(home.main, "a").find((x) => /I already use a wallet app/.test(textOf(x)));
  assert.ok(link, "the MetaMask link");
  assert.equal(link.getAttribute("href"), "/wallet/protect");
  S.path = "/wallet/protect";
  const v = textOf(WL.walletPage(S, A).main);
  assert.match(v, new RegExp(PROTECT));
  assert.match(v, /Set a daily limit/);
  assert.doesNotMatch(v, /Finish it/);
  // and with no wallet on this computer yet
  window.localStorage.removeItem(KEY);
  const none = { path: "/wallet/protect", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  assert.match(textOf(WL.walletPage(none, A).main), new RegExp(PROTECT));
  delete globalThis.window.ethereum;
});

test("must fail on 0.31.0: a protect visit leaves the unfinished sign-up as it was", async () => {
  const sent = node();
  metamask();
  const { S, A } = pendingAt("/wallet");
  WL.walletPage(S, A);
  const su = structuredClone(S.wl.flow.su);
  const before = stored();
  S.path = "/wallet/protect";
  assert.match(textOf(WL.walletPage(S, A).main), new RegExp(PROTECT));
  // the protect page's state is its own: the sign-up's is untouched
  assert.deepEqual(S.wl.flow.protect, { step: 1 });
  assert.deepEqual(S.wl.flow.su, su);
  // back on the Wallet tab: the same sign-up, Finish still offered
  S.path = "/wallet";
  const v = WL.walletPage(S, A);
  assert.match(textOf(v.main), /You started a wallet on .*\. Finish it\./);
  assert.deepEqual(S.wl.mem.pending, PENDING);
  assert.equal(S.wl.mem.wallets[0].address, PENDING.address);
  // nothing made or saved for it
  assert.equal(made.length, 0, "a passkey was made");
  assert.equal(S.wl.flow.su.raw, undefined, "a recovery code was made");
  assert.equal(stored(), before, "the stored record changed");
  assert.equal(sent.filter(([p]) => p === "/api/v1/ui" || p === API.DRAFT || p === API.SUBMIT).length, 0);
  // Finish goes on with the passkey saved before, at the same address, once
  // it has read that the chain holds no rules of an earlier try
  press(v, "Finish it");
  await settle();
  assert.equal(S.wl.flow.su.step, 4);
  assert.equal(S.wl.flow.su.pk.keyAddress, PENDING.address);
  assert.equal(made.length, 0, "Finish made a passkey");
  delete globalThis.window.ethereum;
});

test("must fail on 0.31.0: protecting a MetaMask wallet with a sign-up unfinished keeps that sign-up, and the Wallet tab returns to it", async () => {
  const sent = node();
  const asked = metamask();
  const go = [];
  const { S, A } = pendingAt("/wallet/protect", go);
  press(WL.walletPage(S, A), "Set a daily limit");
  await settle();
  assert.equal(S.wl.flow.protect.step, 2);
  press(WL.walletPage(S, A), "I've written it down");
  const v = WL.walletPage(S, A);
  inputOf(v, "Your recovery code").value = K.recoveryCode(S.wl.flow.protect.raw);
  press(v, "Approve in Your wallet app");
  await settle();
  assert.deepEqual(asked, ["eth_requestAccounts", "eth_signTypedData_v4"]);
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 1, "the protect was sent");
  assert.deepEqual(go, ["/wallet"]);
  // the sign-up survives the protect's own record: in memory and stored
  assert.deepEqual(S.wl.mem.pending, PENDING);
  assert.deepEqual(S.wl.mem.wallets[0], SIGNUP);
  assert.equal(S.wl.mem.wallets[1].address, MM);
  const kept = JSON.parse(stored());
  assert.deepEqual(kept.pending, PENDING);
  // saving writes each wallet's held list, here empty; nothing else of it
  assert.deepEqual(kept.wallets[0], { ...SIGNUP, held: [] });
  assert.equal(made.length, 0, "a passkey was made");
  assert.equal(S.wl.flow.su, undefined, "the sign-up's state was touched");
  // the Wallet tab: the same sign-up, Finish still offered
  S.path = "/wallet";
  const t = textOf(WL.walletPage(S, A).main);
  assert.match(t, /You started a wallet on .*\. Finish it\./);
  assert.doesNotMatch(t, new RegExp(PROTECT));
  delete globalThis.window.ethereum;
});
