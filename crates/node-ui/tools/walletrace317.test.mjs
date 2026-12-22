// The family pack (0.31.7): a wallet flow saves to the identity it began
// under. The sign-up binds the identity the switch picked when it began;
// where the switch picks another while the passkey is being made (in this
// tab or another), the new wallet still lands in the identity that started
// it, in this browser and on the node, and the other identity's record
// gets nothing of it. So too a sign-up taken up again (Finish it) where
// the switch picks another while the chain is read or the node takes its
// rules again.
// Run: node --test crates/node-ui/tools/

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, all, textOf } from "./dom.mjs";
import { CHAIN, NOW } from "./walletdraft.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
Date.now = () => NOW;

const C = await import("../assets/p256.js");
const K = await import("../assets/passkey.js");
const API = await import("../assets/wallet-api.js");
const WL = await import("../assets/wallet.js");
const R = await import("../assets/wallet-rules.js");

const KEY = "6529.wallets.v1";
const PICK = "validator.account";
const FIRST = "0x" + "e1".repeat(20), SECOND = "0x" + "e2".repeat(20);
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const press = (v, label) => { const b = all(v.main, "button").filter((x) => textOf(x).trim() === label).pop(); assert.ok(b, `a ${label} button`); b.click(); };

// create(): held until the test lets it answer, with a passkey whose key
// this test knows
let answer = null;
const asc = (t) => [...new TextEncoder().encode(t)];
const q = C.publicOf(4242n);
const credId = new Array(20).fill(0x6b), aag = new Array(16).fill(0x2a);
const cose = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...C.bytesOf(q[0]), 0x22, 0x58, 0x20, ...C.bytesOf(q[1])];
const ad = [...C.sha256(Uint8Array.from(asc("localhost"))), K.UP | K.UV | K.AT | K.BE, 0, 0, 0, 0, ...aag, 0, credId.length, ...credId, ...cose];
Object.defineProperty(globalThis, "navigator", {
  value: {
    userAgent: "Mozilla/5.0 (Windows NT 10.0)",
    credentials: {
      create: () => new Promise((r) => { answer = () => r({ rawId: Uint8Array.from(credId).buffer, response: { getAuthenticatorData: () => Uint8Array.from(ad).buffer } }); }),
      get: async () => null,
    },
  },
  configurable: true,
});
const posts = [];
// a test's own answers: route(path) gives { status, body, wait } (the
// answer comes once `wait` settles), or null for 200 and {}
let route = () => null;
globalThis.fetch = async (path, o = {}) => {
  const body = o.body ? JSON.parse(o.body) : null;
  if (path === "/api/v1/ui") posts.push(body);
  const r = route(path);
  if (r && r.wait) await r.wait;
  return r ? { ok: r.status < 300, status: r.status, json: async () => r.body || {} } : { ok: true, status: 200, json: async () => ({}) };
};

test("a sign-up begun under one identity saves its new wallet there, though the switch picks another while it waits", async () => {
  window.localStorage.clear();
  const S = {
    path: "/wallet/new", chain: CHAIN, now: () => NOW / 1000, session: {},
    status: { accounts: [{ address: FIRST, wallets: [FIRST] }, { address: SECOND, wallets: [SECOND] }], account: { address: FIRST, wallets: [FIRST] } },
  };
  const A = { go: () => {}, rerender: () => {}, flash: () => {} };
  // begun under the first identity
  press(WL.walletPage(S, A), "Make a wallet with Windows Hello");
  press(WL.walletPage(S, A), "Save a passkey");
  await settle();
  assert.ok(answer, "the passkey is being made");
  // the switch picks the second while it waits
  window.localStorage.setItem(PICK, SECOND);
  assert.equal(API.whose(S), SECOND);
  answer();
  await settle();
  const made = K.keyAddress(6, K.keyDesc6(q, 1, "localhost")).toLowerCase();
  const first = JSON.parse(window.localStorage.getItem(KEY) || "null");
  assert.ok(first && first.wallets.some((w) => w.address === made), "the new wallet is the first identity's");
  assert.equal(first.owner, FIRST);
  assert.equal(first.pending && first.pending.address, made, "its sign-up is the first's to finish");
  const second = JSON.parse(window.localStorage.getItem(`${KEY}.${SECOND}`) || "null");
  assert.ok(!second || !JSON.stringify(second).includes(made), "nothing of it in the second's record");
  assert.ok(posts.length >= 1);
  assert.equal(posts.at(-1).identity, FIRST, "the node is told it is the first's");
  assert.ok(posts.at(-1).wallets.wallets.some((w) => w.address === made));
  // the second's pages show none of it
  assert.ok(!API.loadMemory(S).wallets.some((w) => w.address === made));
  window.localStorage.setItem(PICK, FIRST);
  assert.ok(API.loadMemory(S).wallets.some((w) => w.address === made));
  window.localStorage.clear();
});

// A sign-up begun under the first identity and left with its passkey saved:
// the first's record names it as one to finish (Finish it).
const people = () => ({
  path: "/wallet/new", chain: CHAIN, now: () => NOW / 1000, session: {},
  status: { accounts: [{ address: FIRST, wallets: [FIRST] }, { address: SECOND, wallets: [SECOND] }], account: { address: FIRST, wallets: [FIRST] } },
});
const madeHere = () => K.keyAddress(6, K.keyDesc6(q, 1, "localhost")).toLowerCase();
const stored = (k) => JSON.parse(window.localStorage.getItem(k) || "null");
async function leftUnderFirst(S, A) {
  window.localStorage.clear();
  window.localStorage.setItem(PICK, FIRST);
  route = () => null;
  press(WL.walletPage(S, A), "Make a wallet with Windows Hello");
  press(WL.walletPage(S, A), "Save a passkey");
  await settle();
  answer();
  await settle();
  const first = stored(KEY);
  assert.equal(first.pending && first.pending.address, madeHere(), "the first's sign-up to finish");
  WL.resetWallet(S);
}
// Finish it, under the first identity, then the switch picks the second
// while `held` answers wait; the answers then come.
async function finishThenSwitch(S, A, held) {
  let let_go;
  const wait = new Promise((r) => { let_go = r; });
  const seen = [];
  route = (p) => { const r = held(p); if (r) seen.push(p); return r ? { ...r, wait } : null; };
  press(WL.walletPage(S, A), "Finish it");
  await settle();
  assert.ok(seen.length, "an answer is waited on");
  posts.length = 0;
  window.localStorage.setItem(PICK, SECOND);
  assert.equal(API.whose(S), SECOND);
  let_go();
  await settle();
  route = () => null;
}
// Nothing of the first's wallet in the second's record, here or on the node.
function secondHasNone(made) {
  const second = stored(`${KEY}.${SECOND}`);
  assert.ok(!second || !JSON.stringify(second).includes(made), "nothing of it in the second's record");
  assert.ok(posts.every((p) => p.identity !== SECOND || !JSON.stringify(p).includes(made)), "nor sent to the node as the second's");
}

test("a sign-up taken up again under one identity writes nothing to another picked while the chain is read", async () => {
  const S = people(), A = { go: () => {}, rerender: () => {}, flash: () => {} };
  await leftUnderFirst(S, A);
  const made = madeHere();
  // no rules and no identity on the chain yet
  await finishThenSwitch(S, A, (p) => (p.startsWith("/api/v1/chain/") ? { status: 404 } : null));
  secondHasNone(made);
  assert.equal(stored(KEY).pending.address, made, "still the first's to finish");
  assert.ok(!API.loadMemory(S).wallets.some((w) => w.address === made), "the second's pages show none of it");
  window.localStorage.clear();
});

test("rules an earlier try put on the chain, read while the switch picks another: nothing to the other", async () => {
  const S = people(), A = { go: () => {}, rerender: () => {}, flash: () => {} };
  await leftUnderFirst(S, A);
  const made = madeHere();
  const code = "0x" + "c0".repeat(20);
  const policy = R.twoSignerPolicy([made], code);
  await finishThenSwitch(S, A, (p) => (p === `${API.WALLETS}/${made}?at=head` ? { status: 200, body: { data: { policy } } } : p.startsWith("/api/v1/chain/") ? { status: 404 } : null));
  secondHasNone(made);
  assert.equal(stored(KEY).pending.address, made, "still the first's to finish");
  window.localStorage.clear();
});

test("rules sent again while the switch picks another are recorded for the identity that sent them", async () => {
  const S = people(), A = { go: () => {}, rerender: () => {}, flash: () => {} };
  await leftUnderFirst(S, A);
  const made = madeHere();
  // that try's rules gone and its identity still out: their kept bytes go
  // again as they are (signupGap, resendRules)
  const rulesTx = "0x" + "a7".repeat(32), idTx = "0x" + "b7".repeat(32);
  const first = stored(KEY);
  first.wallets = first.wallets.map((w) => (w.address === made ? { ...w, activity: [
    { kind: "identity", state: "sent", txId: idTx, nonce: "6", until: NOW + 3_600_000, at: NOW - 60_000, sentAt: NOW - 60_000 },
    { kind: "rules", state: "gone", txId: rulesTx, nonce: "5", until: NOW + 3_600_000, at: NOW - 60_000, sentAt: NOW - 60_000, unsigned: "0x01", signatures: ["0x02"] },
  ] } : w));
  window.localStorage.setItem(KEY, JSON.stringify(first));
  WL.walletPage(S, A);
  S.wl.said = { [idTx]: "pending" };
  // the chain read answers at once (no rules, no identity); the node's
  // taking of the rules waits
  await finishThenSwitch(S, A, (p) => (p === API.SUBMIT ? { status: 200, body: { data: { txId: rulesTx } } } : null));
  secondHasNone(made);
  const rec = stored(KEY).wallets.find((w) => w.address === made).activity.find((x) => x.kind === "rules");
  assert.equal(rec.state, "sent", "the first's record of the rules says sent");
  window.localStorage.clear();
});
