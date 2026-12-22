// The Protect page's harness for protect312.test.mjs and its button's
// tests: a page with a made-up MetaMask (window.ethereum) and a node that
// drafts as chain-api does, takes the submit, and answers the wallet's read
// at the head as each test says. Every wallet and figure is made up.

import assert from "node:assert/strict";
import { installDom, all, textOf } from "./dom.mjs";
import { honestDraft, CHAIN, NOW } from "./walletdraft.mjs";

export const { store } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";

export const C = await import("../assets/chain.js");
export const K = await import("../assets/passkey.js");
export const API = await import("../assets/wallet-api.js");
export const R = await import("../assets/wallet-rules.js");
export const Wd = await import("../assets/wallet-words.js");
export const WL = await import("../assets/wallet.js");
export { all, textOf, NOW };

Date.now = () => NOW;
export const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
export const MM = "0x" + "4d".repeat(20);
const SIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1b";
export const A = { rerender() {}, go() {}, flash() {} };
export const buttons = (S) => all(WL.walletPage(S, A).main, "button").map((x) => textOf(x).trim());
export const press = (S, label) => { const b = all(WL.walletPage(S, A).main, "button").find((x) => textOf(x).trim() === label); assert.ok(b, `a ${label} button`); b.click(); };
export const words = (S) => textOf(WL.walletPage(S, A).main);
// The rules a block holds for MM once protected (any recovery code's).
export const RULES = R.twoSignerPolicy([MM], "0x" + "5e".repeat(20));
export const WALLET_READ = `${API.WALLETS}/${MM}?at=head`;

// The node. `o.wallet`: the wallet's read at the head, [status, data]
// (else 404: no rules). `asks` counts what MetaMask was asked.
export function node(o = {}) {
  const sent = [];
  const asks = { connect: 0, sign: 0 };
  globalThis.window.ethereum = { request: async ({ method }) => { if (method === "eth_requestAccounts") { asks.connect++; return [MM]; } asks.sign++; return SIG; } };
  globalThis.fetch = async (path, q = {}) => {
    const body = q.body ? JSON.parse(q.body) : null;
    sent.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) return reply(200, { data: honestDraft(body, {}, C.eip712Digest) });
    if (path === API.SUBMIT) return reply(200, { data: { txId: "0x" + "00".repeat(32) } });
    if (path === WALLET_READ && o.wallet) return reply(...o.wallet);
    return reply(404, {});
  };
  return { sent, asks };
}
// Protect MetaMask's wallet MM: connect, the code shown, typed back,
// approved. Then the home page, the node reading no rules for it yet.
export async function protectIt() {
  store.clear();
  const n = node();
  const S = { path: "/wallet/protect", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  press(S, "Set a daily limit");
  await settle();
  const raw = S.wl.flow.protect.raw;
  press(S, Wd.SIGNUP.written);
  approve(S, raw);
  await settle();
  const rec = (API.walletOf(S.wl.mem, MM).activity || [])[0];
  S.path = "/wallet";
  S.wl.reads[MM] = { known: true, balance: "0", policy: null, lock: null, pending: null };
  return { S, rec, ...n };
}
// The code typed back and Approve pressed, on the one page drawn.
export const approve = (S, raw) => {
  const v = WL.walletPage(S, A).main;
  all(v, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code").value = K.recoveryShown(K.recoveryCode(raw));
  const b = all(v, "button").find((x) => textOf(x).trim() === "Approve in Your wallet app");
  assert.ok(b, "an Approve button");
  b.click();
};
export const record = (S) => (API.walletOf(S.wl.mem, MM).activity || [])[0];
// The page's reads once: `tx(id)` the transaction's answer (null: 404),
// `wallet` the wallet's read at the head, [status, data] (else unanswered).
export const look = (S, o = {}) => WL.walletReads(S, (key, path, ttl, ok, bad) => {
  const m = /\/tx\/(0x[0-9a-f]{64})$/.exec(path);
  if (m && o.tx) { const s = o.tx(m[1]); if (s) ok({ data: { txId: m[1], ...s } }); else bad({ status: 404 }); return; }
  if (path === WALLET_READ && o.wallet) { const [status, data] = o.wallet; if (status < 400) ok(data); else bad({ status }); }
});
// At `t`, for `f`.
export function at(t, f) { const was = Date.now; Date.now = () => t; try { return f(); } finally { Date.now = was; } }
export async function atAsync(t, f) { const was = Date.now; Date.now = () => t; try { return await f(); } finally { Date.now = was; } }
// The Protect page again, from its start.
export function protectPage(S) { S.path = "/wallet/protect"; S.wl.flow.protect = null; S.wl.msg = null; }
