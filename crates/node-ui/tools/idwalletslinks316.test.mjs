// Where the identity page's Wallets and money section sends its actions,
// as today's screens take them: Send on one wallet opens Send from that
// wallet (send.js), Daily limit on a wallet app's wallet opens its step
// for that wallet (wallet.js protect), and Lost access?'s "I made a wallet
// on this computer before" opens the find step, in the app's window too.
//
//   node --test crates/node-ui/tools/idwalletslinks316.test.mjs
//
// IDW_ASSETS=<a folder of assets> runs it against another release's page:
// against the one before this change, every test here fails.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import { CHAIN, NOW } from "./walletdraft.mjs";

const { store } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
Object.defineProperty(globalThis, "navigator", { get: () => ({ userAgent: WINDOWS, credentials: { create: async () => null, get: async () => null }, clipboard: { writeText: async () => {} } }), configurable: true });
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });

const DIR = process.env.IDW_ASSETS ? pathToFileURL(process.env.IDW_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const WL = await import(DIR + "wallet.js");
const SD = await import(DIR + "send.js");

Date.now = () => NOW;
const A = { rerender() {}, go() {}, flash() {} };
// Every wallet here is made up.
const MINE = "0x" + "a1".repeat(20), OTHER = "0x" + "5e".repeat(20);
const session = (app = false) => ({ app, admin: true, reads: true, mode: "node", network: "devnet", wallets: { wallets: [] } });
function open(path, o = {}) {
  store.clear();
  globalThis.location.search = o.search || "";
  globalThis.location.hash = o.hash || "";
  const S = { path, chain: CHAIN, session: session(!!o.app), now: () => NOW / 1000 };
  WL.resetWallet(S);
  return S;
}

test("Send on one of the identity's wallets opens Send from that wallet", () => {
  const S = open("/transactions/send", { search: `?from=${MINE.toUpperCase().replace("0X", "0x")}` });
  S.awards = { account: OTHER };
  try { SD.sendPage(S, A, null); } catch (_) { /* the rest of the form needs reads this test doesn't make */ }
  assert.equal(S.send && S.send.from, MINE);
  // anything but an address is left alone
  const T = open("/transactions/send", { search: "?from=northlight" });
  T.awards = { account: OTHER };
  try { SD.sendPage(T, A, null); } catch (_) { /* as above */ }
  assert.ok(!(T.send && T.send.from));
});

test("Daily limit on a wallet app's wallet wants that wallet when the wallet app connects", () => {
  const S = open("/wallet/protect", { search: `?wallet=${MINE}` });
  try { WL.walletPage(S, A); } catch (_) { /* drawn far enough */ }
  assert.equal(S.wl.flow.protect.expect, MINE);
  const T = open("/wallet/protect");
  try { WL.walletPage(T, A); } catch (_) { /* as above */ }
  assert.ok(!T.wl.flow.protect.expect);
});

test("Lost access?'s find step opens as itself in the app's window too", () => {
  const S = open("/wallet/new", { app: true, hash: "#find" });
  const t = textOf(WL.walletPage(S, A).main);
  assert.match(t, /Find your wallet/);
  assert.match(t, /Windows Hello can't find your wallet inside this window, so this step opens in your browser\./);
  // without the #find, the window's page is as before
  const T = open("/wallet/new", { app: true });
  assert.doesNotMatch(textOf(WL.walletPage(T, A).main), /Find your wallet/);
});

test("Open this wallet on a wallet this computer remembers second opens that wallet's own page", () => {
  const made = { address: OTHER, handle: null, signers: [{ keyType: 6, keyAddress: "0x" + "9a".repeat(20), label: "This computer", rpId: "localhost", createdMs: NOW }], recipients: [] };
  const app = { address: MINE, handle: null, signers: [{ keyType: 1, keyAddress: MINE, label: "Rabby" }, { keyType: 5, keyAddress: "0x" + "c0".repeat(20), label: "Recovery code" }], recipients: [] };
  const S = open("/wallet/home", { search: `?wallet=${MINE}` });
  S.session.wallets = { wallets: [made, app] };
  WL.resetWallet(S);
  try { WL.walletPage(S, A); } catch (_) { /* drawn far enough */ }
  assert.equal(S.wl.mem.wallets[0].address.toLowerCase(), MINE, "the wallet the link names is the one the pages show");
  // a wallet this computer doesn't remember: the list as it was
  const T = open("/wallet/home", { search: `?wallet=0x${"77".repeat(20)}` });
  T.session.wallets = { wallets: [made, app] };
  WL.resetWallet(T);
  try { WL.walletPage(T, A); } catch (_) { /* as above */ }
  assert.equal(T.wl.mem.wallets[0].address.toLowerCase(), OTHER);
});
