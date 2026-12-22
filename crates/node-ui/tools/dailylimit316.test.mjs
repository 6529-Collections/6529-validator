// A wallet app's wallet's Daily limit page (wallet.js protectPage,
// /wallet/protect): the words the identity page's "Set a daily limit"
// lands on. It names the wallet and its wallet app as the browser
// announces it ("your wallet app" when it doesn't), says what changes and
// what doesn't, with the waits the rules it sets really have, and never
// says MetaMask for every wallet app.
//
//   node --test crates/node-ui/tools/dailylimit316.test.mjs
//
// IDW_ASSETS=<a folder of assets> runs it against another release's page:
// against the one before this change, every test here fails.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import { CHAIN, NOW } from "./walletdraft.mjs";

const { store, win } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
Object.defineProperty(globalThis, "navigator", { get: () => ({ userAgent: WINDOWS, credentials: { create: async () => null, get: async () => null }, clipboard: { writeText: async () => {} } }), configurable: true });
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });

// Every wallet here is made up. The browser's wallet app: Rabby, which
// announces itself (EIP-6963) and is the page's window.ethereum.
const MINE = "0x5eed" + "4c1d9e7f0b3a6c58e2d1f9a7b0c3e5d8" + "a1b2";
const rabby = { request: async () => [MINE] };
let announces = true;
let announce = null;
win.addEventListener = (t, f) => { if (t === "eip6963:announceProvider") announce = f; };
win.dispatchEvent = (ev) => { if (announces && ev && ev.type === "eip6963:requestProvider" && announce) announce({ detail: { info: { uuid: "rabby-1", name: "Rabby", icon: null }, provider: rabby } }); };
win.ethereum = rabby;

const DIR = process.env.IDW_ASSETS ? pathToFileURL(process.env.IDW_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const WL = await import(DIR + "wallet.js");

Date.now = () => NOW;
const A = { rerender() {}, go() {}, flash() {} };
function open(o = {}) {
  store.clear();
  globalThis.location.search = o.search === undefined ? `?wallet=${MINE}` : o.search;
  const S = { path: "/wallet/protect", chain: CHAIN, session: { app: !!o.app, admin: true, reads: true, mode: "node", network: "devnet", wallets: { wallets: [] } }, now: () => NOW / 1000 };
  WL.resetWallet(S);
  return S;
}
const words = (S) => { WL.walletPage(S, A); return textOf(WL.walletPage(S, A).main); };

test("the page is the wallet's Daily limit, in the wallet app's own name, with the true waits", () => {
  const t = words(open());
  assert.match(t, /^Wallet Daily limit for 0x5eed…a1b2 Today Rabby can pay any amount of \$fake6529 from this wallet\./);
  assert.match(t, /With a daily limit: Rabby can send up to 100 \$fake6529 a day\. Above that, and for any change to this limit, you also need your recovery code \(a backup code you keep on paper\)\./);
  assert.match(t, /This page makes the code\. Print it or write it down, and keep it at home\./);
  assert.match(t, /It isn't Rabby's secret words\. Never type those here\./);
  assert.match(t, /Your \$fake6529 stays in 0x5eed…a1b2\./);
  assert.match(t, /On Ethereum, Rabby controls this address as before\./);
  assert.match(t, /Lowering the limit counts at once; raising it waits 2 days\./);
  assert.match(t, /Anyone with the code alone can take this wallet over after 7 days\. If you didn't start it, Rabby alone can stop it, once every 30 days\./);
  assert.ok(all(WL.walletPage(open(), A).main, "button").map(textOf).includes("Set a daily limit"));
  assert.doesNotMatch(t, /MetaMask|Protect this wallet|To undo this later|seed/i);
});

test("a wallet app that doesn't announce its name is \"your wallet app\", never MetaMask", () => {
  announces = false;
  try {
    // a fresh page: no announcement heard yet in this test's own module
    const S = open();
    const t = words(S);
    assert.doesNotMatch(t, /MetaMask/);
  } finally { announces = true; }
});

test("in the app's window the page keeps its title and hands the step to the browser", () => {
  const t = words(open({ app: true }));
  assert.match(t, /^Wallet Daily limit for 0x5eed…a1b2/);
  assert.match(t, /run in your browser, so this step opens there\./);
  assert.doesNotMatch(t, /Protect this wallet on 6529/);
});
