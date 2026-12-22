// The Wallet tab in the 6529 Validator app's window. The window shows the
// page at 127.0.0.1, where Windows Hello and Touch ID can't make or use a
// wallet, and it has no wallet apps. So each such step is one button that
// opens that step in the default browser at localhost, signed in by a
// one-time link, with one sentence that says why. The window then waits,
// follows the node's record of this computer's wallets and the chain's
// reads, and moves on by itself once a block has the step's change. A
// browser open at 127.0.0.1 is sent on to localhost in the same tab.
//
//   node --test crates/node-ui/tools/wallethand316.test.mjs
//
// HAND_ASSETS=<a folder of assets> runs it against another release's page:
// against the one before this change, every test here fails.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import { CHAIN, NOW } from "./walletdraft.mjs";

const { store } = installDom();
globalThis.location.hostname = "127.0.0.1";
globalThis.location.port = "3101";
globalThis.location.origin = "http://127.0.0.1:3101";
globalThis.location.hash = "";
const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";
const MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)";
let UA = WINDOWS;
const copied = [];
Object.defineProperty(globalThis, "navigator", { get: () => ({ userAgent: UA, credentials: { create: async () => null, get: async () => null }, clipboard: { writeText: async (t) => { copied.push(t); } } }), configurable: true });

const DIR = process.env.HAND_ASSETS ? pathToFileURL(process.env.HAND_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const API = await import(DIR + "wallet-api.js");
const R = await import(DIR + "wallet-rules.js");
const Wd = await import(DIR + "wallet-words.js");
const WL = await import(DIR + "wallet.js");

let T = NOW;
Date.now = () => T;
const tick = () => new Promise((r) => setTimeout(r, 5));
const settle = async () => { for (let i = 0; i < 4; i++) await tick(); };

// Every wallet and key is made up.
const P = "0x" + "e5".repeat(20), O = "0x" + "0d".repeat(20), C = "0x" + "c3".repeat(20), MM = "0x" + "4d".repeat(20), W0 = "0x" + "a1".repeat(20);
const passkey = (k, createdMs) => ({ keyType: 6, keyAddress: k, label: "This computer", rpId: "localhost", createdMs });

// The node: one-time links (each a new token), and nothing else.
let minted = 0, linkFails = false;
const asked = [];
globalThis.fetch = async (path, o = {}) => {
  const body = o.body ? JSON.parse(o.body) : null;
  asked.push([path, body]);
  if (path === "/api/v1/session/login-url") {
    if (linkFails) return { ok: false, status: 500, json: async () => ({ error: "no" }) };
    minted++;
    return { ok: true, status: 200, json: async () => ({ url: `http://127.0.0.1:3101/login?token=t${minted}${body && body.next ? "&next=" + body.next : ""}` }) };
  }
  return { ok: false, status: 404, json: async () => ({}) };
};

const flashes = [];
const A = { rerender() {}, go() {}, flash(t) { flashes.push(t); } };
// The app's window: its session says so (GET /api/v1/session `app`).
const appSession = (wallets = []) => ({ app: true, admin: true, reads: true, mode: "node", network: "devnet", wallets: { wallets } });
function open(path, session = appSession()) {
  store.clear();
  T = NOW;
  minted = 0;
  const S = { path, chain: CHAIN, session, now: () => T / 1000 };
  WL.resetWallet(S);
  S.signLink = null;
  return S;
}
const main = (S) => WL.walletPage(S, A).main;
// Drawn, the link made ahead, drawn again.
async function drawn(S) { main(S); await settle(); return main(S); }
const opener = (m) => all(m, "a").find((x) => /Open in your browser/.test(textOf(x)));
const press = async (el) => { el.click(); await settle(); };

const WHY = {
  new: "Windows Hello can't make a wallet inside this window, so this step opens in your browser.",
  find: "Windows Hello can't find your wallet inside this window, so this step opens in your browser.",
  lost: "Windows Hello can't add this computer to your wallet inside this window, so this step opens in your browser.",
  protect: "MetaMask, Rabby and other wallet apps run in your browser, so this step opens there.",
};

// ---------------------------------------------------------------- one button per step, its sentence and its address
test("in the app's window, making a wallet is one button that opens /wallet/new at localhost, signed in, and says why", async () => {
  const S = open("/wallet");
  const m = await drawn(S);
  const t = textOf(m);
  assert.ok(t.includes(WHY.new), t);
  const a = opener(m);
  assert.ok(a, "an Open in your browser button");
  assert.equal(a.getAttribute("href"), "http://localhost:3101/login?token=t1&next=/wallet/new");
  assert.equal(a.getAttribute("target"), "_blank");
  assert.doesNotMatch(t, /passkey/i);
  assert.doesNotMatch(t, /Open it there to go on/);
  // on a Mac, the Mac's own name for it
  UA = MAC;
  try { assert.ok(textOf(main(S)).includes("Touch ID can't make a wallet inside this window, so this step opens in your browser.")); } finally { UA = WINDOWS; }
});

test("in the app's window, a wallet made here before is found in the browser at /wallet/new#find", async () => {
  const S = open("/wallet");
  await drawn(S);
  const find = all(main(S), "a").find((x) => textOf(x) === "I made a wallet on this computer before");
  find.click();
  const m = await drawn(S);
  const t = textOf(m);
  assert.ok(t.includes(WHY.find), t);
  // the link made for the step's page, with #find beside it
  assert.equal(opener(m).getAttribute("href"), "http://localhost:3101/login?token=t1&next=/wallet/new#find");
  assert.doesNotMatch(t, /passkey/i);
  assert.ok(t.includes("Make a new wallet instead"));
});

test("the browser opened at /wallet/new#find asks for the wallet with one button", async () => {
  const S = open("/wallet/new", { admin: true, reads: true, mode: "node", network: "devnet" });
  globalThis.location.hostname = "localhost";
  globalThis.location.hash = "#find";
  globalThis.PublicKeyCredential = function PublicKeyCredential() {};
  try {
    const t = textOf(main(S));
    assert.match(t, /Find your wallet/);
    assert.ok(t.includes("Windows Hello lists the wallets made on this computer. Pick yours, and this page shows it."), t);
    assert.ok(all(main(S), "button").some((b) => textOf(b).trim() === "Find my wallet"));
    assert.doesNotMatch(t, /Make a wallet with Windows Hello/);
  } finally { globalThis.location.hostname = "127.0.0.1"; globalThis.location.hash = ""; delete globalThis.PublicKeyCredential; }
});

test("in the app's window, getting a wallet back with its recovery code opens /wallet/lost in the browser", async () => {
  const S = open("/wallet/lost");
  const m = await drawn(S);
  const t = textOf(m);
  assert.ok(t.includes(WHY.lost), t);
  assert.equal(opener(m).getAttribute("href"), "http://localhost:3101/login?token=t1&next=/wallet/lost");
  assert.doesNotMatch(t, /passkey/i);
  // no recovery code is typed into the window for a step that can't finish there
  assert.equal(all(m, "input").length, 0);
});

test("in the app's window, connecting a wallet app opens /wallet/protect in the browser", async () => {
  const S = open("/wallet/protect");
  delete globalThis.window.ethereum;
  const m = await drawn(S);
  const t = textOf(m);
  assert.ok(t.includes(WHY.protect), t);
  assert.equal(opener(m).getAttribute("href"), "http://localhost:3101/login?token=t1&next=/wallet/protect");
  assert.doesNotMatch(t, /There's no MetaMask/);
  assert.doesNotMatch(t, /passkey/i);
});

test("a wallet app the window knows by name is named alone, never as MetaMask", async () => {
  const S = open("/wallet/protect", appSession([{ address: W0, handle: null, signers: [{ keyType: 1, keyAddress: W0, label: "Rabby" }], recipients: [] }]));
  const m = await drawn(S);
  const card = all(m, "div").find((x) => x.classList.contains("wlhand"));
  assert.ok(card, "the step's card");
  assert.equal(textOf(all(card, "p")[0]), "Rabby runs in your browser, so this step opens there.");
  assert.doesNotMatch(textOf(card), /MetaMask/);
});

test("an approval the window can't make opens its own page, with the link's #part kept beside it", async () => {
  // a recovery contact's link carries its request after #, which the node
  // never takes as a link's page
  const S = open("/wallet/join");
  const m = WL.passkeyPlace(S, A, "/wallet/join#abc123", "approve");
  await settle();
  const again = WL.passkeyPlace(S, A, "/wallet/join#abc123", "approve");
  assert.ok(textOf(again).includes("Windows Hello can't approve inside this window, so this step opens in your browser."), textOf(m));
  assert.equal(opener(again).getAttribute("href"), "http://localhost:3101/login?token=t1&next=/wallet/join#abc123");
  assert.deepEqual(asked.filter(([p]) => p === "/api/v1/session/login-url").map(([, b]) => b.next).slice(-1), ["/wallet/join"]);
});

test("in the app's window, helping someone get their wallet back opens /wallet/help in the browser, from its start", async () => {
  const S = open("/wallet/help");
  const m = await drawn(S);
  const t = textOf(m);
  assert.ok(t.includes("Windows Hello can't approve inside this window, so this step opens in your browser."), t);
  assert.equal(opener(m).getAttribute("href"), "http://localhost:3101/login?token=t1&next=/wallet/help");
  assert.equal(all(m, "input").length, 0);
  assert.doesNotMatch(t, /passkey/i);
});

test("in the app's window, a wallet's own change opens its page in the browser, named for what approves it", async () => {
  // a wallet this computer made, as the node's record has it
  const made = [{ address: P, handle: null, signers: [passkey(P, NOW - 86_400_000), { keyType: 5, keyAddress: C, label: "Recovery code" }], recipients: [] }];
  for (const [path, title] of [["/wallet/pay", "Pay"], ["/wallet/limit", "Your daily limit"], ["/wallet/contact", "Add a recovery contact"]]) {
    const S = open(path, appSession(made));
    const m = await drawn(S);
    const t = textOf(m);
    assert.match(t, new RegExp(`^Wallet ${title} Windows Hello can't approve inside this window, so this step opens in your browser\\. Open in your browser`), t);
    assert.equal(opener(m).getAttribute("href"), `http://localhost:3101/login?token=t1&next=${path}`);
    assert.equal(all(m, "input").length, 0, "nothing typed into the window for it");
  }
  // a wallet a wallet app approves for: the wallet apps, not Windows Hello
  const S = open("/wallet/limit", appSession([{ address: MM, handle: null, signers: [{ keyType: 1, keyAddress: MM, label: "MetaMask" }, { keyType: 5, keyAddress: C, label: "Recovery code" }], recipients: [] }]));
  assert.ok(textOf(await drawn(S)).includes(WHY.protect));
});

// ---------------------------------------------------------------- the wait
test("after the press the window waits, with Cancel; past the link's 5 minutes, a fresh link", async () => {
  const S = open("/wallet");
  const before = await drawn(S);
  await press(opener(before));
  let m = main(S);
  let t = textOf(m);
  assert.match(t, /Finish in your browser\. This window moves on when it's done\./);
  assert.ok(!opener(m), "no second link while the first can still open");
  assert.ok(all(m, "button").some((b) => textOf(b).trim() === "Cancel"));
  // five minutes on: a new link to the same step
  T = NOW + 5 * 60_000 + 1000;
  WL.walletReads(S, () => {}, () => {});
  m = await drawn(S);
  t = textOf(m);
  assert.match(t, /The link from this window worked for 5 minutes\. If the step didn't open in your browser, open it again\./);
  const fresh = all(m, "a").find((x) => /Open in your browser again/.test(textOf(x)));
  assert.ok(fresh, "a fresh link");
  assert.match(fresh.getAttribute("href"), /^http:\/\/localhost:3101\/login\?token=t2&next=\/wallet\/new$/);
  // Cancel: the step's own button again
  all(m, "button").find((b) => textOf(b).trim() === "Cancel").click();
  t = textOf(main(S));
  assert.ok(t.includes(WHY.new));
  assert.doesNotMatch(t, /Finish in your browser/);
});

// ---------------------------------------------------------------- the pickup
// The node's answers by path, as walletReads asks for them.
const reader = (answers) => (key, path, ttl, ok, bad) => {
  const a = answers[path];
  if (!a) return;
  const [status, data] = a;
  if (status < 400) ok(data); else bad({ status });
};
const at = (a) => `${API.WALLETS}/${a}?at=head`;
const fin = (a) => `${API.WALLETS}/${a}`;
const idAt = (a) => `${API.ID_API}/identities/by-wallet/${a}?at=head`;

test("a wallet made in the browser: the window moves on once a block has its rules and identity, final on hover", async () => {
  const S = open("/wallet");
  await press(opener(await drawn(S)));
  let redraws = 0;
  const dirty = () => { redraws++; };
  // the browser saved its passkey: the node's record has the new wallet
  T = NOW + 60_000;
  const list = [{ address: P, handle: null, signers: [passkey(P, NOW + 30_000)], recipients: [] }];
  const answers = { "/api/v1/session": [200, { wallets: { wallets: list } }], [at(P)]: [404, null], [idAt(P)]: [404, null] };
  WL.walletReads(S, reader(answers), dirty);
  WL.walletReads(S, reader(answers), dirty);
  assert.match(textOf(main(S)), /Finish in your browser/, "no rules in a block yet: still waiting");
  // the rules in a block, the identity not yet
  const policy = R.twoSignerPolicy([P], C);
  answers[at(P)] = [200, { data: { policy, pending: null } }];
  WL.walletReads(S, reader(answers), dirty);
  assert.match(textOf(main(S)), /Finish in your browser/, "the identity isn't in a block yet");
  answers[idAt(P)] = [200, { data: { principalId: "0x" + "61".repeat(32), wallets: [P] } }];
  WL.walletReads(S, reader(answers), dirty);
  assert.equal(S.path, "/wallet");
  assert.ok(redraws > 0);
  let line = all(main(S), "p").find((x) => x.classList.contains("wldone"));
  assert.ok(line, "the done line");
  assert.equal(textOf(line).trim(), "Your new wallet is ready.");
  assert.equal(line.getAttribute("title"), "In a block. Final in a few minutes.");
  assert.equal(API.walletOf(S.wl.mem, P).address, P, "the window has the wallet");
  // final
  answers[fin(P)] = [200, { data: { policy, pending: null } }];
  WL.walletReads(S, reader(answers), dirty);
  line = all(main(S), "p").find((x) => x.classList.contains("wldone"));
  assert.equal(line.getAttribute("title"), "In a block, and final.");
});

test("a wallet the browser only remembered from before is not taken for the new one", async () => {
  const S = open("/wallet");
  await press(opener(await drawn(S)));
  T = NOW + 60_000;
  // made a week before the press, with rules and an identity long in place
  const list = [{ address: O, handle: null, signers: [passkey(O, NOW - 7 * 86_400_000)], recipients: [] }];
  const answers = { "/api/v1/session": [200, { wallets: { wallets: list } }], [at(O)]: [200, { data: { policy: R.twoSignerPolicy([O], C) } }], [idAt(O)]: [200, { data: { principalId: "0x" + "62".repeat(32) } }] };
  WL.walletReads(S, reader(answers), () => {});
  WL.walletReads(S, reader(answers), () => {});
  assert.match(textOf(main(S)), /Finish in your browser/);
});

test("a wallet app's wallet protected in the browser: the window moves on once a block has its rules", async () => {
  const S = open("/wallet/protect");
  await press(opener(await drawn(S)));
  T = NOW + 60_000;
  const list = [{ address: MM, handle: null, signers: [{ keyType: 1, keyAddress: MM, label: "MetaMask" }, { keyType: 5, keyAddress: C, label: "Recovery code" }], recipients: [] }];
  const answers = { "/api/v1/session": [200, { wallets: { wallets: list } }], [at(MM)]: [404, null] };
  WL.walletReads(S, reader(answers), () => {});
  WL.walletReads(S, reader(answers), () => {});
  assert.equal(S.path, "/wallet/protect", "not in a block yet");
  answers[at(MM)] = [200, { data: { policy: R.twoSignerPolicy([MM], C), pending: null } }];
  WL.walletReads(S, reader(answers), () => {});
  assert.equal(S.path, "/wallet");
  const line = all(main(S), "p").find((x) => x.classList.contains("wldone"));
  assert.equal(textOf(line).trim(), "This wallet has a daily limit now.");
});

test("a recovery started in the browser: the window moves on once a block has it, as this computer's own", async () => {
  const known = [{ address: W0, handle: null, signers: [passkey(O, NOW - 30 * 86_400_000), { keyType: 5, keyAddress: C, label: "Recovery code" }], recipients: [] }];
  const S = open("/wallet/lost", appSession(known));
  await press(opener(await drawn(S)));
  T = NOW + 60_000;
  const list = [{ ...known[0], signers: [passkey(P, NOW + 20_000), { keyType: 5, keyAddress: C, label: "Recovery code" }] }];
  const old = R.twoSignerPolicy([O], C);
  const answers = { "/api/v1/session": [200, { wallets: { wallets: list } }], [at(W0)]: [200, { data: { policy: old, pending: null } }] };
  WL.walletReads(S, reader(answers), () => {});
  WL.walletReads(S, reader(answers), () => {});
  assert.equal(S.path, "/wallet/lost", "no recovery in a block yet");
  const applies = NOW + 7 * 86_400_000;
  const pending = { kind: "recovery", policy: R.twoSignerPolicy([P], C), appliesAtMs: applies };
  answers[at(W0)] = [200, { data: { policy: old, pending } }];
  WL.walletReads(S, reader(answers), () => {});
  assert.equal(S.path, "/wallet");
  S.wl.reads[W0] = { known: true, balance: "0", policy: old, lock: null, pending, everyday: { used: "0", atMs: T } };
  const t = textOf(main(S));
  assert.ok(t.includes(`Your recovery has started. This computer takes over on ${Wd.when(applies)}, unless it's stopped. You can still receive money while you wait.`), t);
  assert.doesNotMatch(t, /Didn't start this\? Stop it/);
});

// ---------------------------------------------------------------- a browser at 127.0.0.1
test("a browser open at 127.0.0.1 goes on at localhost in the same tab, not to another browser", async () => {
  const S = open("/wallet", { admin: true, reads: true, mode: "node", network: "devnet", wallets: { wallets: [] } });
  const m = await drawn(S);
  const t = textOf(m);
  assert.doesNotMatch(t, /Open in your browser/);
  assert.ok(t.includes("Windows Hello works with this page only at its localhost address. Copy the link, then paste it into this tab's address bar: it opens this step there, signed in."), t);
  const b = all(m, "button").find((x) => textOf(x).trim() === "Copy the link");
  assert.ok(b, "Copy the link");
  copied.length = 0;
  b.click();
  await settle();
  assert.match(copied[0], /^http:\/\/localhost:3101\/login\?token=t\d+&next=\/wallet\/new$/);
  assert.equal(flashes[flashes.length - 1], "Copied. It works once, within 5 minutes.");
});

// ---------------------------------------------------------------- no dead button
test("no button that only says the link is on its way: a page that can't make links says why", async () => {
  // a browser that isn't signed in
  const S = open("/wallet", { admin: false, reads: true, mode: "node", network: "devnet" });
  const t = textOf(await drawn(S));
  assert.ok(t.includes("This page isn't signed in to your validator, so it can't open this step in your browser. Open the Wallet from the 6529 Validator app."), t);
  assert.ok(!all(main(S), "button").some((x) => textOf(x).trim() === "Copy the link"));
  // the window, when the node made no link: says so, and tries again
  linkFails = true;
  try {
    const W = open("/wallet");
    const a = opener(await drawn(W));
    flashes.length = 0;
    a.click();
    assert.equal(flashes[0], "This app couldn't make the link. Press again in a moment.");
  } finally { linkFails = false; }
});
