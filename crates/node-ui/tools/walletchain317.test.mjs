// The Wallet page for an identity whose wallets are on the chain and none
// of them on this computer (a browser or the app's window that never made
// one): it lists the identity's wallets, never the page that makes a new
// one. Making a wallet is /wallet/new's, or the page's when there is no
// identity. The node's answers are tools/idfix-shell.mjs's.
//
//   node --test crates/node-ui/tools/walletchain317.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const WL = await import("../assets/wallet.js");
// as the app loads it: the identity page, where this build has one
await import("../assets/idpage.js").catch(() => null);
const F = await import("./idfix-shell.mjs");

const CHAIN = { state: "live", rule_version: 12, network_id: "0x" + "4e".repeat(32), currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const ID = "/api/v1/chain/id";
// the page's state once every read answered; this computer remembers no wallet
function state(path, app = false) {
  const routes = F.routes;
  const answers = {};
  for (const [url, v] of Object.entries(routes)) answers[url] = v && v.__status ? { error: "Not on this validator.", status: v.__status } : v;
  return {
    path, session: { admin: true, mode: "node", reads: true, app }, chain: CHAIN,
    chainMe: { wallet: F.VALIDATOR }, awards: { account: F.VALIDATOR }, now: () => F.NOW / 1000,
    idv: { ops: routes[`${ID}/ops`].data, membership: routes[`${ID}/membership?at=head`].data, mine: F.MINE, mineFor: F.VALIDATOR, docs: {}, tx: {} },
    idp: { answers, ownAt: {}, seq: 0, visit: null, since: 0 },
  };
}
const actions = () => ({ rerender() {}, go() {}, flash() {} });
const words = (S) => textOf(WL.walletPage(S, actions()).main).replace(/\s+/g, " ");

test("an identity with a wallet on the chain and none here: the Wallet page lists it, never sign-up", () => {
  try { window.localStorage.clear(); } catch (_) { /* a fresh store */ }
  for (const app of [false, true]) {
    for (const path of ["/wallet", "/wallet/limit"]) {
      const t = words(state(path, app));
      assert.doesNotMatch(t, /Make a wallet|You started a wallet/, `${path} ${app ? "app" : "browser"}`);
      assert.match(t, /0x5eed…a1b2/, `${path} ${app ? "app" : "browser"}: the identity's wallet`);
    }
  }
});

test("making a wallet stays at /wallet/new", () => {
  try { window.localStorage.clear(); } catch (_) { /* a fresh store */ }
  assert.match(words(state("/wallet/new")), /Make a wallet/);
});

test("a sign-up an older page finished and never cleared: its wallet is on the chain, so no sign-up page", () => {
  try { window.localStorage.clear(); } catch (_) { /* a fresh store */ }
  // this browser remembers the identity's wallet, and a sign-up for it still marked as started
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [{ address: F.THIRD, handle: null, signers: [] }], pending: { address: F.THIRD, startedMs: Date.UTC(2026, 11, 6) } }));
  for (const app of [false, true]) {
    const t = words(state("/wallet/request", app));
    assert.doesNotMatch(t, /Make a wallet|You started a wallet/, app ? "app" : "browser");
  }
  window.localStorage.clear();
});

// ---------------------------------------------------------------- a fresh load, and the sign-up record
const API = await import("../assets/wallet-api.js");
const R = await import("../assets/wallet-rules.js");
const KEY = "6529.wallets.v1";
const X = "0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e";
const PASSKEY = { keyType: 6, keyAddress: X, label: "This computer", credentialId: "0a0b", x: "0x1f", y: "0x2e", rpId: "localhost" };
const CODE = "0x" + "c0".repeat(20);
const CODE_SIGNER = { keyType: 5, keyAddress: CODE, label: "Recovery code" };
const STARTED = Date.UTC(2026, 11, 6, 15, 0, 0);
const node = { wallets: null, fail: false };
globalThis.fetch = async (_p, x = {}) => {
  if (node.fail) throw new Error("the node is restarting");
  node.wallets = JSON.parse(x.body).wallets;
  return { ok: true, status: 200, json: async () => ({ wallets: node.wallets }) };
};

test("a fresh load at a Wallet subpage, the identity not read yet: Reading…, never sign-up; the app runs the identity's reads there", () => {
  window.localStorage.clear();
  for (const app of [false, true]) {
    const S = state("/wallet/limit", app);
    delete S.idv;
    delete S.idp;
    const t = words(S);
    assert.doesNotMatch(t, /Make a wallet|You started a wallet/, app ? "app" : "browser");
    assert.match(t, /Reading your wallet…/);
    // app.js reads Identity's and the identity page's routes for it
    assert.equal(WL.walletToIdentity(S), true);
  }
  for (const p of ["/wallet", "/wallet/new", "/wallet/protect", "/wallet/join"]) assert.equal(WL.walletToIdentity(state(p)), false, p);
});

test("the tester's case: a sign-up whose wallet has its own identity on the chain is done, and its record is cleared everywhere", () => {
  window.localStorage.clear();
  // this browser made wallet X and kept the sign-up as started; the chain
  // has X's rules and an identity of X's own (not this validator's)
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ address: X, handle: null, signers: [PASSKEY, CODE_SIGNER] }], pending: { address: X, startedMs: STARTED } }));
  const S = state("/wallet/home");
  const answers = { [`/api/v1/chain/id/wallets/${X}?at=head`]: { data: { policy: R.twoSignerPolicy([X], CODE), lock: null, pending: null } }, [`/api/v1/chain/id/identities/by-wallet/${X}?at=head`]: { data: { principalId: "0x" + "9a".repeat(32) } } };
  let redrawn = 0;
  WL.walletReads(S, (_k, path, _ms, ok, err) => { if (path in answers) ok(answers[path]); else if (err) err({ status: 404 }); }, () => { redrawn++; });
  assert.equal(S.wl.mem.pending, null, "cleared");
  assert.ok(redrawn > 0);
  assert.equal(JSON.parse(window.localStorage.getItem(KEY)).pending, null, "and in this browser's copy");
  assert.equal(node.wallets.pending, null, "and the node's");
  assert.doesNotMatch(words(S), /You started a wallet|Make a wallet/);
  window.localStorage.clear();
});

test("a sign-up whose save to the node failed survives a reload: the node's empty record doesn't end it", async () => {
  window.localStorage.clear();
  node.fail = true;
  await API.saveMemory({ session: {} }, { wallets: [{ address: X, handle: null, signers: [PASSKEY] }], pending: { address: X, startedMs: STARTED } });
  node.fail = false;
  // the reload: the node still says there's none
  const back = API.loadMemory({ session: { wallets: { wallets: [], pending: null } } });
  assert.deepEqual(back.pending, { address: X, startedMs: STARTED });
  window.localStorage.clear();
});

test("a stale tab's save doesn't erase the sign-up another tab started", async () => {
  window.localStorage.clear();
  // tab A loaded before: the node said none
  const tabA = API.loadMemory({ session: { wallets: { wallets: [], pending: null } } });
  // tab B starts a wallet
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ address: X, handle: null, signers: [PASSKEY] }], pending: { address: X, startedMs: STARTED } }));
  // tab A saves something of its own
  await API.saveMemory({ session: {} }, tabA);
  assert.deepEqual(JSON.parse(window.localStorage.getItem(KEY)).pending, { address: X, startedMs: STARTED });
  assert.deepEqual(node.wallets.pending, { address: X, startedMs: STARTED });
  // ended in this tab: gone, and not brought back
  await API.saveMemory({ session: {} }, API.clearPending(API.ownMemory()));
  assert.equal(JSON.parse(window.localStorage.getItem(KEY)).pending, null);
  window.localStorage.clear();
});

// ---------------------------------------------------------------- the sign-up record, once more
const onChain = { [`/api/v1/chain/id/wallets/${X}?at=head`]: { data: { policy: R.twoSignerPolicy([X], CODE), lock: null, pending: null } }, [`/api/v1/chain/id/identities/by-wallet/${X}?at=head`]: { data: { principalId: "0x" + "9a".repeat(32) } } };
const readAll = (S, answers) => WL.walletReads(S, (_k, path, _ms, ok, err) => { if (path in answers) ok(answers[path]); else if (err) err({ status: 404 }); }, () => {});

test("rules and identity on the chain, the code never saved here (the tab closed mid-submit): the record stays, and Finish types the code back", () => {
  window.localStorage.clear();
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ address: X, handle: null, signers: [PASSKEY] }], pending: { address: X, startedMs: STARTED } }));
  const S = state("/wallet/new");
  readAll(S, onChain);
  assert.deepEqual(S.wl.mem.pending, { address: X, startedMs: STARTED }, "kept: this browser doesn't know the code yet");
  assert.equal(WL.pendingDone(S, X), false);
  const t = words(S);
  assert.match(t, /You started a wallet on/);
  assert.match(t, /Finish it/);
  window.localStorage.clear();
});

test("a sign-up taken up again after one ended here: the node's empty record and a stale tab keep it", async () => {
  window.localStorage.clear();
  const ended = API.clearPending({ wallets: [{ address: X, handle: null, signers: [PASSKEY] }], pending: { address: X, startedMs: STARTED } });
  // taken up again, as the sign-up page does it
  // taken up again later than it ended
  const later = Number(ended.pendingCleared.at) + 1000;
  const again = API.setPending(ended, X, later);
  assert.equal(again.pendingCleared, null);
  window.localStorage.setItem(KEY, JSON.stringify(again));
  assert.deepEqual(API.loadMemory({ session: { wallets: { wallets: [], pending: null } } }).pending, { address: X, startedMs: later });
  // a mark from an older page (a bare address) never ends a later one
  window.localStorage.setItem(KEY, JSON.stringify({ ...again, pendingCleared: X }));
  assert.deepEqual(API.loadMemory({ session: { wallets: { wallets: [], pending: null } } }).pending, { address: X, startedMs: later });
  // a stale tab that ended the earlier one saves: the new one stays
  await API.saveMemory({ session: {} }, { ...ended, wallets: [] });
  assert.deepEqual(JSON.parse(window.localStorage.getItem(KEY)).pending, { address: X, startedMs: later });
  window.localStorage.clear();
});

test("a sign-up started in another window: this window's sign-up page says so and still makes its own wallet", () => {
  window.localStorage.clear();
  for (const app of [false, true]) {
    const S = state("/wallet/new", app);
    // the node's record: a wallet and its sign-up, its passkey in another window
    S.session = { ...S.session, wallets: { wallets: [{ address: X, handle: null, signers: [{ keyType: 6, keyAddress: X }] }], pending: { address: X, startedMs: STARTED } } };
    const t = words(S);
    assert.match(t, /You started a wallet on .* in another window\. Finish it there, or make another here\./, app ? "app" : "browser");
    assert.doesNotMatch(t, /Finish it\. Keep every recovery sheet/);
    assert.match(t, /Make a wallet/);
  }
});

// ---------------------------------------------------------------- the code in force, known here
// The wallet's rules changed after its sign-up (a raised limit, a recovery
// contact): the code they name is still one this browser saved, so a record
// an older page brought back is done, and the wallet's pages are its own.
const CONTACT = "0x" + "be".repeat(20);
const changedRules = {
  "a raised daily limit": R.twoSignerPolicy([X], CODE, { dailyLimit: 500n * R.BASE }),
  "a recovery contact": R.defaultPolicy([X], CODE, CONTACT),
};
for (const [what, policy] of Object.entries(changedRules)) {
  test(`a stale record, the code known here, rules with ${what}: it is cleared, and the wallet's home is its own`, () => {
    window.localStorage.clear();
    const answers = { ...onChain, [`/api/v1/chain/id/wallets/${X}?at=head`]: { data: { policy, lock: null, pending: null } } };
    // without the code here (the tab closed mid-submit) the record stays
    window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ address: X, handle: null, signers: [PASSKEY] }], pending: { address: X, startedMs: STARTED } }));
    let S = state("/wallet/home");
    readAll(S, answers);
    assert.deepEqual(S.wl.mem.pending, { address: X, startedMs: STARTED }, "kept: the code isn't known here");
    // with it
    window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ address: X, handle: null, signers: [PASSKEY, CODE_SIGNER] }], pending: { address: X, startedMs: STARTED } }));
    S = state("/wallet/home");
    readAll(S, answers);
    assert.equal(WL.pendingDone(S, X), true);
    assert.equal(S.wl.mem.pending, null, "cleared");
    assert.equal(JSON.parse(window.localStorage.getItem(KEY)).pending, null, "and in this browser's copy");
    const t = words(S);
    assert.doesNotMatch(t, /You started a wallet|Make a wallet|rules this computer didn't set up/);
    assert.match(t, /Your 6529 wallet/);
    window.localStorage.clear();
  });
}

test("a sign-up ended here stays ended: a stale tab's save and the node's older record don't bring it back", async () => {
  window.localStorage.clear();
  const live = { wallets: [{ address: X, handle: null, signers: [PASSKEY, CODE_SIGNER] }], pending: { address: X, startedMs: STARTED } };
  const ended = API.clearPending(live);
  window.localStorage.setItem(KEY, JSON.stringify(ended));
  // a tab that loaded before it ended saves
  await API.saveMemory({ session: {} }, live);
  const kept = JSON.parse(window.localStorage.getItem(KEY));
  assert.equal(kept.pending, null, "this browser's copy");
  assert.deepEqual(kept.pendingCleared, ended.pendingCleared, "and its mark");
  assert.equal(node.wallets.pending, null, "the node's");
  // the node still keeps the older record (a save that reached it first): a reload leaves it ended
  assert.equal(API.loadMemory({ session: { wallets: { wallets: [], pending: { address: X, startedMs: STARTED } } } }).pending, null);
  window.localStorage.clear();
});

test("a sign-up this browser holds stays its own when the node keeps another window's", () => {
  window.localStorage.clear();
  const OTHER = "0x" + "0d".repeat(20);
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ address: X, handle: null, signers: [PASSKEY] }], pending: { address: X, startedMs: STARTED } }));
  const back = API.loadMemory({ session: { wallets: { wallets: [{ address: OTHER, handle: null, signers: [{ keyType: 6, keyAddress: OTHER }] }], pending: { address: OTHER, startedMs: STARTED + 60_000 } } } });
  assert.deepEqual(back.pending, { address: X, startedMs: STARTED });
  window.localStorage.clear();
});

test("the same answers again draw the page once, not at every read", () => {
  window.localStorage.clear();
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ address: X, handle: null, signers: [PASSKEY] }], pending: { address: X, startedMs: STARTED } }));
  const S = state("/wallet/new");
  let drawn = 0;
  const look = () => WL.walletReads(S, (_k, path, _ms, ok, err) => { if (path in onChain) ok(onChain[path]); else if (err) err({ status: 404 }); }, () => { drawn++; });
  look();
  const first = drawn;
  assert.ok(first > 0);
  look();
  look();
  assert.equal(drawn, first, "nothing changed, nothing drawn");
  window.localStorage.clear();
});

test("another window's sign-up, its rules and identity on the chain: no line here, and Make a wallet stays", () => {
  window.localStorage.clear();
  const S = state("/wallet/new");
  S.session = { ...S.session, wallets: { wallets: [{ address: X, handle: null, signers: [{ keyType: 6, keyAddress: X }] }], pending: { address: X, startedMs: STARTED } } };
  readAll(S, onChain);
  const t = words(S);
  assert.doesNotMatch(t, /You started a wallet/);
  assert.match(t, /Make a wallet/);
  window.localStorage.clear();
});

const elsewhereWallet = () => {
  const S = state("/wallet/home");
  S.session = { ...S.session, wallets: { wallets: [{ address: X, handle: null, signers: [{ keyType: 6, keyAddress: X }] }], pending: { address: X, startedMs: STARTED } } };
  readAll(S, {});
  return S;
};
test("a wallet being set up in another window: its page here says so, not \"in a minute\"", () => {
  window.localStorage.clear();
  const t = words(elsewhereWallet());
  assert.match(t, /This wallet is being set up in another window\. Finish it there\./);
  assert.doesNotMatch(t, /in a minute/);
  window.localStorage.clear();
});

// Makes a wallet in this window, as the sign-up page does it: Make a
// wallet, then Save a passkey, in a browser page with passkeys at
// localhost; the passkey is made from `seed`.
async function makeHere(S, seed) {
  const P256 = await import("../assets/p256.js");
  const K = await import("../assets/passkey.js");
  const q = P256.publicOf(seed);
  const credId = new Array(20).fill(0x5c);
  const cose = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...P256.bytesOf(q[0]), 0x22, 0x58, 0x20, ...P256.bytesOf(q[1])];
  const ad = [...P256.sha256(new TextEncoder().encode("localhost")), K.UP | K.UV | K.AT | K.BE, 0, 0, 0, 0, ...new Array(16).fill(0x3c), 0, credId.length, ...credId, ...cose];
  const had = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", credentials: { create: async () => ({ rawId: Uint8Array.from(credId).buffer, response: { getAuthenticatorData: () => Uint8Array.from(ad).buffer } }), get: async () => null } }, configurable: true });
  const AA = actions();
  const press = (re) => { const b = all(WL.walletPage(S, AA).main, "button").filter((x) => re.test(textOf(x).trim())).pop(); assert.ok(b, String(re)); b.click(); };
  const loc = { ...globalThis.location };
  globalThis.location.hostname = "localhost";
  globalThis.PublicKeyCredential = function PublicKeyCredential() {};
  try {
    S.path = "/wallet/new";
    press(/^Make a wallet/);
    press(/^Save a passkey$/);
    for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r));
  } finally {
    if (had) Object.defineProperty(globalThis, "navigator", had); else delete globalThis.navigator;
    delete globalThis.PublicKeyCredential;
    delete globalThis.location.hostname;
    Object.assign(globalThis.location, loc);
  }
}

test("a wallet made here while another window sets one up comes first, so the Wallet pages are its own", async () => {
  window.localStorage.clear();
  const S = elsewhereWallet();
  await makeHere(S, 4242n);
  const list = S.wl.mem.wallets.map((w) => w.address.toLowerCase());
  assert.equal(list.length, 2);
  assert.notEqual(list[0], X, "the wallet made here first");
  assert.equal(list[1], X);
  assert.equal(S.wl.mem.pending.address.toLowerCase(), list[0]);
  window.localStorage.clear();
});

test("a working wallet here and a new one's sign-up left unfinished: the working wallet stays first, and its home leads to the sign-up, after a reload too", async () => {
  window.localStorage.clear();
  const MINE = "0x" + "a7".repeat(20);
  const MINE_CODE = "0x" + "c7".repeat(20);
  const working = { address: MINE, handle: null, signers: [{ ...PASSKEY, keyAddress: MINE, credentialId: "0c0d" }, { keyType: 5, keyAddress: MINE_CODE, label: "Recovery code" }], activity: [] };
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [working], pending: null }));
  const S = state("/wallet/new");
  await makeHere(S, 5353n);
  const list = S.wl.mem.wallets.map((w) => w.address.toLowerCase());
  assert.equal(list.length, 2);
  assert.equal(list[0], MINE, "the working wallet stays first");
  const made = list[1];
  assert.equal(S.wl.mem.pending.address.toLowerCase(), made);
  // the page is closed before the approval, and opened again
  const again = state("/wallet/home");
  readAll(again, { [`/api/v1/chain/id/wallets/${MINE}?at=head`]: { data: { policy: R.twoSignerPolicy([MINE], MINE_CODE), lock: null, pending: null } } });
  const v = WL.walletPage(again, actions());
  const t = textOf(v.main).replace(/\s+/g, " ");
  assert.match(t, /You started another wallet on .* and haven't finished it\. Finish it/);
  assert.doesNotMatch(t, /Make a wallet|Save a passkey/);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/wallet/new" && textOf(a).trim() === "Finish it"), "a link to the sign-up");
  // where the sign-up goes on
  again.path = "/wallet/new";
  assert.match(words(again), /You started a wallet on .*\. Finish it\./);
  window.localStorage.clear();
});

test("a working wallet's record changes while another wallet's sign-up is unfinished: it stays first, and its home still leads to the sign-up", async () => {
  window.localStorage.clear();
  const MINE = "0x" + "a8".repeat(20);
  const MINE_CODE = "0x" + "c8".repeat(20);
  const T = "0x" + "ab".repeat(32);
  const paid = { kind: "payment", txId: T, state: "sent", at: STARTED, sentAt: STARTED, to: "0x" + "be".repeat(20), amount: "1000000000000000000", fee: "1000000000000000" };
  const working = { address: MINE, handle: null, signers: [{ ...PASSKEY, keyAddress: MINE, credentialId: "0e0f" }, { keyType: 5, keyAddress: MINE_CODE, label: "Recovery code" }], activity: [paid] };
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [working], pending: null }));
  const S = state("/wallet/new");
  await makeHere(S, 6464n);
  assert.equal(S.wl.mem.wallets[0].address.toLowerCase(), MINE);
  // the working wallet's payment lands in a block: its record changes
  S.path = "/wallet/home";
  const answers = { [`/api/v1/chain/id/tx/${T}`]: { data: { txId: T, status: "in_block" } }, [`/api/v1/chain/id/wallets/${MINE}?at=head`]: { data: { policy: R.twoSignerPolicy([MINE], MINE_CODE), lock: null, pending: null } } };
  readAll(S, answers);
  assert.equal(API.walletOf(S.wl.mem, MINE).activity.find((x) => x.txId === T).state, "in", "the payment's record changed");
  assert.equal(S.wl.mem.wallets[0].address.toLowerCase(), MINE, "the working wallet stays first");
  const t = words(S);
  assert.match(t, /You started another wallet on .* and haven't finished it\. Finish it/);
  assert.doesNotMatch(t, /Save a passkey|Make a wallet/);
  window.localStorage.clear();
});
