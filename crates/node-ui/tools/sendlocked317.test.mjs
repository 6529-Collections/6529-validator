// Send (assets/send.js) with a browser wallet that doesn't answer the
// connect: a locked wallet, or a page it was never connected to, said in
// place of a Sign button that can't be pressed, with Try again. And every
// Sign that can't be pressed says why, right under it.
//
//   node --test crates/node-ui/tools/sendlocked317.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all, clearNonces } from "./dom.mjs";

const { tab } = installDom();
const X = await import("../assets/send.js");
beforeEach(() => { tab.clear(); clearNonces(); });

const E = 10n ** 18n;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ME = "0x7a3f00000000000000000000000000000000c91e";
const TO = "0x91c2000000000000000000000000000000004b2e";
const NOW = 1797000000000;
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const chain = () => ({ state: "live", reason: null, proposes: true, proposes_why: null, start_day: 20774, network_id: NET, registry_domain: "0x" + "ab".repeat(32), head: { height: 4710, slot: 4721, time: NOW }, rule_version: 1, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: BASE_FEES, transfer_estimate: "284000000000000000", transfer_most: "568000000000000000" } });
const awards = () => ({ account: ME, kind: "address", role: "signer", spendable: "21620810000000000000000", vesting: "247518650000000000000000" });

// A browser wallet named as Rabby names itself. Each connect asks
// eth_requestAccounts, which answers only when the test says (w.pending);
// `unlocked` gives its provider MetaMask's unlock check, which answers
// w.unlocked as it is when asked.
function rabby({ unlocked } = {}) {
  const w = { calls: [], pending: [] };
  w.provider = {
    request: ({ method }) => {
      w.calls.push(method);
      if (method !== "eth_requestAccounts") return Promise.resolve(null);
      let res, rej;
      const p = new Promise((a, b) => { res = a; rej = b; });
      w.pending.push({ res, rej });
      return p;
    },
  };
  w.unlocked = unlocked;
  if (unlocked !== undefined) w.provider._metamask = { isUnlocked: async () => w.unlocked };
  w.info = { name: "Rabby Wallet", uuid: "rabby" };
  return w;
}
function state(o = {}) {
  return { gateSent: {}, session: { admin: true, mode: "node", network: "devnet" }, chain: chain(), awards: awards(),
    send: { wallet: o.wallet || rabby(), account: "account" in o ? o.account : ME, phase: o.phase || "idle", to: o.to || "", amt: o.amt || "", addr: o.addr || {}, msg: null, req: 0, mostSeen: null, checked: null, connectAt: o.connectAt || 0, locked: false } };
}
const actions = () => ({ rerender() {}, go() {}, flash() {} });
const page = (S) => X.sendPage(S, actions(), null).main;
const words = (S) => textOf(page(S)).replace(/\s+/g, " ");
const buttons = (v, re) => [...all(v, "button")].filter((b) => re.test(textOf(b).trim()));
const press = (S, re) => { const b = buttons(page(S), re).pop(); assert.ok(b, String(re)); b.click(); };
// the line right under the Sign buttons, when there is one
function underSign(v) {
  const row = [...all(v, "div")].find((d) => (d.getAttribute("class") || "").split(" ").includes("signrow"));
  assert.ok(row, "the sign row");
  const next = row.children[1];
  return next && (next.getAttribute("class") || "").split(" ").includes("signwhy") ? textOf(next).trim() : null;
}

test("a page never connected to the wallet: connecting first, then after the wait it hasn't answered, never that it is locked", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() });
  let v = page(S);
  const sign = buttons(v, /^Sign in Rabby Wallet$/);
  assert.equal(sign.length, 1);
  assert.ok(sign[0].getAttribute("disabled") !== null, "Sign can't be pressed while the wallet is being connected");
  assert.equal(underSign(v), "Connecting to Rabby Wallet…");
  // past the wait, no answer: what to do, in place of the dead button
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  v = page(S);
  const t = textOf(v).replace(/\s+/g, " ");
  assert.match(t, /Rabby Wallet hasn't answered/);
  assert.match(t, /It may be locked, or waiting for you to approve this page\. Open Rabby Wallet from your browser's toolbar, then press Try again\./);
  assert.doesNotMatch(t, /is locked/, "nothing here says the wallet is locked");
  assert.equal(buttons(v, /^Sign in Rabby Wallet$/).length, 0, "no Sign that can't be pressed");
  // the card twice: first on a phone, and where the sign row was on a wide window
  const cls = (el) => (el.getAttribute("class") || "").split(" ");
  const slots = [...all(v, "div")].filter((d) => d.getAttribute("data-wallet-wait")).map((d) => cls(d.parentNode));
  assert.equal(slots.length, 2);
  assert.ok(slots[0].includes("phone-only") && slots[0].includes("waitfirst"), "first on a phone");
  assert.ok(slots[1].includes("wide-only"), "in the sign row's place on a wide window");
  const again = buttons(v, /^Try again$/);
  assert.equal(again.length, 2);
  assert.equal(again[0].getAttribute("disabled"), null, "Try again can be pressed");
  // Try again asks the wallet again; it answers, and the form is there
  again[0].click();
  assert.equal(w.calls.filter((c) => c === "eth_requestAccounts").length, 1);
  assert.equal(underSign(page(S)), "Connecting to Rabby Wallet…", "the wait starts again");
  w.pending[0].res([ME]);
  await settle();
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.account, ME);
  assert.equal(underSign(page(S)), "Type the address to send to.");
});

test("a wallet that is unlocked but hasn't let this page in: it hasn't answered, never locked", async () => {
  const w = rabby({ unlocked: true });
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  const t = words(S);
  assert.match(t, /Rabby Wallet hasn't answered/);
  assert.doesNotMatch(t, /is locked/);
});

test("a wallet connected before and now locked: its own unlock check says so, with what to do, and the connect goes on once it is unlocked", async () => {
  const w = rabby({ unlocked: false });
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  // said at once: the wallet itself said it is locked
  let t = words(S);
  assert.match(t, /Rabby Wallet is locked/);
  assert.match(t, /Open Rabby Wallet from your browser's toolbar and unlock it\. Then press Try again\./);
  assert.doesNotMatch(t, /hasn't answered|may be locked/);
  assert.equal(buttons(page(S), /^Sign in Rabby Wallet$/).length, 0);
  // Try again while the wallet still holds the first try open: it says so
  // (-32002), and the page keeps waiting for that try
  press(S, /^Try again$/);
  await settle();
  w.pending[1].rej(Object.assign(new Error("Request already pending"), { code: -32002 }));
  await settle();
  assert.equal(S.send.phase, "connecting");
  assert.equal(S.send.msg, null, "no failure said for a try the wallet still holds");
  assert.match(words(S), /Rabby Wallet is locked/);
  // unlocked: the first try answers, and the form is there
  w.pending[0].res([ME]);
  await settle();
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.account, ME);
  assert.equal(S.send.locked, false);
  assert.ok(buttons(page(S), /^Sign in Rabby Wallet$/).length === 1);
});

test("a Sign that can't be pressed says why right under it, and a ready one says nothing there", () => {
  const under = (o) => underSign(page(state(o)));
  assert.equal(under({}), "Type the address to send to.");
  assert.equal(under({ to: "0x12" }), "See the note under To.");
  assert.equal(under({ to: TO }), "Type the amount to send.");
  assert.equal(under({ to: TO, amt: "21,620.81" }), "See the note under Amount.");
  // the balance or the fee still being read
  const S = state({ to: TO, amt: "5" });
  assert.equal(X.signWhy(S, { ready: false, typed: TO, toOk: true, amt: null, amtWait: true }, "Rabby Wallet"), "Checking this wallet's balance and fee…");
  // ready: Sign can be pressed, and nothing stands under it
  const v = page(state({ to: TO, amt: "10,000" }));
  assert.equal(buttons(v, /^Sign in Rabby Wallet$/)[0].getAttribute("disabled"), null, "Sign can be pressed");
  assert.equal(underSign(v), null);
  assert.match(textOf(v), /Nothing is sent until you sign\./);
});

test("Rabby's own answer while it still works on the first try (-32001) keeps the page waiting, and the first try's answer connects", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  press(S, /^Try again$/);
  await settle();
  assert.equal(w.pending.length, 2);
  w.pending[1].rej(Object.assign(new Error("Already processing unlock. Please wait."), { code: -32001 }));
  await settle();
  assert.equal(S.send.phase, "connecting");
  assert.equal(S.send.wallet, w);
  assert.equal(S.send.msg, null, "no failure said while Rabby still works on the first try");
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  const t = words(S);
  assert.match(t, /Rabby Wallet hasn't answered/);
  assert.doesNotMatch(t, /didn't answer/);
  w.pending[0].res([ME]);
  await settle();
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.account, ME);
});

test("a try that fails for another reason, with no other try open, ends the connect as before", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  w.pending[0].rej(Object.assign(new Error("Internal error"), { code: -32603 }));
  await settle();
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.wallet, null);
  assert.equal(S.send.msg, "Rabby Wallet didn't answer. Try again.");
});

test("a cancel in the wallet after a held Try again says so", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  press(S, /^Try again$/);
  await settle();
  w.pending[1].rej(Object.assign(new Error("Request already pending"), { code: -32002 }));
  await settle();
  assert.equal(S.send.phase, "connecting");
  // the person cancels the first try in the wallet
  w.pending[0].rej(Object.assign(new Error("User rejected the request."), { code: 4001 }));
  await settle();
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.wallet, null);
  assert.equal(S.send.msg, "You cancelled in Rabby Wallet. Nothing was connected.");
});

test("a wallet unlocked while it connects: 'is locked' goes within a second, and after the wait the page says it hasn't answered", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const w = rabby({ unlocked: false });
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  assert.equal(S.send.locked, true);
  assert.match(words(S), /Rabby Wallet is locked/);
  // the person unlocks; the wallet now asks whether to let the page in
  w.unlocked = true;
  t.mock.timers.tick(X.UNLOCK_CHECK_MS);
  await settle();
  assert.equal(S.send.locked, false);
  assert.doesNotMatch(words(S), /is locked/);
  assert.equal(underSign(page(S)), "Connecting to Rabby Wallet…", "the wait isn't over yet");
  t.mock.timers.tick(X.WALLET_WAIT_MS);
  await settle();
  const after = words(S);
  assert.match(after, /Rabby Wallet hasn't answered/);
  assert.match(after, /It may be locked, or waiting for you to approve this page\./);
  assert.doesNotMatch(after, /is locked/);
  // locked again: said again
  w.unlocked = false;
  t.mock.timers.tick(X.UNLOCK_CHECK_MS);
  await settle();
  assert.match(words(S), /Rabby Wallet is locked/);
});

test("once the wait is over the page redraws itself, with nothing pressed", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  let redraws = 0;
  const A = { rerender() { redraws++; }, go() {}, flash() {} };
  const view = () => X.sendPage(S, A, null).main;
  buttons(view(), /^Try again$/).pop().click();
  await settle();
  assert.equal(underSign(view()), "Connecting to Rabby Wallet…");
  const before = redraws;
  await settle();
  t.mock.timers.tick(X.WALLET_WAIT_MS - 100);
  await settle();
  assert.equal(redraws, before, "no redraw before the wait is over");
  t.mock.timers.tick(200);
  await settle();
  assert.ok(redraws > before, "a redraw once the wait is over");
  assert.match(textOf(view()).replace(/\s+/g, " "), /Rabby Wallet hasn't answered/);
});

test("the card that says the wallet hasn't answered: no padlock unless it is locked, and another wallet can be picked", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  const card = (v) => [...all(v, "div")].find((d) => d.getAttribute("data-wallet-wait"));
  let c = card(page(S));
  assert.ok(c, "the card");
  assert.ok((c.getAttribute("class") || "").split(" ").includes("walletwait"));
  assert.ok(!(c.getAttribute("class") || "").split(" ").includes("waitcard"), "not the signing card's class, whose phone rule moves buttons");
  const drawn = (el) => [...all(el, "path")].map((p) => p.getAttribute("d"));
  assert.ok(drawn(c).includes("M12 7v5.2l3.4 2"), "a clock, not a padlock, while the page can't tell");
  press(S, /^Try again$/);
  await settle();
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  press(S, /^Use another wallet$/);
  assert.equal(S.send.wallet, null);
  assert.equal(S.send.phase, "idle");
  // the first try answering later doesn't connect a wallet the person left
  w.pending[0].res([ME]);
  await settle();
  assert.equal(S.send.wallet, null);
  assert.equal(S.send.account, null, "nothing connected");
});

test("a wallet with no name of its own starts its sentences with a capital", () => {
  const w = rabby();
  w.info = { name: "", uuid: "x" };
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  const t = words(S);
  assert.match(t, /Your wallet hasn't answered/);
  assert.match(t, /Open your wallet from your browser's toolbar/);
});

test("Use another wallet, then the same wallet: a cancel of the first try in the wallet still says so", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  press(S, /^Use another wallet$/);
  assert.equal(S.send.wallet, null);
  // the same wallet again (as its button in the list does)
  S.send.wallet = w;
  S.send.phase = "connecting";
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  press(S, /^Try again$/);
  await settle();
  w.pending[1].rej(Object.assign(new Error("Already processing connect. Please wait."), { code: -32001 }));
  await settle();
  assert.equal(S.send.phase, "connecting", "Rabby still holds the first try");
  // the person closes Rabby's window: the first try is cancelled
  w.pending[0].rej(Object.assign(new Error("User rejected the request."), { code: 4001 }));
  await settle();
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.wallet, null);
  assert.equal(S.send.msg, "You cancelled in Rabby Wallet. Nothing was connected.");
});

test("Try again while the wallet still holds a try keeps the card up", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  press(S, /^Try again$/);
  await settle();
  assert.match(words(S), /Rabby Wallet hasn't answered/, "no grey Sign while the wallet holds the first try");
  assert.equal(buttons(page(S), /^Sign in Rabby Wallet$/).length, 0);
});

test("the unlock check stops once the page has moved on, and after its time", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const counted = (w) => { let n = 0; const f = w.provider._metamask.isUnlocked; w.provider._metamask.isUnlocked = async () => { n++; return f(); }; return () => n; };
  const tick = async (ms) => { for (let i = 0; i < ms / X.UNLOCK_CHECK_MS; i++) { t.mock.timers.tick(X.UNLOCK_CHECK_MS); await settle(); } };
  // Use another wallet
  let w = rabby({ unlocked: false });
  let n = counted(w);
  let S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  await tick(3000);
  assert.ok(n() >= 3, "asked while connecting");
  press(S, /^Use another wallet$/);
  let was = n();
  await tick(5000);
  assert.ok(n() <= was + 1, "stopped after Use another wallet");
  // the Send state reset (another visit to Send)
  w = rabby({ unlocked: false });
  n = counted(w);
  S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  await tick(2000);
  X.resetSend(S);
  was = n();
  await tick(5000);
  assert.ok(n() <= was + 1, "stopped once the Send state is gone");
  // its time over: it stops, and "locked" goes, since it can't be told any more
  w = rabby({ unlocked: false });
  n = counted(w);
  S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  assert.match(words(S), /Rabby Wallet is locked/);
  await tick(X.UNLOCK_CHECK_FOR_MS + 2000);
  was = n();
  assert.ok(was <= X.UNLOCK_CHECK_FOR_MS / X.UNLOCK_CHECK_MS + 2, "asked about once a second, no more");
  await tick(5000);
  assert.equal(n(), was, "stopped after its time");
  assert.equal(S.send.locked, false);
  const after = words(S);
  assert.match(after, /Rabby Wallet hasn't answered/);
  assert.doesNotMatch(after, /is locked/);
  // Try again asks again
  press(S, /^Try again$/);
  await settle();
  assert.equal(S.send.locked, true);
});

test("leaving Send stops the unlock check, and Cancel ends the connect", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const tick = async (ms) => { for (let i = 0; i < ms / X.UNLOCK_CHECK_MS; i++) { t.mock.timers.tick(X.UNLOCK_CHECK_MS); await settle(); } };
  const w = rabby({ unlocked: false });
  let n = 0;
  w.provider._metamask.isUnlocked = async () => { n++; return w.unlocked; };
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  S.path = "/transactions/send";
  press(S, /^Try again$/);
  await settle();
  await tick(3000);
  assert.ok(n >= 3, "asked while Send is shown");
  assert.match(words(S), /Rabby Wallet is locked/);
  // another page, by the menu
  S.path = "/transactions";
  await tick(2000);
  const was = n;
  await tick(5000);
  assert.equal(n, was, "stopped once Send is left");
  assert.equal(S.send.locked, false, "nothing said about the lock it can no longer tell");
  // back on Send: the card says it hasn't answered, and Try again asks again
  S.path = "/transactions/send";
  assert.match(words(S), /Rabby Wallet hasn't answered/);
  press(S, /^Try again$/);
  await settle();
  assert.equal(S.send.locked, true);
  // Cancel ends the connect as it leaves
  const cancel = [...all(page(S), "a")].filter((x) => textOf(x).trim() === "Cancel").pop();
  assert.ok(cancel, "Cancel");
  assert.equal(cancel.getAttribute("href"), "/transactions");
  cancel.click();
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.wallet, null);
  const after = n;
  await tick(5000);
  assert.ok(n <= after + 1, "stopped after Cancel");
});

// a click on a link as the browser gives it: the main button with no key,
// or with Ctrl, Cmd, Shift or Alt held, or the middle button
const clickWith = (el, o) => { for (const f of el.listeners.click || []) f({ currentTarget: el, button: 0, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, preventDefault() {}, stopPropagation() {}, ...o }); };
const cancelLink = (v) => [...all(v, "a")].filter((x) => textOf(x).trim() === "Cancel").pop();

test("the unlock check runs on every path Send is shown at, and stops on any other", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const tick = async (ms) => { for (let i = 0; i < ms / X.UNLOCK_CHECK_MS; i++) { t.mock.timers.tick(X.UNLOCK_CHECK_MS); await settle(); } };
  for (const path of ["/transactions/send", "/awards/send", "/awards/send/0x" + "ab".repeat(32)]) {
    const w = rabby({ unlocked: false });
    let n = 0;
    w.provider._metamask.isUnlocked = async () => { n++; return w.unlocked; };
    const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
    S.path = path;
    press(S, /^Try again$/);
    await settle();
    await tick(3000);
    assert.ok(n >= 3, `asked while Send is shown at ${path}`);
    assert.equal(S.send.locked, true, path);
    for (const other of ["/transactions", "/awards", "/account", "/transactions/sent"]) {
      S.path = other;
      await tick(2000);
      const was = n;
      await tick(3000);
      assert.equal(n, was, `stopped at ${other}`);
      assert.equal(S.send.locked, false);
      S.path = path;
      press(S, /^Try again$/);
      await settle();
    }
    w.pending.forEach((p) => p.rej(Object.assign(new Error("User rejected the request."), { code: 4001 })));
    await settle();
  }
});

test("after Cancel, a try the wallet answers late connects nothing", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  press(S, /^Try again$/);
  await settle();
  S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
  clickWith(cancelLink(page(S)), {});
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.wallet, null);
  w.pending[0].res([ME]);
  await settle();
  assert.equal(S.send.wallet, null, "no wallet");
  assert.equal(S.send.account, null, "no account");
  assert.equal(S.send.phase, "idle");
});

test("a Cancel opened elsewhere (Ctrl, Cmd, Shift, Alt or the middle button) leaves this page's connect as it was", async () => {
  for (const o of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
    const w = rabby();
    const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
    press(S, /^Try again$/);
    await settle();
    S.send.connectAt = Date.now() - X.WALLET_WAIT_MS - 1;
    const v = page(S);
    clickWith(cancelLink(v), o);
    assert.equal(S.send.phase, "connecting", JSON.stringify(o));
    assert.equal(S.send.wallet, w);
    // this page's card still works: Try again asks the same wallet
    buttons(v, /^Try again$/).pop().click();
    await settle();
    assert.equal(w.pending.length, 2);
    w.pending[0].res([ME]);
    await settle();
    assert.equal(S.send.account, ME);
    assert.equal(S.send.phase, "idle");
  }
});

test("Try again on a card drawn before the connect ended asks that card's wallet, and nothing breaks with no wallet", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() - X.WALLET_WAIT_MS - 1 });
  const v = page(S);
  // the connect ends (another tab of the app, or Use another wallet) while this card is still on screen
  S.send.wallet = null;
  S.send.phase = "idle";
  buttons(v, /^Try again$/).pop().click();
  await settle();
  assert.equal(S.send.wallet, w);
  assert.equal(S.send.phase, "connecting");
  assert.equal(w.calls.filter((c) => c === "eth_requestAccounts").length, 1);
});

test("the sign row's Cancel ends a connect still in its first seconds", async () => {
  const w = rabby();
  const S = state({ wallet: w, account: null, phase: "connecting", connectAt: Date.now() });
  const v = page(S);
  assert.equal(underSign(v), "Connecting to Rabby Wallet…");
  clickWith(cancelLink(v), {});
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.wallet, null);
  // on a form with a connected wallet, Cancel only leaves
  const S2 = state({ to: TO, amt: "5" });
  clickWith(cancelLink(page(S2)), {});
  assert.equal(S2.send.phase, "idle");
  assert.ok(S2.send.wallet, "the connected wallet stays");
});
