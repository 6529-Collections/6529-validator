// 0.30: one-time links for another device. Testers copied the page's link
// to a phone, which can't open it: that link is this computer's, at
// 127.0.0.1, and opens only here. Send, Keys' Authorize step and Settings ›
// Access now name two links: "This computer", as before, and "Another
// device", at the home-network address Settings › Access shows (routes.rs
// `device`), drawn as a QR code of the link alone beside the link itself,
// good once within 5 minutes. With Access off it makes no link and says how
// to turn Access on. The node's answers are routes.rs's.
//
//   node --test crates/node-ui/tools/lanlinks30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const X = await import("../assets/send.js");

const HOME = "192.168.1.20:41234";
const TOKEN = "be".repeat(32);
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };

// POST /api/v1/session/login-url as routes.rs answers it: another device's
// link at the home-network address, this computer's on loopback; `answer`
// stands in for the node when a test needs another answer.
const asked = [];
let answer = null;
globalThis.fetch = async (path, o = {}) => {
  const b = o.body ? JSON.parse(o.body) : null;
  asked.push([path, b]);
  if (answer && b && b.device === "other") return answer();
  const at = b && b.device === "other" ? HOME : "127.0.0.1:41234";
  return { ok: true, status: 200, json: async () => ({ url: `http://${at}/login?token=${TOKEN}${b && b.next ? `&next=${b.next}` : ""}` }) };
};
const press = (main, label) => {
  const b = all(main, "button").find((x) => textOf(x) === label);
  assert.ok(b, `a button "${label}"`);
  b.click();
};
// The QR code's own modules, as the page drew them, against the code of
// exactly `text`: the same path, module for module.
function qrIs(main, text) {
  const svg = all(main, "svg")[0];
  assert.ok(svg && svg.classList.contains("qr"), "a QR code");
  const q = L.qrMatrix(text);
  let d = "";
  q.rows.forEach((row, r) => row.forEach((x, c) => { if (x) d += `M${c + 4} ${r + 4}h1v1h-1z`; }));
  assert.equal(all(svg, "path")[0].getAttribute("d"), d, "the code of the link and nothing else");
}
// What the panel says, and the link it shows: its time limit, unless the
// line above it said it already (Keys' caption, Settings' line).
const PANEL = /Scan it with your phone's camera, or open the link on the other device\. ?(Copy the link )?It works once, within 5 minutes, on a device on the same home network\./;
const PANEL_SAID = /Scan it with your phone's camera, or open the link on the other device\. ?(Copy the link )?Open it on a device on the same home network\./;
const shownLink = (main) => all(main, "input").find((i) => i.getAttribute("aria-label") === "The one-time link for another device").getAttribute("value");

// ---------------------------------------------------------------- Send
const NOW = 1797000000000;
function sendState(lan) {
  return {
    session: { admin: true, mode: "node", network: "devnet", app: true, lan },
    chain: { state: "live", reason: null, start_day: 20774, network_id: "0x" + "4e".repeat(32), registry_domain: "0x" + "ab".repeat(32), head: { height: 4710, slot: 4721, time: NOW }, currency: { symbol: "$fake6529", decimals: 18, test: true } },
    awards: { account: "0x7a3f00000000000000000000000000000000c91e", kind: "address", role: "signer", spendable: "21620810000000000000000", vesting: "0" },
  };
}

test("Send: this computer's link and another device's, each named; another device's is a QR code of the link alone, with the link, once within 5 minutes", async () => {
  globalThis.window.ipc = { postMessage() {} };
  try {
    asked.length = 0;
    const S = sendState(true);
    const A = actions();
    A.rerender = () => {};
    let v = X.sendPage(S, A, null);
    assert.match(textOf(v.main), /Another browser\. Open Send there with a one-time link\. Link for this computer Link for another device/);
    // this computer's, as before: made on the press, for this computer only
    asked.length = 0;
    press(v.main, "Link for this computer");
    await settle();
    assert.deepEqual(asked.map(([, b]) => b), [{ next: "/transactions/send", local: true }]);
    // another device's: at the home-network address, opening Send
    asked.length = 0;
    press(v.main, "Link for another device");
    await settle();
    assert.deepEqual(asked.map(([, b]) => b), [{ device: "other", next: "/transactions/send" }]);
    v = X.sendPage(S, A, null);
    const url = shownLink(v.main);
    assert.equal(url, `http://${HOME}/login?token=${TOKEN}&next=/transactions/send`);
    qrIs(all(v.main, ".devpanel")[0], url);
    assert.match(textOf(v.main), PANEL);
    assert.equal(all(all(v.main, ".devpanel")[0], "svg")[0].getAttribute("aria-label"), "QR code of the one-time link for another device");
    // never "LAN", "bind" or "token" on the page
    assert.doesNotMatch(textOf(v.main), /\bLAN\b|\bbind\b|\btoken\b/i);
  } finally { delete globalThis.window.ipc; }
});

test("with Access off, another device's link is never made: the page says how to turn Access on", async () => {
  globalThis.window.ipc = { postMessage() {} };
  try {
    asked.length = 0;
    const S = sendState(false);
    const A = actions();
    let v = X.sendPage(S, A, null);
    press(v.main, "Link for another device");
    await settle();
    // the app's window makes this computer's link ahead (sessionLink); none for another device
    assert.deepEqual(asked.filter(([, b]) => b && b.device), [], "nothing asked of the node for another device");
    v = X.sendPage(S, A, null);
    const t = textOf(v.main).replace(/ \./g, ".");
    assert.match(t, /Another device opens this page only with Access on\. Turn it on in Settings\./);
    const to = all(v.main, "a").find((a) => textOf(a) === "Turn it on in Settings");
    assert.equal(to.getAttribute("href"), "/settings/access");
    assert.equal(all(v.main, "svg.qr").length, 0, "no code");
  } finally { delete globalThis.window.ipc; }
});

test("the node's own words when it has no link for another device, and nothing drawn from an answer that isn't a link", async () => {
  globalThis.window.ipc = { postMessage() {} };
  try {
    const A = actions();
    const words = "This computer has no address on a home network for another device to open. Check that it's connected to one.";
    answer = () => ({ ok: false, status: 409, json: async () => ({ error: words }) });
    const S = sendState(true);
    press(X.sendPage(S, A, null).main, "Link for another device");
    await settle();
    let v = X.sendPage(S, A, null);
    assert.ok(textOf(v.main).includes(words));
    assert.equal(all(v.main, "svg.qr").length, 0);
    for (const odd of ["javascript:alert(1)", `http://${HOME}/login?token=${TOKEN} https://evil.example`, `https://evil.example/?u=http://${HOME}/login?token=${TOKEN}`]) {
      answer = () => ({ ok: true, status: 200, json: async () => ({ url: odd }) });
      press(X.sendPage(S, A, null).main, "Link for another device");
      await settle();
      v = X.sendPage(S, A, null);
      assert.equal(all(v.main, "svg.qr").length, 0, odd);
      assert.match(textOf(v.main), /The validator sent back something that isn't a link\. Try again\./, odd);
    }
  } finally { answer = null; delete globalThis.window.ipc; }
});

test("after 5 minutes the page no longer shows another device's link", async () => {
  globalThis.window.ipc = { postMessage() {} };
  const real = Date.now;
  try {
    let now = real();
    Date.now = () => now;
    const S = sendState(true);
    const A = actions();
    press(X.sendPage(S, A, null).main, "Link for another device");
    await settle();
    now += 5 * 60 * 1000 - 1000;
    assert.equal(all(X.sendPage(S, A, null).main, "svg.qr").length, 1, "within its 5 minutes");
    now += 2000;
    assert.equal(all(X.sendPage(S, A, null).main, "svg.qr").length, 0, "past them");
  } finally { Date.now = real; delete globalThis.window.ipc; }
});

// ---------------------------------------------------------------- Keys
const D1 = V.MAINNET_FIRST_DAY;
function authorizeStep(lan) {
  store.clear();
  const st = status({ today: D1 - 1, now: (D1 - 1) * DAY + 20 * 3600, history: "NONE", cycles: [rec(D1 - 1, "OPEN")], pending: ["GRANT"] });
  const S = state(st, { setup: undefined });
  S.session.lan = lan;
  S.gf = { phase: "connect" };
  S.path = "/setup/authorize";
  return S;
}

test("Keys' Authorize step, no wallet in this browser: both links, and another device's opens the same step", async () => {
  asked.length = 0;
  const S = authorizeStep(true);
  const A = actions();
  let v = U.authorize(S, A);
  assert.match(textOf(v.main), /No wallet in this browser Open this step where your wallet is, with a one-time link\. Link for this computer Link for another device Each link is private and works once, within 5 minutes\./);
  press(v.main, "Link for another device");
  await settle();
  assert.deepEqual(asked.map(([, b]) => b), [{ device: "other", next: "/setup/authorize" }]);
  v = U.authorize(S, A);
  const url = shownLink(v.main);
  assert.equal(url, `http://${HOME}/login?token=${TOKEN}&next=/setup/authorize`);
  qrIs(all(v.main, ".devpanel")[0], url);
  // the time limit once, in the caption
  assert.match(textOf(v.main), PANEL_SAID);
  assert.equal((textOf(v.main).match(/within 5 minutes/g) || []).length, 1, "said once");
});

test("a page opened on another device offers no link for this computer, whose 127.0.0.1 is that device", () => {
  const was = globalThis.location.host;
  try {
    const S = authorizeStep(true);
    globalThis.location.host = HOME;
    let t = textOf(U.authorize(S, actions()).main);
    assert.doesNotMatch(t, /Link for this computer/);
    assert.match(t, /Link for another device Each link is private and works once, within 5 minutes\./);
    globalThis.location.host = "127.0.0.1:41234";
    t = textOf(U.authorize(S, actions()).main);
    assert.match(t, /Link for this computer Link for another device/);
    // the node's own answer wins where it gives one (GET /api/v1/session
    // `here`, as it checks a link for this computer): a ui.bind on the
    // home network opened here by that address, and a page that isn't here
    globalThis.location.host = HOME;
    S.session.here = true;
    assert.match(textOf(U.authorize(S, actions()).main), /Link for this computer Link for another device/);
    globalThis.location.host = "127.0.0.1:41234";
    S.session.here = false;
    assert.doesNotMatch(textOf(U.authorize(S, actions()).main), /Link for this computer/);
  } finally { globalThis.location.host = was; }
});

// ---------------------------------------------------------------- Settings
const T = 20763;
function access(on, os = "macos") {
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { bind: on ? "0.0.0.0:41234" : "127.0.0.1:41234", grants: [grant({ from: T - 3 })] });
  S.session.lan = on;
  S.session.lan_at = on ? HOME : null;
  S.setup = { ...S.setup, os };
  return S;
}

test("Settings › Access, on: a phone's link made here is another device's, at the address it shows, with no step to open", async () => {
  asked.length = 0;
  const S = access(true);
  const A = actions();
  let v = P.settings(S, A, "access");
  const t = textOf(v.main).replace(/ \./g, ".").replace(/ ,/g, ",");
  assert.ok(t.includes(`A phone opens it at ${HOME} with a one-time link, made here. Each link works once, within 5 minutes.`), t);
  // about other devices: their link alone, beside the menu's This computer
  assert.match(t, /made here\. Each link works once, within 5 minutes\. [^]*Link for another device/);
  assert.doesNotMatch(t, /Link for this computer/);
  press(v.main, "Link for another device");
  await settle();
  assert.deepEqual(asked.map(([, b]) => b), [{ device: "other" }]);
  v = P.settings(S, A, "access");
  const url = shownLink(v.main);
  assert.equal(url, `http://${HOME}/login?token=${TOKEN}`);
  qrIs(all(v.main, ".devpanel")[0], url);
  assert.match(textOf(v.main), PANEL_SAID, "the time limit is in the line above");
  // off: no link at all, as before
  const off = textOf(P.settings(access(false), A, "access").main);
  assert.doesNotMatch(off, /Link for another device/);
});

test("another device's panel never shows a loopback link, which on that device is the device itself", async () => {
  globalThis.window.ipc = { postMessage() {} };
  try {
    const S = sendState(true);
    const A = actions();
    for (const lo of ["127.0.0.1:41234", "localhost:41234", "[::1]:41234", "127.9.9.9:41234"]) {
      answer = () => ({ ok: true, status: 200, json: async () => ({ url: `http://${lo}/login?token=${TOKEN}&next=/transactions/send` }) });
      press(X.sendPage(S, A, null).main, "Link for another device");
      await settle();
      const v = X.sendPage(S, A, null);
      assert.equal(all(v.main, "svg.qr").length, 0, lo);
      assert.ok(!all(v.main, "input").some((i) => /127\.|localhost|\[::1\]/.test(i.getAttribute("value") || "")), lo);
      assert.match(textOf(v.main), /The validator sent back something that isn't a link\. Try again\./, lo);
    }
    // and one kept from before is never drawn
    S.devLink = { next: "/transactions/send", at: Date.now(), busy: false, url: `http://127.0.0.1:41234/login?token=${TOKEN}`, err: null, off: false };
    assert.equal(all(X.sendPage(S, A, null).main, "svg.qr").length, 0);
  } finally { answer = null; delete globalThis.window.ipc; }
});
