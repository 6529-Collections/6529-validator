// rc.13: Tor through a proxy program
// on this computer. The node finds the computer's proxy (tor.system_proxy)
// and never uses it by itself: the Tor screens offer it, Settings › Privacy
// sets one, and a proxy that doesn't answer (tor.use PROXY_DOWN) needs the
// holder at once. The address is said only behind How? and on Settings'
// row, and only to the holder.
//
//   node --test crates/node-ui/tools/proxy13.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const N = await import("../assets/network.js");
const Pe = await import("../assets/peers.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const SYS = "http://127.0.0.1:7890";
const DO = "Open the program that runs it, or stop using it.";
const words = (v) => textOf([v.banner, v.main].filter(Boolean));
const failedRelays = (st) => [{ way: "relays", state: "failed", reason: "TIMEOUT", since_unix: st.now_unix - 420, ended_unix: st.now_unix - 300 }];

// Tor blocked on this network, every way failed so far; `tor` on top.
function blocked(tor = {}) {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")], peers: 0 });
  st.tor = { ...st.tor, state: "BLOCKED", reason: "TIMEOUT", since_unix: st.now_unix - 420, attempts: failedRelays(st), without_tor_here: false, proxy: false, ...tor };
  return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
}
// The proxy Tor goes through isn't answering, its program closed.
// A bridge under way too: nothing to wait for all the same.
const down = () => blocked({ state: "BOOTSTRAPPING", reason: undefined, attempts: [{ way: "relays", state: "failed", since_unix: 0 }, { way: "obfs4", state: "trying", since_unix: 0 }], proxy: true, proxy_url: SYS, system_proxy: SYS, proxy_answers: false });
const lookOnly = (S) => { S.session = { ...S.session, admin: false }; return S; };
// Welcome, before setup, with `S`'s Tor.
function welcomeOf(S) {
  const fresh = status({ today: D1 - 1, noKey: true });
  const { use: _use, ...raw } = S.status.tor;
  fresh.tor = { ...fresh.tor, ...raw };
  const W = state(fresh, { setup: undefined });
  W.session = S.session;
  return W;
}

const optionLines = (v) => all(all(all(v.main, "div.toropts")[0], "ol")[0], "li").map((li) => textOf(all(li, "p.toptl")[0]).replace(/ How\?.*$/, ""));
const button = (n, label) => all(n, "button").find((b) => textOf(b) === label);
const press = async (b) => (b.onclick ? b.onclick() : b.click());

test("blocked, with this computer's proxy: offered first, one press, the address only behind How?", async () => {
  const S = blocked({ system_proxy: SYS });
  const A = actions();
  const v = V.today(S, A);
  const lines = optionLines(v);
  assert.equal(lines[0], "Use this computer's proxy for Tor. This computer goes online through a proxy program. Tor can go through it too.");
  assert.ok(!lines.some((l) => l.includes("127.0.0.1")), "the address is behind How?");
  const opts = all(v.main, "div.toropts")[0];
  assert.match(textOf(opts), /This computer's proxy is at 127\.0\.0\.1:7890\. Some networks let connections out only through a proxy program\. The proxy sees that this computer connects to Tor, never what it sends\./);
  await press(button(opts, "Use it for Tor"));
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "configure", tor_proxy: SYS }]);
  // Welcome's fold, before setup, offers it the same way.
  assert.ok(button(U.welcome(welcomeOf(S), actions()).main, "Use it for Tor"), "Welcome's What you can do");
});

test("blocked, without one: no proxy item; a page that can only look offers nothing to press", () => {
  const v = V.today(blocked(), actions());
  assert.ok(!optionLines(v).some((l) => /proxy/i.test(l)), optionLines(v).join(" | "));
  assert.ok(!button(V.today(lookOnly(blocked({ system_proxy: SYS })), actions()).main, "Use it for Tor"));
  // Already through a proxy: nothing to offer.
  const through = V.today(blocked({ system_proxy: SYS, proxy: true, proxy_url: SYS }), actions());
  assert.ok(!button(through.main, "Use it for Tor"));
});

test("connected through a proxy: one line says so, never its address", () => {
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.tor = { ...st.tor, state: "READY", proxy: true, proxy_url: SYS, system_proxy: SYS };
  const texts = (s) => V.machineLines(state(s)).filter(Boolean).map((l) => l[2]);
  const card = (s) => V.machineLines(state(s), { card: true }).filter(Boolean).map((l) => l[2]);
  assert.ok(texts(st).includes("Through this computer's proxy"), texts(st).join(" | "));
  assert.ok(card(st).includes("Through this computer's proxy"), "on Today's card too");
  st.tor = { ...st.tor, proxy_url: "socks5://192.0.2.20:1080" };
  assert.ok(texts(st).includes("Through a proxy you set"), texts(st).join(" | "));
  assert.ok(!texts(st).concat(card(st)).some((t) => /192\.0\.2\.20|127\.0\.0\.1/.test(t || "")), "no address");
  st.tor = { ...st.tor, proxy: false, proxy_url: undefined };
  assert.ok(!texts(st).some((t) => /proxy/.test(t || "")), "no proxy, no line");
});

test("the proxy isn't answering: Today needs the holder, its step and button, nothing to wait for, the address behind How?", async () => {
  const S = down();
  assert.equal(S.status.tor.use, "PROXY_DOWN");
  const A = actions();
  const v = V.today(S, A);
  assert.equal(v.top.status, "need");
  const t = words(v);
  assert.match(t, /The proxy for Tor isn't answering\./);
  // What Tor does beside the proxy's How?, under the button (14 Nov)
  const lede = textOf(all(v.main, "p.lede")[0]);
  assert.match(t, /What Tor does /);
  assert.match(lede, /^Open the program that runs it, or stop using it\. This computer can still sign today until /);
  assert.ok(lede.split(/\s+/).length <= 20, `${lede.split(/\s+/).length} words`);
  assert.match(t, /Tor goes through the proxy at 127\.0\.0\.1:7890\./, "behind How?");
  await press(button(v.main, "Stop using the proxy"));
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "configure", tor_proxy: "" }]);
  // The options list doesn't say it twice, and offers no wait: every
  // bridge goes through the same silent proxy.
  const lines = optionLines(v);
  assert.ok(!lines.some((l) => /proxy/i.test(l)), lines.join(" | "));
  // With a bridge under way, still nothing to wait for (the first item's
  // guard), on Today and in Welcome's fold.
  assert.doesNotMatch(textOf(all(v.main, "div.toropts")[0]), /Wait while it tries bridges|Wait for its next try/);
  assert.equal(V.torNow(V.torWay(S)), null);
  assert.equal(V.torStuckWords(S.status), "The proxy for Tor isn't answering");
  // A page that can only look: the words, no button.
  assert.ok(!button(V.today(lookOnly(down()), actions()).main, "Stop using the proxy"));
});

test("the proxy isn't answering, on Welcome, This computer, Network and Settings: the same words, never Tor blocked or bridges", () => {
  const S = down();
  const w = U.welcome(welcomeOf(S), actions());
  assert.match(words(w), /Proxy not answering/);
  assert.match(words(w), /The proxy for Tor isn't answering\. You can set up now\. Open the program that runs it, or stop using it\./);
  assert.equal(all(w.main, "button").filter((b) => textOf(b) === "Stop using the proxy").length, 1, "under the card, not again in the fold");
  assert.doesNotMatch(textOf(all(w.main, "div.toropts")[0]), /Wait while it tries bridges|Wait for its next try/);
  assert.ok(!button(U.welcome(lookOnly(welcomeOf(down())), actions()).main, "Stop using the proxy"));
  const m = words(P.thisMachine(S, actions()));
  assert.match(m, /The proxy for Tor isn't answering\./);
  assert.doesNotMatch(m, /Tor is blocked|trying bridges|Bridges may help/);
  const n = words(N.network(S, actions()));
  assert.match(n, new RegExp(`The proxy for Tor isn't answering ${DO.replace(/[.,]/g, "\\$&")}`));
  assert.doesNotMatch(n, /Tor is blocked/);
  S.peers = { peers: [], running: true, connected: 0, editable: true, tor: true, devnet: false, bootstrap: null };
  S.peersAt = Date.now();
  const pe = textOf(Pe.peersCard(S, { ...actions(), rerender() {} }));
  assert.match(pe, /The proxy for Tor isn't answering\. Today says what to do\./);
  assert.doesNotMatch(pe, /Bridges in Settings/);
  const set = words(P.settings(settingsState({}, S.status.tor), actions(), ""));
  assert.match(set, /Proxy not answering/);
  // The readiness steps: the proxy's own blocker, its words and its link.
  const r = V.readiness(S);
  const step = r.steps.find((x) => x.blocker);
  assert.equal(step && step.blocker, "proxy");
  assert.deepEqual(step.link, ["Change the proxy", "/settings#privacy"]);
  assert.match(textOf(V.closeLine(S, r)), /^The proxy for Tor isn't answering\. Open the program that runs it, or stop using it in Settings › Privacy ?\./);
  assert.equal(textOf(V.closeLine(S, r, { lean: true })), DO);
});

function settingsState(settings = {}, tor = {}) {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT });
  const { use: _use, ...raw } = tor;
  st.tor = { ...st.tor, ...raw };
  return state(st, { setup: { detected_mode: "home", reason: "", os: "windows", device: "PC", configurable: ["tor_enabled", "tor_proxy"], settings: { tor_enabled: true, bridges: 0, ...settings }, settings_saved: null } });
}
const proxyRow = (v) => all(v.main, "div.setrow").find((r) => /^Proxy for Tor/.test(textOf(r)));

test("Settings › Privacy: Proxy for Tor as it is in effect, this computer's with Use it, a box to set one", async () => {
  let S = settingsState({}, { system_proxy: SYS });
  let A = actions();
  let v = P.settings(S, A, "");
  assert.match(textOf(proxyRow(v)), /None\. Tor connects without one\./);
  assert.doesNotMatch(words(v), /http:\/\//, "no address with its scheme");
  const sys = all(v.main, "p").find((p) => p.id === "systemproxy");
  assert.equal(textOf(sys).replace(/ Use it$/, ""), "This computer's proxy: 127.0.0.1:7890.");
  await press(button(sys, "Use it"));
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "configure", tor_proxy: SYS }]);
  // Set live (the running settings still say the start's): the status's.
  S = settingsState({ tor_proxy: null }, { system_proxy: SYS, proxy: true, proxy_url: SYS });
  v = P.settings(S, actions(), "");
  assert.match(textOf(proxyRow(v)), /Tor goes through the proxy at 127\.0\.0\.1:7890\./);
  assert.ok(!all(v.main, "p").some((p) => p.id === "systemproxy"));
  // Stopped live, the start's settings still naming it: no proxy.
  S = settingsState({ tor_proxy: SYS }, { system_proxy: SYS, proxy: false });
  assert.match(textOf(proxyRow(P.settings(S, actions(), ""))), /None\. Tor connects without one\./);
  // The box: prefilled, saved as typed.
  S = settingsState({}, { system_proxy: SYS, proxy: true, proxy_url: SYS });
  S.proxyEdit = true;
  A = actions();
  v = P.settings(S, A, "");
  const inp = all(v.main, "input").find((i) => i.id === "torproxy");
  assert.equal(inp.value, SYS);
  inp.value = " socks5://127.0.0.1:7891 ";
  await press(button(v.main, "Save proxy"));
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "configure", tor_proxy: "socks5://127.0.0.1:7891" }]);
  // A page that can only look: no Change, no Use it.
  v = P.settings(lookOnly(settingsState({}, { system_proxy: SYS })), actions(), "");
  assert.ok(!button(proxyRow(v), "Set a proxy") && !all(v.main, "p").some((p) => p.id === "systemproxy"));
  // A page that can only look reads that one is used, not where.
  v = P.settings(lookOnly(settingsState({}, { proxy: true })), actions(), "");
  assert.match(textOf(proxyRow(v)), /Tor goes through a proxy you set\./);
  assert.ok(all(proxyRow(v), "span.mark").some((m) => textOf(m) === "Set"), "the Set mark");
  // A validator with its own onion service: saved for the next start.
  S = settingsState({}, { proxy: false });
  S.setup.settings_saved = { tor_enabled: true, tor_proxy: SYS };
  assert.match(words(P.settings(S, actions(), "")), /Tor goes through the proxy at 127\.0\.0\.1:7890 from the next start\./);
  // Stopped for the next start: the node leaves the field out.
  S = settingsState({}, { proxy: true, proxy_url: SYS });
  S.setup.settings_saved = { tor_enabled: true };
  assert.match(words(P.settings(S, actions(), "")), /Tor connects without a proxy from the next start\./);
  // A node without the field: no row.
  S = settingsState({}, { system_proxy: SYS });
  S.setup.configurable = ["tor_enabled"];
  assert.ok(!proxyRow(P.settings(S, actions(), "")));
});

test("the success words only when the node says it is in effect now", async () => {
  const flashes = [];
  const A = (reply) => ({ control: async () => reply, flash: (t) => flashes.push(t) });
  await V.setProxy(A({ reply: "configured", warnings: [], restart: false }), SYS, "now");
  await V.setProxy(A({ reply: "configured", warnings: ["Saved to config.toml. Restart the validator"], restart: true }), SYS, "next start: not this");
  await V.setProxy(A(null), SYS, "refused: not this");
  await V.setProxy(A({ reply: "configured", warnings: ["The validator did not finish the change in time. It goes on by itself; look again in a minute."], restart: false }), SYS, "under way: not this");
  assert.deepEqual(flashes, ["now"]);
});
