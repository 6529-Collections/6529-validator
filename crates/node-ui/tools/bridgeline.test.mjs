// B139: rc.7 took the bridge page's address, pasted from the page's own
// Copy, as a bridge line, and the validator then stopped at every start.
// Settings checks each line as it is typed or pasted and shows the node's
// refusal under the box; the address and its Copy are a step apart from
// the box; lines a start left out are listed with one button to remove
// them; and the alert says so (lib.js bridgeCheck, pages.js settings).
//
//   node --test crates/node-ui/tools/bridgeline.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { status, state, actions } from "./fixtures.mjs";

installDom();
const L = await import("../assets/lib.js");
const P = await import("../assets/pages.js");

const PAGE = "bridges.torproject.org/bridges?transport=vanilla";
const FP = "0123456789ABCDEF0123456789ABCDEF01234567";
const WEB = "That's the address of the page that gives bridge lines, not a line itself. Open it in a browser and copy the lines it shows.";

test("the bridge page's address is said to be the page, never taken as a line", () => {
  assert.equal(L.BRIDGES_AT, PAGE, "the address the page itself copies");
  assert.deepEqual(L.bridgeLineProblem(PAGE), { why: "web" });
  assert.equal(L.bridgeCheck(PAGE, true), WEB, "said as it is pasted or typed");
  for (const w of [`https://${PAGE}`, "bridges.torproject.org", "www.torproject.org", `Bridge ${PAGE}`]) assert.deepEqual(L.bridgeLineProblem(w), { why: "web" }, w);
  assert.match(L.bridgeCheck(`192.0.2.10:443 ${FP}\n${PAGE}`, false), /^Line 2 is the address of the page that gives bridge lines/);
});

test("the shapes rc.8 carries pass, and a transport it lacks is named", () => {
  for (const l of [
    `192.0.2.10:443 ${FP}`,
    `[2001:db8::1]:443 ${FP}`,
    `obfs4 192.0.2.7:443 ${FP} cert=a+b/c== iat-mode=0`,
    `Bridge obfs4 192.0.2.7:443 ${FP} cert=x iat-mode=0`,
    `webtunnel [2001:db8::1]:443 ${FP} url=https://example.com/x ver=0.0.3`,
    `snowflake 192.0.2.3:80 ${FP} fingerprint=${FP} url=https://example.com/ fronts=example.net ice=stun:stun.example.org:3478 utls-imitate=hellorandomizedalpn`,
  ]) assert.equal(L.bridgeLineProblem(l), null, l);
  assert.equal(L.bridgeCheck(`meek_lite 192.0.2.18:80 ${FP} url=https://example.com/`, false), "This line needs meek_lite, which this validator doesn't have. It takes plain, obfs4, WebTunnel and Snowflake bridges.");
  for (const bad of ["garbage", "192.0.2.10:443", `192.0.2.10:443 ${FP} cert=x`, `obfs4 192.0.2.7:443 cert=x ${FP}`, "obfs4 192.0.2.7:443 0123 cert=x"]) {
    assert.match(L.bridgeCheck(bad, false), /^This line isn't a bridge line Tor can read\. A bridge line has an address with its port/, bad);
  }
  // A line being typed is not called unreadable until it is done.
  assert.equal(L.bridgeCheck("obfs4 192.0.2.7:44", true), null);
  assert.match(L.bridgeCheck("obfs4 192.0.2.7:44\n", true), /isn't a bridge line Tor can read/);
  assert.equal(L.bridgeCheck("", false), null);
});

function settingsState(settings = {}, saved = null) {
  const st = status();
  const S = state(st, { setup: { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", configurable: ["bridges", "tor_enabled"], settings: { tor_enabled: true, bridges: 0, ...settings }, settings_saved: saved } });
  S.wantHash = "bridges";
  return S;
}

test("the address and its Copy are step 1, the box step 2, checked as the holder types or pastes", async () => {
  const S = settingsState();
  const v = P.settings(S, actions(), "");
  const box = all(v.main, "div.pastebox").find((x) => x.id === "bridges");
  assert.ok(box, "the box is open on #bridges");
  const t = textOf(box);
  assert.match(t, /^1\. Get bridge lines To get some, open this address in a browser and copy the lines it shows\./);
  assert.match(t, /bridges\.torproject\.org Copy address 2\. Paste the lines here Paste the lines the bridge page gave you, one per line\./);
  // The Copy sits in its own card, never beside the box it could be pasted into.
  const step1 = all(box, "div.card")[0];
  assert.ok(all(step1, "button").some((b) => textOf(b) === "Copy address"));
  assert.equal(all(step1, "textarea").length, 0);
  const ta = all(box, "textarea")[0];
  assert.equal(ta.getAttribute("aria-describedby"), "bridgecheck");
  const said = () => textOf(all(box, "div").find((x) => x.id === "bridgecheck"));
  assert.equal(said(), "");
  ta.value = PAGE;
  for (const f of ta.listeners.input) f();
  assert.equal(said(), WEB);
  assert.equal(S.bridgeText, PAGE, "kept across the page's redraws");
  // A paste is checked once the pasted text is in.
  ta.value = `192.0.2.10:443 ${FP}`;
  for (const f of ta.listeners.paste) f();
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(said(), "");
  // Drawn again, the box holds what was typed and what was said.
  ta.value = PAGE;
  for (const f of ta.listeners.blur) f();
  const again = all(P.settings(S, actions(), "").main, "textarea")[0];
  assert.equal(again.value, PAGE);
});

test("a refusal at save shows under the box, and the lines stay", async () => {
  const S = settingsState();
  const A = actions();
  A.control = async (c) => { A.calls.push(["control", c]); S.flashMsg = [true, "That's the address of the page that gives bridge lines, not a line itself. Open it in a browser and copy the lines it shows."]; return null; };
  const v = P.settings(S, A, "");
  const ta = all(v.main, "textarea")[0];
  ta.value = `${PAGE}\n`;
  const save = all(v.main, "button").find((b) => textOf(b) === "Save bridges");
  save.click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(A.calls[0], ["control", { command: "configure", bridges: [PAGE] }]);
  assert.equal(S.bridgeEdit, true, "the box stays open");
  assert.equal(S.flashMsg, null, "said under the box, not in the strip");
  const box = all(P.settings(S, A, "").main, "div.pastebox").find((x) => x.id === "bridges");
  assert.match(textOf(box), /Paste the lines the bridge page gave you, one per line\. That's the address of the page that gives bridge lines/);
  assert.equal(all(box, "textarea")[0].value, `${PAGE}\n`);
});

test("lines a start left out are listed by their start, and one click removes them", async () => {
  const bad = [{ line: "bridges.torproject.org/bridg…", why: "WEB_ADDRESS" }];
  // The running node left it out; config.toml still lists it.
  const S = settingsState({}, { tor_enabled: true, bridges: 1, bad_bridges: bad });
  S.wantHash = null;
  const A = actions();
  const v = P.settings(S, A, "");
  const card = all(v.main, "div.card").find((x) => x.id === "bridges-skipped");
  assert.ok(card);
  assert.equal(textOf(card), "Tor skips a bridge line it can't use. bridges.torproject.org/bridg… The address of the page that gives bridge lines, not a line itself. This computer runs without it. Remove it");
  all(card, "button").find((b) => textOf(b) === "Remove it").click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(A.calls[0], ["control", { command: "configure", remove_bad_bridges: true }]);
  // Two, of two kinds.
  const two = settingsState({ bad_bridges: [...bad, { line: "meek_lite 192.0.2.18:80 0123…", why: "TRANSPORT", transport: "meek_lite" }] });
  two.wantHash = null;
  const t = textOf(all(P.settings(two, actions(), "").main, "div.card").find((x) => x.id === "bridges-skipped"));
  assert.match(t, /^Tor skips 2 bridge lines it can't use\. /);
  assert.match(t, /Needs meek_lite, which this validator doesn't have\. This computer runs without them\. Remove them$/);
  // None left: no card.
  const none = settingsState({}, { tor_enabled: true, bridges: 0 });
  none.wantHash = null;
  assert.equal(all(P.settings(none, actions(), "").main, "div.card").filter((x) => x.id === "bridges-skipped").length, 0);
});

test("the alert says a line was skipped and leads to Settings", () => {
  const al = { id: "BRIDGE_LINE", code: "BRIDGE_LINE", level: "AL2", cycle_day: null, raised_unix: 0, acknowledged: false, message: "Tor skipped the bridge line \"bridges.torproject.org/bridg…\" because it's the address of the page that gives bridge lines, not a line itself. The validator runs without it." };
  assert.equal(P.alertText(al, null), "**Tor skips a bridge line it can't use.** The validator runs without it.");
});
