// Settings › Peers › Help new validators find the network (p2p.bootstrap_service):
// the setting's row in the validator's words (src/peers.rs `words::BOOTSTRAP_*`),
// its switch for an admin, what waits for a restart, and the address
// others add under This validator once it runs.
//
//   node --test crates/node-ui/tools/bootstrap.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const Pe = await import("../assets/peers.js");

const ID = "12D3KooWJ3YcdGBJwiTLx8uvYUXyZQCVtusAydXw47Ae3N2NpUWo";
const ONION = `/onion3/${"a".repeat(56)}:6529`;
const PRIVACY = "Others will be able to recognise this computer's validator across restarts, but not where it is.";
const UPTIME = "Turn it on only on a computer that stays on most of the time.";
const LINK = "On a computer with a key, validators that connect can tell which identity it signs for and when it's on, though not where it is.";
const APART = "If you have a spare computer, run this there, without a key.";
const OFF = "Turned off, it gets a new address at its next start.";

const view = (bootstrap, running = true) => ({
  peers: [], running, connected: running ? 2 : 0, editable: true, tor: true,
  devnet: false, bootstrap,
});
const state = (v, admin, announced = []) => ({
  session: { mode: "node", reads: true, admin },
  peers: v,
  peersAt: Date.now(),
  status: { net: { peer_id: ID, announced } },
});
const A = { rerender() {} };
const row = (card) => all(card, "div").find((d) => d.id === "bootstrap") || null;
const buttons = (n) => all(n, "button").map((b) => textOf(b));
const toggle = (r) => all(r, "button.sw")[0];

test("off at home with Tor: what it does and costs, word for word, and a switch", () => {
  const S = state(view({ available: true, on: false, active: false }), true);
  const r = row(Pe.peersCard(S, A));
  assert.ok(r, "the setting's row is on the card");
  const t = textOf(r);
  assert.match(t, /^Help new validators find the network /);
  assert.ok(t.includes(PRIVACY), t);
  assert.ok(t.includes(UPTIME), t);
  assert.ok(t.includes(OFF), "turned off, the address changes (rc.18)");
  assert.ok(!t.includes(LINK) && !t.includes(APART), "no key here, so no vote of its own to give away");
  // Language round 6: the fixed sentence; rc.18: no How? in a
  // Settings row, so what it costs is the row's two lines.
  assert.equal(t.replace(/ ?$/, ""), `Help new validators find the network Most holders leave it off. ${UPTIME} ${PRIVACY} ${OFF}`);
  assert.equal(all(r, "details").length, 0, "no How?");
  const sw = toggle(r);
  assert.equal(sw.getAttribute("role"), "switch");
  assert.equal(sw.getAttribute("aria-checked"), "false");
  assert.equal(sw.getAttribute("aria-label"), "Help new validators find the network");
  assert.equal(sw.getAttribute("aria-disabled"), null, "an admin's to press");
  assert.doesNotMatch(t, /after a restart/, "nothing waits for a restart");
});

test("with a key: what it gives up, asked where the switch turns on, and said while it is on", () => {
  // Language round 6: D158's words where the holder acts on them.
  let sent = null;
  globalThis.fetch = async (path, o) => { sent = [path, JSON.parse(o.body)]; return { ok: true, status: 200, json: async () => ({ view: view({ available: true, on: true, active: false, keyed: true }), message: "On" }) }; };
  const S = state(view({ available: true, on: false, active: false, keyed: true }), true);
  const A2 = { rerender() {} };
  const off = Pe.peersCard(S, A2);
  assert.ok(!textOf(off).includes(LINK), "nothing to give away while it is off");
  toggle(row(off)).click();
  assert.equal(sent, null, "a key here: it asks first");
  assert.equal(S.bootAsk, true);
  const asked = textOf(Pe.peersCard(S, A2));
  assert.ok(asked.includes(`${LINK} ${APART}`), asked);
  assert.match(asked, /Keep it off Turn it on anyway/);
  delete globalThis.fetch;
  // While it runs as one, it still says so.
  const on = textOf(Pe.peersCard(state(view({ available: true, on: true, active: true, keyed: true }), true, [ONION]), A));
  assert.ok(on.includes(LINK) && on.includes(APART), on);
});

test("the switch sends the one change and shows the validator's answer", async () => {
  let sent = null;
  globalThis.fetch = async (path, o) => {
    sent = [path, JSON.parse(o.body)];
    const reply = { view: view({ available: true, on: true, active: false }), message: "On from the next start: …", restart: true };
    return { ok: true, status: 200, json: async () => reply };
  };
  const S = state(view({ available: true, on: false, active: false }), true);
  toggle(row(Pe.peersCard(S, A))).click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(sent, ["/api/v1/peers", { bootstrap: true }]);
  assert.equal(S.peers.bootstrap.on, true);
  const card = Pe.peersCard(S, A);
  assert.match(textOf(row(card)), /On from the next start/);
  // language round 4: the advice first, D158's words after it
  assert.match(textOf(row(card)), /^Help new validators find the network Most holders leave it off\. /);
  assert.equal(toggle(row(card)).getAttribute("aria-checked"), "true");
  assert.match(textOf(card), /On from the next start: …/);
  delete globalThis.fetch;
});

test("running as one: its onion address under This validator, with Copy", () => {
  const S = state(view({ available: true, on: true, active: true }), true, [ONION]);
  const card = Pe.peersCard(S, A);
  assert.doesNotMatch(textOf(row(card)), /from the next start/);
  const self = all(card, "div").find((d) => d.classList.contains("peerself"));
  // language round 5: no "onion", no Peer ID row
  // rc.18: the label, Copy, then one line on who it's for
  // review, rc.18: the label is the heading, never under a "This validator" one
  assert.match(textOf(self), /^This validator's address Copy Send it to someone whose validator should connect to this one\. Their validator reaches it over Tor\./);
  assert.doesNotMatch(textOf(self), /for someone who wants to add it|To have another validator add this one/);
  assert.doesNotMatch(textOf(self), /Peer ID|onion address/);
  assert.ok(buttons(self).filter((b) => /Copy/.test(b)).length >= 1, "the address with its ID");
  // Turned off while it runs: it still serves until the restart.
  const off = state(view({ available: true, on: false, active: true }), true, [ONION]);
  assert.match(textOf(row(Pe.peersCard(off, A))), /Off from the next start/);
});

test("a reader sees the setting's state but can't press it; a rack or Tor off sees no row", () => {
  const r = row(Pe.peersCard(state(view({ available: true, on: true, active: true }), false), A));
  assert.equal(toggle(r).getAttribute("aria-checked"), "true");
  assert.equal(toggle(r).getAttribute("aria-disabled"), "true");
  assert.equal(row(Pe.peersCard(state(view({ available: false, on: false, active: false }), true), A)), null);
  // An older node's list has no bootstrap field.
  const old = view(undefined);
  delete old.bootstrap;
  assert.equal(row(Pe.peersCard(state(old, true), A)), null);
});
