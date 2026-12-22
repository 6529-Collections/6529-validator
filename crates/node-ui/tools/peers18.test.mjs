// rc.18, on Settings › Peers › This validator: "for someone who
// wants to add it" read machine-written. The label names the address, one
// line says who it's for, and who runs the built-in peers is said by
// their list, the count the list's own. The same sweep for labels with a
// clause hung on them elsewhere.
//
//   node --test crates/node-ui/tools/peers18.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { rec, status, state as fullState, actions } from "./fixtures.mjs";

installDom();
const Pe = await import("../assets/peers.js");
const P = await import("../assets/pages.js");
const ASSETS = join(dirname(fileURLToPath(import.meta.url)), "..", "assets");
const src = (f) => readFileSync(join(ASSETS, f), "utf8");

const ID = "12D3KooWJ3YcdGBJwiTLx8uvYUXyZQCVtusAydXw47Ae3N2NpUWo";
const ONION = `/onion3/${"5e".repeat(28)}:6529`;
const builtIn = (i) => ({ operator: "", address: `/onion3/${String.fromCharCode(97 + i).repeat(56)}:6529/p2p/12D3KooWPeer${i}`, peer_id: `12D3KooWPeer${i}`, kind: "onion", built_in: true, connected: i === 0, reachable: true });
const view = (n, o = {}) => ({ peers: Array.from({ length: n }, (_, i) => builtIn(i)), running: true, connected: 2, editable: true, tor: true, devnet: !!o.devnet, bootstrap: { available: true, on: false, active: false } });
const state = (v, announced = []) => ({ session: { mode: "node", reads: true, admin: true }, peers: v, peersAt: Date.now(), status: { net: { peer_id: ID, announced } } });
const A = { rerender() {} };
const self = (card) => all(card, "div").find((d) => d.classList.contains("peerself"));

test("This validator: the label, Copy, then one line on who it's for", () => {
  const card = Pe.peersCard(state(view(7), [ONION]), A);
  const s = self(card);
  assert.equal(textOf(all(s, ".selfrows")[0]), "This validator's address Copy");
  // review, rc.18: the label is the block's heading; no "This validator" over it
  assert.equal(textOf(all(all(s, ".selfhead")[0], "b")[0]), "This validator's address");
  assert.equal(all(s, "b").length, 1);
  assert.equal(all(all(s, ".selfrows")[0], ".peeraddr").length, 0, "words, not an address: not in the address's mono");
  assert.equal(textOf(all(s, "p.cap")[0]), "Send it to someone whose validator should connect to this one. Their validator reaches it over Tor.");
  assert.doesNotMatch(textOf(card), /for someone who wants to add it|To have another validator add this one|picks them for each release/);
  // an address that isn't an onion one: no Tor sentence
  const ip = Pe.peersCard(state(view(7), ["/ip4/198.51.100.7/tcp/6530"]), A);
  assert.equal(textOf(all(self(ip), "p.cap")[0]), "Send it to someone whose validator should connect to this one.");
});

test("the built-in peers: who runs them, said under their list, the count the list's own", () => {
  const card = Pe.peersCard(state(view(7), [ONION]), A);
  const list = all(card, "ul.peerlist")[0];
  const kids = card.children;
  const at = kids.indexOf(list);
  assert.equal(textOf(kids[at + 1]), "The 7 built-in peers are run by 6529 and set in each release. Later releases may add peers that holders run.");
  assert.ok(at + 1 < kids.indexOf(self(card)), "by the list, not under This validator");
  assert.match(textOf(Pe.peersCard(state(view(4)), A)), /The 4 built-in peers are run by 6529 and set in each release\./);
  assert.match(textOf(Pe.peersCard(state(view(1)), A)), /The built-in peer is run by 6529 and set in each release\./);
  assert.match(textOf(Pe.peersCard(state(view(3, { devnet: true })), A)), /The built-in peers are this test network's first nodes\./);
  // no number written into the words
  assert.doesNotMatch(src("peers.js"), /The 7 built-in peers|seven built-in peers are run/);
});

test("Settings › Peers on an older node: the same label and line for its address", () => {
  const st = status({ today: 20771, cycles: [rec(20771, "OPEN")] });
  st.net.peer_id = ID;
  st.net.announced = [ONION];
  const S = fullState(st);
  S.peers = null;
  const t = textOf(P.settings(S, actions(), "").main);
  assert.match(t, /This validator's address Send it to someone whose validator should connect to this one\. It lists only public or onion addresses and leaves out a home address\./);
  assert.doesNotMatch(t, /Its address for other validators|Other validators add it to their p2p\.bootstrap/);
});

test("labels with a clause hung on them, elsewhere: said plainly", () => {
  // Help's rewrite (rc.18) took out the drawings these labels were on, so
  // only the clauses' absence is checked in explain.js now.
  const ex = src("explain.js"), pages = src("pages.js");
  for (const bad of [/What the key signs, with the network's ID, which isn't sent/, /Its internet address, which is public/, /this computer's key, which your authorization ties/]) {
    assert.doesNotMatch(ex + pages, bad);
  }
});
