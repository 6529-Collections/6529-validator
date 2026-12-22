// 6529's own node in the server mix through its gateway (D154): Settings ›
// Ethereum names it "6529" in the list, says once what it is, and counts it
// as one public server among the others; Help names it once.
//
//   node --test crates/node-ui/tools/gateway.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf } from "./dom.mjs";
import { status, state, actions, rec } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const read = (...p) => readFileSync(join(HERE, "..", ...p), "utf8");
const T = V.MAINNET_FIRST_DAY + 13;
const GW = "https://eth.validator.6529.io";

function settingsWords(list) {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const setup = { detected_mode: "home", os: "windows", device: "PC", configurable: ["tor_enabled"], settings: { tor_enabled: true, server_list: list } };
  // The list as it opens from the Servers row's status line.
  const S = state(st, { setup });
  S.srvOpen = true;
  const view = P.settings(S, actions(), "");
  return textOf([view.banner, view.main].filter(Boolean));
}

test("Settings › Ethereum: 6529's gateway is one named server of the list", () => {
  const t = settingsWords([
    { name: "publicnode", role: "execution", url: "https://ethereum-rpc.publicnode.com", chosen: true },
    { name: "6529", role: "execution", url: `${GW}/rpc`, chosen: true },
    { name: "6529-beacon", role: "beacon", url: `${GW}/beacon`, chosen: true },
  ]);
  assert.match(t, /3 public servers · /);
  assert.match(t, /6529 Ethereum data · eth\.validator\.6529\.io/);
  assert.match(t, /6529 Confirms blocks · eth\.validator\.6529\.io/);
  assert.match(t, /through Tor, and sends no transactions\. 6529's own Ethereum node is among them, named 6529\./);
  assert.doesNotMatch(t, /6529-beacon/);
});

test("Settings counts the gateway once in each role and leaves out the unchecked logs server", () => {
  const list = [
    ...["senseinode", "bloxroute", "polkachu", "6529"].map((name) => ({ name, role: "execution" })),
    ...["lodestar", "6529-beacon"].map((name) => ({ name, role: "beacon" })),
    { name: "alchemy", role: "archive" },
    { name: "senseinode", role: "logs" },
  ].map((entry) => ({ ...entry, url: `https://${entry.name}.example`, chosen: false }));
  const S = { setup: { settings: { server_list: list } } };
  assert.deepEqual(V.publicServers(S), { data: 4, final: 2, older: 1, total: 7, own: false });
  const t = settingsWords(list);
  assert.match(t, /7 public servers · /);
  assert.doesNotMatch(t, /Used only by a validator that doesn't check the history/);
});

test("Settings › Ethereum: without the gateway in the list, no word about it", () => {
  const t = settingsWords([{ name: "publicnode", role: "execution", url: "https://ethereum-rpc.publicnode.com", chosen: true }]);
  assert.doesNotMatch(t, /6529's own Ethereum node/);
});

test("Help › What it reads from Ethereum: 6529's own node among the public servers, and what it is", () => {
  const x = read("assets", "explain.js");
  assert.match(x, /By default, four servers provide Ethereum data and two confirm blocks\./);
  assert.match(x, /6529's own Ethereum node counts once in each group\. Its gateway serves only these reads\./);
  assert.match(x, /If you set a checkpoint, two servers must confirm it\./);
  assert.match(x, /If no data server answers, open Settings › Ethereum and select Use my own servers\./);
  assert.doesNotMatch(x, /The validator works the same without it\./);
  assert.doesNotMatch(x, /6529's own Ethereum node isn't among them/);
});
