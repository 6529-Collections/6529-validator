// Settings' row pattern (14 Nov, rc.18): a row is its title, at
// most one or two short lines, and its control or status on the title's
// line; a card has one link to Help, at its foot, and no How? in a row
// (rc.18).
// Ethereum is three rows and one link ("What it reads from Ethereum →"
// was there three times, with three How?s). Privacy's location rows are
// one group: Show my location, Your country, what the reports show now,
// what else they carry, and that they are public; the node applies the
// country and its two switches at once, so no "next start".
//
//   node --test crates/node-ui/tools/setrows18.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { status, rec, state, actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const L = await import("../assets/lib.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const css = readFileSync(join(HERE, "..", "assets", "app.css"), "utf8");
const api = readFileSync(join(ROOT, "crates", "node", "src", "api.rs"), "utf8");
const CONFIGURABLE = [...api.match(/pub const CONFIGURABLE: \[&str; \d+\] = \[([^\]]*)\]/)[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
const T = 20763;
const GR = { continent: "EUROPE", infrastructure: "home", country: "GR", country_source: "DETECTED", country_published: false, continent_published: true, ip_data: true, hosting: null };
const NONE = { continent: null, infrastructure: "home", country: null, country_source: null, country_published: false, continent_published: true, ip_data: false, hosting: null, not_found: "NO_ADDRESS" };
const LIST = [
  { name: "publicnode", role: "execution", url: "https://ethereum-rpc.publicnode.com", chosen: false },
  { name: "mevblocker", role: "execution", url: "https://rpc.mevblocker.io", chosen: false },
  { name: "publicnode-beacon", role: "beacon", url: "https://ethereum-beacon-api.publicnode.com", chosen: false },
];
function holder({ location = GR, settings = {}, saved = null, tor = true } = {}) {
  const st = status({ today: T, cycles: [rec(T, "OPEN")], location });
  st.tor.enabled = tor;
  const S = state(st, {
    setup: {
      detected_mode: "home", reason: "", os: "windows", device: "Desktop PC", headless: false, cores: 12, ram_gb: 32, disk_free_gb: 262, tier: "GREAT", own_node_found: false,
      configurable: CONFIGURABLE,
      settings: { mode: "home", tor_enabled: tor, tor_ethereum: true, bridges: 0, servers: [], history_mode: "agreed", publish_country: false, publish_continent: true, ui_lan: false, python: false, country: null, update_check: true, always_bridge: false, bridge_service: true, local_time: false, outside_lookup: false, server_list: LIST, ...settings },
      settings_saved: saved,
    },
  });
  S.status.data.servers = [
    { name: "publicnode", role: "execution", healthy: true, via_tor: true, last_error: null, state: "OK" },
    { name: "publicnode-beacon", role: "beacon", healthy: true, via_tor: true, last_error: null, state: "OK" },
  ];
  return S;
}
const view = (S, A = actions()) => P.settings(S, A, "");
const cards = (v) => all(v.main, "div").filter((d) => d.classList.contains("card"));
const card = (v, id) => all(v.main, `#${id}`)[0];
const rowOf = (n, title) => all(n, ".setrow").find((r) => textOf(all(r, "b")[0]) === title);
const titles = (n) => all(n, ".setrow").map((r) => textOf(all(r, "b")[0]));
const words = (v) => textOf(v.main);

test("the row: its title, its lines, and its value on the title's line at one height", () => {
  // One alignment for every row: the grid from its top, the value cell a
  // 32 px band (a small button's height) centred on the 26 px title line.
  assert.match(css, /\.setrow \{ display: grid; grid-template-columns: minmax\(0, 1fr\) auto; gap: 24px; align-items: start;/);
  assert.match(css, /\.setrow > \.val \{ min-height: 32px; margin: -3px 0; \}/);
  // On a phone, a value under its words has no band to centre on.
  assert.match(css, /\.setrow:not\(:has\(\.sw\)\) > \.val \{ margin: 0; min-height: 0; \}/);
  assert.doesNotMatch(css, /\.setrow\.wide \.val \{ align-self: start; padding-top: 2px; \}/, "no row nudged down on its own");
  const v = view(holder());
  // A row with nothing on the right has no value cell.
  const also = rowOf(v.main, "Also in daily reports");
  assert.equal(all(also, ".val").length, 0);
  // Every row: a title, at most two lines.
  for (const r of all(v.main, ".setrow")) {
    const text = all(r, "div").find((d) => !d.classList.contains("val"));
    const lines = text.children.filter((c) => c.tagName === "SPAN");
    assert.ok(lines.length <= 2, `${textOf(all(r, "b")[0])}: ${lines.length} lines`);
  }
});

test("no How? in a Settings row, and at most one link to Help in a card, at its foot", () => {
  const S = holder();
  S.setup.settings.tor_proxy = null;
  for (const v of [view(S), view(holder({ location: NONE })), view(holder({ tor: false }))]) {
    for (const c of cards(v)) {
      const name = c.id || textOf(all(c, "span")[0]);
      for (const r of all(c, ".setrow")) assert.equal(all(r, "details").length, 0, `${name}: ${textOf(all(r, "b")[0])}`);
      const links = all(c, "a").filter((a) => a.classList.contains("howmore"));
      assert.ok(links.length <= 1, `${name}: ${links.map(textOf).join(", ")}`);
      // ...as the card's last line.
      if (links.length) assert.ok(textOf(c.children.at(-1)).endsWith(textOf(links[0])), `${name}: at the foot`);
    }
  }
  // Privacy: the bridge said in its row, which bridges it uses (P5).
  const priv = card(view(S), "privacy");
  assert.equal(textOf(rowOf(priv, "Bridges")), "Bridges A bridge is a way into Tor that isn't on public lists, so networks that block Tor often miss it. The validator tries Tor's built-in bridges by itself. Bridges you add here replace them. Add bridges");
  // Your key: How keys work at the foot, not in the row's value.
  const key = card(view(S), "your-key");
  assert.equal(all(rowOf(key, "Where it's kept"), ".val").length, 0);
  assert.equal(textOf(all(key, "a").find((a) => a.getAttribute("href") === "/keys/how")), "How keys work");
  // About: the update check's link last in the card.
  const about = card(view(S), "about");
  assert.ok(!all(about, "a").some((a) => textOf(a) === "What the update check sends"), "no update check, no link");
  const withUpdate = holder();
  withUpdate.status.update = { check: true, current: "0.1.0", latest: "0.1.0", newer: false, checked_unix: withUpdate.status.now_unix };
  const ab = card(view(withUpdate), "about");
  assert.ok(all(ab, "a").some((a) => textOf(a) === "What the update check sends"), "with the check, its link");
  assert.equal(textOf(ab.children.at(-1)), "What the update check sends");
});

test("the theme is one control of three parts; Tor's state sits under its title on a phone; a command's flag never breaks", () => {
  const app = card(view(holder()), "appearance");
  // The validators' Today/Tomorrow control, one component, one ARIA
  // pattern (code review, rc.18: two controls shared ".seg").
  const seg = all(app, "div").find((d) => d.classList.contains("seg"));
  assert.equal(seg.getAttribute("role"), "group");
  assert.deepEqual(all(seg, "button").map(textOf), ["Light", "Dark", "This device"]);
  assert.ok(all(seg, "button").every((b) => b.classList.contains("segbtn") && b.getAttribute("aria-pressed") !== null));
  assert.equal(all(seg, "button")[2].getAttribute("aria-label"), "Same as this device");
  assert.doesNotMatch(css, /\.segs\b/, "no second control");
  // Three equal parts the row's width on a phone.
  assert.match(css, /\.setrow \.val \.seg \{ display: flex; width: 100%; \}/);
  assert.match(css, /\.setrow \.val \.segbtn \{ flex: 1 1 0; min-width: 0; padding: 0 8px; \}/);
  assert.match(css, /\.setrow\.torrow > div:first-child, \.setrow\.torrow > \.val \{ display: contents; \}/);
  assert.match(css, /\.setrow\.torrow > \.val > \.sw \{ grid-column: 2; grid-row: 1;/);
  assert.match(css, /\.cmd \.cw \.flag \{ white-space: nowrap; \}/);
  const c = L.cmd("validator verify cert certificate-2026-11-13.ce --roster roster-2026-11-13.ce --grants grants-2026-11-13.ce");
  const flags = all(c, "span").filter((x) => x.classList.contains("flag")).map(textOf);
  assert.deepEqual(flags, ["--roster", "--grants"]);
  assert.equal(c.getAttribute("data-cmd"), "validator verify cert certificate-2026-11-13.ce --roster roster-2026-11-13.ce --grants grants-2026-11-13.ce", "copied whole");
});

test("Ethereum: three rows, each value on its title's line, no How?, one link at the foot", () => {
  const S = holder();
  const O = V.machine(S);
  const v = view(S);
  const e = card(v, "ethereum");
  assert.deepEqual(titles(e), [`Ethereum on ${O.this}`, "Servers", "Your own Ethereum node"]);
  assert.equal(all(e, "details").length, 0, "no How?, no fold");
  assert.equal((textOf(e).match(/What it reads from Ethereum/g) || []).length, 1, "the link once");
  const foot = all(e, "a").find((a) => textOf(a) === "What it reads from Ethereum");
  assert.equal(foot.getAttribute("href"), "/help/day#ethereum");
  // The state and how fresh, on the title's line; the signatures in one line.
  const eth = rowOf(e, `Ethereum on ${O.this}`);
  // rc.18: the block's age, said plainly
  assert.match(textOf(all(eth, ".val")[0]), /^Up to date · newest block \d+ (s|min) old$/);
  assert.equal(textOf(eth).replace(textOf(all(eth, ".val")[0]), "").trim(), `Ethereum on ${O.this} ${O.This} checks the signatures on every Ethereum block, so no server can fake one.`);
  // Servers: the button on the title's line, then the count with its state
  // as one line that opens the list, then how requests go.
  const srv = rowOf(e, "Servers");
  assert.equal(textOf(all(srv, ".val")[0]), "Use my own servers");
  const toggle = all(srv, "button").find((b) => b.classList.contains("srvtoggle"));
  assert.equal(textOf(toggle), "3 public servers · 2 answering, 1 not asked yet");
  assert.equal(toggle.getAttribute("aria-controls"), "serverlist");
  assert.equal(all(e, "#serverlist").length, 0, "closed");
  // One line under the status (rc.18).
  assert.match(textOf(srv), /3 public servers · 2 answering, 1 not asked yet Each request for blocks goes to one at random, and every answer is checked\. Use my own servers$/);
  toggle.click();
  assert.equal(S.srvOpen, true);
  const open = card(view(S), "ethereum");
  assert.equal(all(open, "#serverlist").length, 1, "open, under the row");
  assert.equal(all(all(open, "#serverlist")[0], "li").length, 3);
  // One word for a server whose answers pass, in the list and the count.
  assert.deepEqual(all(all(open, "#serverlist")[0], "li").map((li) => textOf(all(li, "span").filter((x) => x.classList.contains("mark"))[0])), ["Answering", "Not asked yet", "Answering"]);
  // Your own node: optional, read first, and what the reports say of it.
  assert.equal(textOf(rowOf(e, "Your own Ethereum node")), "Your own Ethereum node Optional. If you run one, the validator reads from it first, and daily reports say so while it passes the checks. Use my node");
  // All asked and OK: all answering; none asked: not asked yet.
  S.status.data.servers.push({ name: "mevblocker", role: "execution", healthy: true, via_tor: true, last_error: null, state: "OK" });
  assert.equal(P.serverRows(S).summary, "3 public servers · all answering");
  S.status.data.servers = [];
  assert.match(P.serverRows(S).summary, /^3 public servers · (not asked yet|waiting for Tor)$/);
});

test("Privacy › Your location: one group, in order, each fact once, no How? and no bold sentence", () => {
  const v = view(holder());
  const g = card(v, "location");
  assert.equal(textOf(all(g, "span")[0]), "Your location");
  assert.deepEqual(titles(g), ["Show my location", "Your country", "Show my country", "Daily reports show now", "Also in daily reports"]);
  assert.equal(all(g, "details").length, 0);
  // Only the rows' titles are bold.
  assert.equal(all(g, "b").length, titles(g).length);
  assert.equal(all(g, "strong").length, 0);
  // Each fact once.
  const t = textOf(g);
  assert.equal((t.match(/Ethereum server/g) || []).length, 1);
  assert.equal((t.match(/Daily reports are public/g) || []).length, 1);
  assert.match(t, /Daily reports are public\. What leaves your computer$/);
  assert.equal((words(v).match(/What leaves your computer/g) || []).length, 1, "once on the page");
  // Nothing about a next start, anywhere in Privacy.
  assert.doesNotMatch(textOf(card(v, "privacy")), /next start|after the validator restarts|next time the validator service starts|no continent until/);
  // The group is the card's last: its foot line is the card's.
  const priv = card(v, "privacy");
  assert.equal(priv.children.at(-1), g);
});

test("Privacy › Your location: not set says why once; picked, the reason goes and the value shows", async () => {
  const S = holder({ location: NONE });
  const A = actions();
  A.rerender = () => {};
  let g = card(view(S, A), "location");
  assert.deepEqual(titles(g), ["Show my location", "Your country", "Let it find my country", "Daily reports show now", "Also in daily reports"]);
  assert.equal(textOf(rowOf(g, "Your country")), `Your country ${V.machine(S).This} couldn't work it out by itself. With Tor on, it asks no outside service. Not set Pick your country`);
  assert.equal(textOf(rowOf(g, "Daily reports show now")), "Daily reports show now Home · no continent");
  // The node takes the pick at once.
  A.control = async (c) => {
    A.calls.push(["control", c]);
    S.status.location = { ...GR, country_source: "CONFIGURED" };
    S.setup.settings.country = c.country;
    return { reply: "configured", warnings: [], restart: false };
  };
  all(rowOf(g, "Your country"), "button").find((b) => textOf(b) === "Pick your country").click();
  g = card(view(S, A), "location");
  const input = all(g, "input")[0];
  input.value = "greece";
  input.listeners.input.forEach((f) => f());
  all(g, "button").find((b) => b.getAttribute("aria-label") === "Choose Greece").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(S.flashMsg, [false, "Saved. Daily reports now show Europe · home."]);
  g = card(view(S, A), "location");
  assert.deepEqual(titles(g), ["Show my location", "Your country", "Show my country", "Daily reports show now", "Also in daily reports"]);
  assert.equal(textOf(rowOf(g, "Your country")), "Your country Greece Change");
  assert.equal(textOf(rowOf(g, "Daily reports show now")), "Daily reports show now Europe · home");
  assert.doesNotMatch(textOf(g), /couldn't work it out|no continent|restart/);
});

test("Privacy › Your location: Show my location says what goes in, and off, that nothing does", async () => {
  const O = { this: "this computer" };
  assert.equal(P.locationWords(true, { continent: true, country: false }, O), "Daily reports say your continent and the kind of place, such as home or data center.");
  assert.equal(P.locationWords(true, { continent: true, country: true }, O), "Daily reports say your continent and the kind of place, such as home or data center.", "the country is Show my country's to say");
  assert.equal(P.locationWords(true, { continent: false, country: false }, O), "Daily reports say the kind of place, and your continent once your country is set.");
  assert.equal(P.locationWords(false, { continent: true, country: false }, O), "Daily reports say nothing about where this computer is.");
  assert.equal(P.locationWords(false, { continent: true, country: true }, O), "Daily reports say only your country, because Show my country is on.");
  assert.equal(P.reportPlace({ continent: "Europe", kind: "home", country: null, tier1: true, dc: false }), "Europe · home");
  assert.equal(P.reportPlace({ continent: null, kind: "home", country: null, tier1: true, dc: false }), "Home · no continent");
  assert.equal(P.reportPlace({ continent: "Europe", kind: "home", country: "Greece", tier1: true, dc: false }), "Europe · home · Greece");
  assert.equal(P.reportPlace({ continent: "Europe", kind: "data center", country: "Germany", tier1: true, dc: true }), "Germany · data center");
  assert.equal(P.reportPlace({ continent: "Europe", kind: "home", country: null, tier1: false, dc: false }), "No location");
  // Off, at once on this node: Show my country goes off with it.
  const S = holder({ location: { ...GR, country_published: true }, settings: { publish_country: true } });
  const A = actions();
  A.rerender = () => {};
  all(rowOf(view(S, A).main, "Show my location"), "button")[0].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.map((c) => c[1]), [{ command: "configure", publish_continent: false, publish_country: false }]);
  assert.deepEqual(S.cfgPending, {}, "nothing waits: the node applied it");
});

// Code review, rc.18 (High): the commonest home case, Show my location on
// and no country known, said the reports carry a continent beside "Home ·
// no continent". The whole group in that state, row by row.
test("Privacy › Your location at home with no country: every row says what is true now", () => {
  const S = holder({ location: NONE });
  const g = card(view(S), "location");
  const O = V.machine(S);
  assert.deepEqual(titles(g).map((t) => textOf(rowOf(g, t))), [
    "Show my location Daily reports say the kind of place, and your continent once your country is set.",
    `Your country ${O.This} couldn't work it out by itself. With Tor on, it asks no outside service. Not set Pick your country`,
    `Let it find my country When on, outside services see ${O.this}'s internet address if it can't find it by itself.`,
    "Daily reports show now Home · no continent",
    "Also in daily reports The Ethereum server used most, or your own node's software and version.",
  ]);
  assert.equal(all(rowOf(g, "Show my location"), "button")[0].getAttribute("aria-checked"), "true");
  // Picked, at once: the continent, and the line says so.
  const G = holder({ location: { ...GR, country_source: "CONFIGURED" }, settings: { country: "GR" } });
  assert.equal(textOf(rowOf(card(view(G), "location"), "Show my location")), "Show my location Daily reports say your continent and the kind of place, such as home or data center.");
});

// Code review, rc.18: "from the next start" flashed on a change in effect
// at once, set before the node answered. A change on its way shows on its
// switch only; a reply that says it waits marks it.
test("a switch is marked for the next start only once the node says it waits", async () => {
  const S = holder();
  let answer;
  const A = actions();
  A.rerender = () => {};
  A.control = (c) => { A.calls.push(["control", c]); return new Promise((r) => { answer = r; }); };
  const v = view(S, A);
  all(rowOf(v.main, "Show my country"), "button").find((b) => b.getAttribute("role") === "switch").click();
  // On its way: the switch shows it, nothing says "next start".
  const mid = view(S, A);
  assert.equal(all(rowOf(mid.main, "Show my country"), "button").find((b) => b.getAttribute("role") === "switch").getAttribute("aria-checked"), "true");
  assert.doesNotMatch(words(mid), /from the next start/);
  answer({ reply: "configured", warnings: [], restart: false });
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(S.cfgPending, {}, "in effect at once: nothing waits");
  assert.deepEqual(S.cfgBusy, {});
  // A node that waits: marked once it says so.
  all(rowOf(view(S, A).main, "Show my location"), "button")[0].click();
  answer({ reply: "configured", warnings: ["Saved to config.toml. Restart the validator for it to take effect."], restart: true });
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(S.cfgPending, { publish_continent: false });
  assert.match(words(view(S, A)), /Daily reports show now No location from the next start. Europe · home/);
});

// rc.18: "Leave this off unless…" beside a switch that was on.
// The line says what the switch gives away, the same on or off.
test("Let it find my country says what it gives away, on or off", () => {
  const on = holder({ tor: false, settings: { outside_lookup: true } });
  const O = V.machine(on);
  assert.equal(textOf(rowOf(card(view(on), "location"), "Let it find my country")), `Let it find my country Outside services see ${O.this}'s internet address if it can't find it by itself.`);
  const off = holder({ tor: false });
  assert.equal(textOf(rowOf(card(view(off), "location"), "Let it find my country")), `Let it find my country When on, outside services see ${O.this}'s internet address if it can't find it by itself.`);
});

// rc.18: Peers' "Help new validators find the network" kept a How?
// against the rule. Its cost is now its row's two lines; the card with
// that row drawn, as Settings shows it once the list is read.
test("Peers: the bootstrap row says its cost in its lines, no How? anywhere in the card", () => {
  const S = holder();
  S.session = { ...S.session, mode: "node", reads: true, admin: true };
  S.peers = { peers: [], connected: 6, editable: true, tor: true, running: true, devnet: false, bootstrap: { available: true, on: false, active: false } };
  S.peersAt = Date.now();
  S.peersBusy = false;
  const peers = card(view(S), "peers");
  assert.ok(peers, "the Peers card");
  assert.equal(all(peers, "details").filter((d) => d.classList.contains("how")).length, 0, "no How? in the card");
  const r = all(peers, ".setrow").find((x) => textOf(all(x, "b")[0]) === "Help new validators find the network");
  assert.ok(r, "the bootstrap row");
  const lines = all(r, "div")[0].children.filter((c) => c.tagName === "SPAN");
  assert.equal(lines.length, 2);
  assert.match(textOf(r), /^Help new validators find the network Most holders leave it off\. Turn it on only on a computer that stays on most of the time\. Others will be able to recognise/);
});
