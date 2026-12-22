// The page reads the node's one answer for what Tor is doing (tor.use) and
// whether the history is held (data.history_held), never its own guess
// from raw fields (inventory D3, D4; rc.11). Each test here
// failed on the page before it read those fields.
//
//   node --test crates/node-ui/tools/display11.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, cert, outcome, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const L = await import("../assets/lib.js");
const N = await import("../assets/network.js");
const { machine } = V;

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 12;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const step = (R, id) => R.steps.find((x) => x.id === id);

// A holder joining at 15:00 UTC on a network where they chose to connect
// without Tor: Tor on in Settings, OFF here, no peer yet, the history
// downloading.
function withoutTorHere(o = {}) {
  const st = status({ today: T, history: "NONE", peers: o.peers ?? 0, progress: o.progress ?? 300, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
  st.tor = { ...st.tor, enabled: true, state: "OFF", without_tor_here: true };
  st.data.history_stage = o.stage || "DOWNLOADING";
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = T + 1;
  return state(st, { grants: [grant({ from: T + 1 })] });
}

test("LB1: without Tor on this network, nothing says Tor is connecting or carrying the download", () => {
  store.clear();
  const S = withoutTorHere();
  assert.equal(S.status.tor.use, "OFF_HERE");
  const R = V.readiness(S);
  const peers = step(R, "peers");
  assert.doesNotMatch(peers.detail, /Tor/, peers.detail);
  assert.ok(!peers.working, "no moving bar for a Tor that isn't used here");
  assert.match(peers.detail, /Looking for other validators/);
  assert.doesNotMatch(peers.how, /Through Tor/);
  const dl = step(R, "download");
  assert.doesNotMatch(`${dl.detail} ${dl.lean || ""}`, /through Tor/);
  assert.notEqual(V.connectingWhy(S), "Starting Tor");
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, /through Tor|Tor is still connecting|Starting Tor|Connecting privately/, t);
  assert.match(t, /without Tor on this network/i);
});

test("LB1: Settings doesn't say its Ethereum servers wait for Tor while this network goes without it", () => {
  store.clear();
  const S = withoutTorHere();
  S.status.data.servers = [{ name: "publicnode", role: "execution", healthy: false, via_tor: false, last_error: null, state: "NOT_ASKED" }];
  S.setup = { ...S.setup, settings: { server_list: [{ name: "publicnode", role: "execution", url: "https://ethereum-rpc.example" }] } };
  const r = P.serverRows(S);
  const t = `${r.summary} ${textOf(r.list)}`;
  assert.match(t, /1 public server · not asked yet/, t);
  assert.doesNotMatch(t, /waiting for Tor|only reads from them, through Tor/, t);
});

test("D4: while the history is imported and checked, Today, This computer and the role all say it is getting ready", () => {
  store.clear();
  const st = status({ today: T, history: "NETWORK_AGREED", progress: 885, peers: 4, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
  st.data.history_stage = "BLOCKS";
  st.role = "SIGNER";
  st.keys[0].granted_for = "0x7a3f00000000000000000000000000000000c91e";
  st.keys[0].standing = "AUTHORIZED";
  const S = state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] });
  assert.equal(S.status.data.history_held, false, "the node says not held while it checks");
  const role = V.roleOf(S);
  assert.equal(role.words, "Getting ready to sign", JSON.stringify(role));
  assert.equal(V.catchingUp(S), true);
  // This computer says the same, never "It signs each day by itself".
  S.path = "/this";
  const t = textOf(P.thisMachine(S, actions()).main);
  assert.match(t, /Getting ready to sign/, t);
  assert.doesNotMatch(t, /signs each day by itself/, t);
});

test("LB14: Keys never says it signs from a day while the history isn't held, whatever Today's state masks", () => {
  store.clear();
  // The history is imported and checked, not held; Tor blocked masks
  // Today's syncing state (derive picks torblocked first).
  const st = status({ today: T, history: "NETWORK_AGREED", progress: 885, peers: 0, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
  st.data.history_stage = "BLOCKS";
  st.tor = { ...st.tor, state: "BLOCKED", reason: "TIMEOUT", attempts: [{ way: "relays", state: "trying" }], without_tor_here: false };
  st.keys[0].granted_for = "0x7a3f00000000000000000000000000000000c91e";
  st.keys[0].standing = "AUTHORIZED";
  st.keys[0].last_signed_day = null;
  const S = state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S).state, "torblocked");
  S.path = "/keys";
  const t = textOf(P.keys(S, actions(), "").main);
  assert.doesNotMatch(t, /Signing since|Signing from/, t);
});

test("Tor lost after it was connected: said as lost, no Connect without Tor offered yet", () => {
  store.clear();
  const st = status({ today: T, peers: 0, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] });
  st.tor = { ...st.tor, state: "BLOCKED", lost_since_unix: st.now_unix - 200, attempts: [{ way: "relays", state: "trying", since_unix: st.now_unix - 100 }], without_tor_here: false };
  const S = state(st);
  assert.equal(S.status.tor.use, "LOST");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /Tor stopped working on this network\./);
  assert.match(t, /It reconnects by itself/);
  assert.doesNotMatch(t, /Connect without Tor/);
  assert.equal(v.top.status, "busy", "nothing for the holder yet");
});

test("relay fallback: peers through the holder's relays are never said to go through Tor", () => {
  store.clear();
  const st = status({ today: T, peers: 3, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] });
  st.tor = { ...st.tor, state: "BLOCKED", reason: "TIMEOUT", relays_fallback: true, attempts: [{ way: "relays", state: "failed" }], without_tor_here: false };
  const S = state(st);
  assert.equal(S.status.tor.use, "RELAYS");
  assert.notEqual(V.derive(S).state, "torblocked", "the peers get through");
  const lines = V.machineLines(S).map((x) => x[2]).join(" | ");
  assert.match(lines, /through your relays/);
  assert.doesNotMatch(lines, /Connected through Tor/);
});

test("no internet and a sign-in page are said as such, never as Tor blocked", () => {
  store.clear();
  for (const [ns, want] of [["OFFLINE", /No internet connection/], ["PORTAL", /sign-in/]]) {
    const st = status({ today: T, peers: 0, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] });
    st.tor = { ...st.tor, state: "BLOCKED", network_state: ns, without_tor_here: false };
    const S = state(st);
    const lines = V.machineLines(S).map((x) => x[2]).join(" | ");
    assert.match(lines, want, lines);
    assert.doesNotMatch(lines, /Tor: blocked/, lines);
  }
});

test("Network's connections card names what Tor is doing in the node's terms", () => {
  store.clear();
  const st = status({ today: T, peers: 0, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] });
  st.tor = { ...st.tor, enabled: true, state: "OFF", without_tor_here: true };
  const S = state(st);
  S.network = { ...S.network, connections: [] };
  S.path = "/network";
  const t = textOf(N.network(S, actions()).main);
  assert.match(t, /Not using Tor on this network/, t);
  assert.doesNotMatch(t, /Starting Tor|Tor is still connecting/, t);
});

test("LB13: start-up progress and the build are in the redraw key, so a new step shows at once", async () => {
  const { readFileSync } = await import("node:fs");
  const app = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
  const key = /const key = JSON\.stringify\(\[([^\]]*)\], volatile\);/.exec(app);
  assert.ok(key, "the redraw key");
  assert.match(key[1], /S\.progress/);
  assert.match(key[1], /S\.build/);
  assert.match(app, /k === "written_unix_ms"/, "the file's own write time doesn't redraw");
  assert.match(key[1], /, minute$/, "the elapsed minutes move while it starts");
  assert.match(app, /const minute = S\.progress \? Math\.floor\(Date\.now\(\) \/ 60000\) : null;/, "only while it starts");
});

// A node getting ready while Tor isn't getting through for a reason that
// isn't a block: lost after it was connected, no internet, a sign-in page.
function stuckJoiner(how) {
  store.clear();
  const st = status({ today: T, history: "NONE", peers: 0, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
  st.tor = { ...st.tor, state: "BLOCKED", without_tor_here: false, ...(how === "LOST" ? { lost_since_unix: st.now_unix - 300 } : { network_state: how }) };
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = T + 1;
  return state(st, { grants: [grant({ from: T + 1 })] });
}

test("bridges are offered only where Tor is blocked here, never for a loss, no internet or a sign-in page", () => {
  for (const how of ["LOST", "OFFLINE", "PORTAL"]) {
    const S = stuckJoiner(how);
    assert.equal(S.status.tor.use, how);
    const R = V.readiness(S);
    const peers = step(R, "peers");
    assert.equal(peers.blocker, null, how);
    assert.equal(peers.link, null, how);
    assert.doesNotMatch(peers.detail, /Bridges/, how);
    assert.doesNotMatch(textOf(V.closeLine(S, R, { lean: true }) || []), /Bridges|bridges/, how);
  }
  // Blocked here: the step and its link say bridges.
  const S = stuckJoiner("OFFLINE");
  S.status.tor.network_state = null;
  assert.equal(S.status.tor.use, "BLOCKED");
  assert.equal(step(V.readiness(S), "peers").blocker, "tor");
});

test("Settings and Welcome name a loss, no internet and a sign-in page, never 'Blocked'", async () => {
  const U = await import("../assets/setup.js");
  const want = { LOST: "Reconnecting", OFFLINE: "No internet", PORTAL: "Sign-in needed" };
  for (const how of ["LOST", "OFFLINE", "PORTAL"]) {
    const S = stuckJoiner(how);
    // The row's state comes after its How? and the setting's words.
    // to its How?'s link into Help, and a little past it
    const row = (t) => { const i = t.indexOf("Private connection"); const e = Math.min(...["What leaves your computer", "What does Tor hide?", "Privacy and network"].map((w) => t.indexOf(w, i)).filter((x) => x > 0)); return t.slice(i, e + 60); };
    const set = row(textOf(P.settings(S, actions(), "").main));
    assert.match(set, new RegExp(want[how]), `${how}: ${set}`);
    assert.doesNotMatch(set, /Blocked/, how);
    // Welcome's rows are a title and a state (14 Nov)
    const wt = textOf(U.welcome(S, actions()).main);
    const w = wt.slice(wt.indexOf("Private connection"), wt.indexOf("Private connection") + 80);
    assert.match(w, new RegExp(want[how]), `${how}: ${w}`);
    assert.doesNotMatch(w, /Blocked/, how);
  }
});

test("the page after authorizing asks for the sign-in a network wants, never 'Nothing to do.'", async () => {
  const U = await import("../assets/setup.js");
  const S = stuckJoiner("PORTAL");
  S.status.data.history = "NETWORK_AGREED";
  S.status.data.history_stage = null;
  const t = textOf(U.peak(S, actions()).main);
  assert.match(t, /Open any web page in a browser to sign in\./, t);
  assert.doesNotMatch(t, /Nothing to do/, t);
});

test("a data center's Tor makes no home privacy claim: its peers go over the open internet", () => {
  store.clear();
  const st = status({ today: T, mode: "rack", peers: 3, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] });
  st.tor = { ...st.tor, enabled: true, state: "READY", via: "relays" };
  const S = state(st);
  assert.equal(S.status.tor.use, "READY");
  assert.equal(V.torCarries(S.status), false);
  const lines = V.machineLines(S).map((x) => x[2]).join(" | ");
  assert.doesNotMatch(lines, /don't see where it is/, lines);
  assert.match(lines, /connects to them directly/, lines);
  assert.doesNotMatch(textOf(V.macCard(S, machine(S)) || []), /privately/);
});

// ---------------------------------------------------------------- Today's state from the node (D1)
// A key that signs today, from the network's twelfth day.
function signer(o = {}) {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, peers: o.peers ?? 4, now: o.now ?? T * DAY + 15 * 3600, cycles: o.cycles || [rec(T, "OPEN")] });
  st.keys[0].standing = "AUTHORIZED";
  return state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], recent: o.recent || [cert(T - 1, { final: true })] });
}

test("LB3: Tor blocked after today's signature keeps the signed day, never 'It can still sign today'", () => {
  const S = signer({ cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 3600 })] })] });
  S.status.tor = { ...S.status.tor, state: "BLOCKED", without_tor_here: false, attempts: [{ way: "relays", state: "trying" }] };
  assert.equal(S.status.day.state, "SENT");
  assert.equal(S.status.day.signed, true);
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, /It can still sign today|Tor is blocked on this network\./, t);
  assert.match(t, /signature is sent/, t);
  // The machine's own lines still say what Tor is doing.
  assert.match(V.machineLines(S).map((x) => x[2]).join(" | "), /Tor: blocked on this network/);
});

test("LB5: a day waiting for the day before's TDH says so, never 'Waiting for Ethereum'", () => {
  const S = signer({ cycles: [rec(T, "CLOSED", { waiting: "WAITING_WEIGHTS" })], now: T * DAY + 20 * 3600 });
  assert.equal(S.status.day.state, "COMPUTING_EARLIER");
  const t = words(V.today(S, actions()));
  assert.match(t, /TDH first\./, t);
  assert.doesNotMatch(t, /Waiting for Ethereum/, t);
});

test("LB4: this computer's result is the agreed one and a smaller second exists: not 'two results'", () => {
  const mine = cert(T - 1, { final: true, sw: 80, ours: true });
  const small = { ...cert(T - 1, { final: true, sw: 10, ours: false }), cycle_root: "0x" + "ee".repeat(32) };
  const day = rec(T - 1, "CERTIFIED", { computed: true, cert: mine, keys: [outcome({ outcome: "SIGNED", inCert: true, published: (T - 1) * DAY + 3600 })] });
  day.other_roots = [small];
  const S = signer({ cycles: [day], now: (T - 1) * DAY + 21 * 3600 });
  S.status.today = T - 1;
  assert.equal(S.status.day.state, "FINAL");
  const v = V.today(S, actions());
  assert.doesNotMatch(words(v), /has two results/, "agreed, with a smaller second result");
  assert.notEqual(v.top.status, "differs", "never the pill Signed another result");
  // A heavier second result: two results.
  day.other_roots = [{ ...small, signed_weight: 90 }];
  assert.equal(S.status.day.state, "DIFFERS");
});

test("LB2: a paused computer offers Resume whatever state ranks above the pause", () => {
  for (const make of [
    (st) => { st.tor = { ...st.tor, state: "BLOCKED", without_tor_here: false, attempts: [{ way: "relays", state: "trying" }] }; },
    (st) => { st.tor = { ...st.tor, state: "BLOCKED", without_tor_here: false, network_state: "OFFLINE" }; },
    (st) => { st.clock = { ...st.clock, health: "OFF", offset_secs: 600 }; },
    (st) => { st.keys[0].elsewhere = { evidence: "VOTE", cycle_day: T - 1, since_unix: st.now_unix - 600 }; },
  ]) {
    const S = signer();
    make(S.status);
    S.status.signing_paused = true;
    S.status.paused_unix = S.status.now_unix - 3600;
    const v = V.today(S, actions());
    const state = S.status.day.state;
    assert.notEqual(state, "PAUSED", "another state ranks above it");
    assert.ok(all(v.main, "button").some((b) => /Resume/.test(textOf(b))), `Resume under ${state}`);
  }
});

test("paused after today's signature never replaces a state that ranks above the pause", () => {
  const S = signer({ cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 3600 })] })] });
  S.status.keys[0].elsewhere = { evidence: "VOTE", cycle_day: T - 1, since_unix: S.status.now_unix - 600 };
  S.status.signing_paused = true;
  S.status.paused_unix = S.status.now_unix - 3600;
  assert.equal(S.status.day.state, "ELSEWHERE");
  const v = V.today(S, actions());
  assert.equal(v.top.status, "need", "the key stopped elsewhere needs the holder");
  assert.equal(V.derive(S).paused, undefined);
});

test("a day held until the clock is checked says so, never 'Waiting for Ethereum'", () => {
  const S = signer({ cycles: [rec(T, "CLOSED", { waiting: "CLOCK" })], now: T * DAY + 20 * 3600 });
  S.status.clock = { health: "UNKNOWN", offset_secs: null, scale: 1 };
  assert.equal(S.status.day.state, "CLOCK");
  const t = words(V.today(S, actions()));
  assert.match(t, /can't check its clock yet/, t);
  assert.doesNotMatch(t, /Waiting for Ethereum|0 minutes off/, t);
});

test("a stop whose details weren't kept is said as such, with Resume as for the others", () => {
  const S = signer();
  S.status.keys[0].elsewhere = { evidence: "STOPPED", cycle_day: T - 1, since_unix: S.status.now_unix - 600 };
  assert.equal(S.status.day.state, "ELSEWHERE");
  const t = words(V.today(S, actions()));
  assert.match(t, /stopped this key earlier because another computer seemed to run it too\. The details weren't kept\./, t);
});

test("a void authorization is never the one in force, and Keys says to sign a new one", () => {
  const S = signer();
  S.keys.grants = [grant({ version: 1, from: T - 5, state: "EFFECTIVE" }), grant({ version: 2, from: T - 1, state: "VOIDED", keys: [] })];
  assert.equal(V.latestGrant(S).auth_version, 1, "the void #2 isn't in force");
  assert.notEqual(S.status.day.state, "ENDED", "an empty void grant stops nothing");
  S.path = "/keys";
  const t = textOf(P.keys(S, actions(), "").main);
  assert.match(t, /Authorization #2 is void\. Your wallet signed two different authorizations with this number, so neither counts\. Sign a new one\./, t);
  // once a newer one is in force, nothing to sign
  S.keys.grants.push(grant({ version: 3, from: T, state: "EFFECTIVE" }));
  assert.equal(P.voidedCard(S), null);
  assert.doesNotMatch(textOf(P.keys(S, actions(), "").main), /is void/);
});

test("LB15: This computer never says it signs each day by itself while the day's state stops it", () => {
  for (const [make, want] of [
    [(st) => { st.keys[0].elsewhere = { evidence: "VOTE", cycle_day: T - 1, since_unix: st.now_unix - 600 }; }, /stopped signing\./],
    [(st) => { st.keys[0].excluded_until = T + 30; }, /Your identity isn't counted for now\./],
    [(st) => { st.clock = { health: "OFF", offset_secs: 900, scale: 1 }; }, /clock is off\./],
    [(st) => { st.keys[0].standing = "NOT_COUNTED"; st.keys[0].granted_for = null; }, /Your authorization doesn't count today\./],
  ]) {
    const S = signer();
    make(S.status);
    S.path = "/this";
    const t = textOf(P.thisMachine(S, actions()).main);
    assert.match(t, want, t.slice(0, 300));
    assert.doesNotMatch(t, /It signs each day by itself/, t.slice(0, 300));
  }
  // The usual way a copied key is found: both computers sign, then each
  // sees the other's vote. Signed today, or paused, the stop still leads
  // (slice 2 review).
  const signedToday = () => signer({ cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 3600 })] })] });
  for (const [make, want] of [
    [(st) => { st.keys[0].elsewhere = { evidence: "SECOND_VOTE", cycle_day: T, since_unix: st.now_unix - 600 }; }, /stopped signing\./],
    [(st) => { st.clock = { health: "OFF", offset_secs: 900, scale: 1 }; }, /clock is off\./],
    [(st) => { st.signing_paused = true; st.keys[0].elsewhere = { evidence: "VOTE", cycle_day: T - 1, since_unix: st.now_unix - 600 }; }, /stopped signing\./],
  ]) {
    const S = signedToday();
    make(S.status);
    S.path = "/this";
    const t = textOf(P.thisMachine(S, actions()).main);
    assert.match(t, want, `${S.status.day.state}: ${t.slice(0, 300)}`);
    assert.doesNotMatch(t, /It signs each day by itself|Signing is paused\./, t.slice(0, 300));
  }
});

// ---------------------------------------------------------------- the join's peers (slice 2 review)
// A joiner with no history at 15:00 UTC, by the node's join fields; `o.need`
// is history_peers_needed, which the node gives at every stage until the
// history is held (2 on a test build without a history checkpoint).
function joining(o = {}) {
  const st = status({ today: T, history: "NONE", peers: o.peers ?? 1, progress: o.progress ?? null, note: o.note ?? null, now: o.now ?? T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
  st.data.history_stage = o.stage;
  if (o.need !== undefined) st.data.history_peers_needed = o.need;
  if (o.connected !== undefined) st.data.history_peers_connected = o.connected;
  if (o.waits !== undefined) st.data.history_waits_for_day = o.waits;
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = T + 1;
  const S = state(st, { grants: [grant({ from: T + 1 })] });
  S.network = { ...S.network, connections: [] };
  return S;
}

test("a test build downloading from one validator isn't waiting for a second", () => {
  store.clear();
  const S = joining({ stage: "DOWNLOADING", need: 2, peers: 1, progress: 380 });
  assert.equal(V.joinBlocker(S), null);
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, /Waiting for a second validator/, t.slice(0, 200));
  assert.equal(step(V.readiness(S), "peers").state, "done");
  const n = textOf(N.network(S, actions()).main);
  assert.doesNotMatch(n, /It needs two to download the history/, n.slice(0, 300));
  // while it waits for peers, the second is what it needs
  const P2 = joining({ stage: "PEERS", need: 2, peers: 1, connected: 1 });
  assert.equal(V.joinBlocker(P2), "onepeer");
  assert.match(words(V.today(P2, actions())), /Waiting for a second validator/);
  // and while it asks, two before it can agree
  assert.equal(step(V.readiness(joining({ stage: "ASKING", need: 2, peers: 1 })), "peers").right, "1 of 2");
});

test("a node before the history-peer fields: its note, read as before", () => {
  store.clear();
  const quiet = console.warn;
  console.warn = () => {};
  try {
    const S = joining({ stage: "PEERS", need: null, connected: null, waits: null, peers: 1, note: "waiting for two peers to serve the history of a STRONG cycle (1 connected)" });
    assert.equal(V.historyNeed(S.status), 2);
    assert.equal(V.historyPeersConnected(S.status), 1);
    assert.equal(V.joinBlocker(S), "onepeer");
    const B = joining({ stage: "BEING_SIGNED", need: null, connected: null, waits: null, peers: 6, note: `waiting for the certificate of cycle ${T - 1} to be final at 19:30 UTC: the history is taken from the network's newest final STRONG cycle, and this one is still being signed` });
    assert.equal(V.historyWaitsFor(B.status), T - 1);
    // a node of this release: the fields, whatever the note says
    const F = joining({ stage: "PEERS", need: 1, connected: 0, peers: 0, note: "waiting for two peers to serve the history of a STRONG cycle (5 connected)" });
    assert.equal(V.historyNeed(F.status), 1);
    assert.equal(V.historyPeersConnected(F.status), 0);
  } finally {
    console.warn = quiet;
  }
});

test("the history waits for the day the join names, not today's by default", async () => {
  store.clear();
  // the join waits for yesterday's certificate (late): its day, never
  // today's or tomorrow's 19:30
  const S = joining({ stage: "BEING_SIGNED", need: 1, waits: T - 1, peers: 6 });
  const found = step(V.readiness(S), "found");
  assert.doesNotMatch(found.detail, /today at|tomorrow at/, found.detail);
  const L = await import("../assets/lib.js");
  assert.ok(found.detail.includes(L.localDate((T - 1) * DAY + 19 * 3600 + 1800)), found.detail);
});

// ---------------------------------------------------------------- one peer count (slice 2c review)
test("Today and the steps count the history's validators with one number, and need two only before it is agreed", () => {
  store.clear();
  // the join counts one of the two it needs; three are connected since its pass
  const P1 = joining({ stage: "PEERS", need: 2, connected: 1, peers: 3 });
  assert.equal(V.joinBlocker(P1), "onepeer");
  const p1 = step(V.readiness(P1), "peers");
  assert.equal(p1.right, "1 of 2", JSON.stringify(p1));
  assert.match(words(V.today(P1, actions())), /Waiting for a second validator/);
  // asking, one of two: short, on Today and in the steps alike
  const A1 = joining({ stage: "ASKING", need: 2, peers: 1 });
  assert.equal(V.joinBlocker(A1), "onepeer");
  assert.equal(step(V.readiness(A1), "peers").right, "1 of 2");
  // downloading from one: nothing short
  const D1x = joining({ stage: "DOWNLOADING", need: 2, peers: 1, progress: 380 });
  assert.equal(V.joinBlocker(D1x), null);
  assert.equal(step(V.readiness(D1x), "peers").state, "done");
});

test("the fixtures' join needs two on a test network, as the node without a checkpoint does", () => {
  store.clear();
  const st = status({ today: T, history: "NONE", peers: 1, devnet: true, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
  st.data.history_stage = "ASKING";
  assert.equal(st.data.history_peers_needed, 2);
  const m = status({ today: T, history: "NONE", peers: 1, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
  m.data.history_stage = "ASKING";
  assert.equal(m.data.history_peers_needed, 1);
});

// ---------------------------------------------------------------- Ethereum's fields
test("Ethereum's step: the block's own age, and checks failing in a row in the node's words", () => {
  const S = signer();
  const now = S.status.now_unix;
  // the block's own time (anchor_block_unix), not when this node first saw it
  S.status.data.anchor_age_secs = 10;
  S.status.data.anchor_block_unix = now - 3 * 3600;
  assert.equal(V.blockAge(S.status, now), 3 * 3600);
  const e = V.ethState(S);
  assert.equal(e.right, "behind");
  assert.match(e.detail, /about 3 hours behind/);
  // without it (an older node): since this node saw it
  delete S.status.data.anchor_block_unix;
  assert.equal(V.blockAge(S.status, now), 10);
  // failing: the node's words and for how long, after what it checked
  S.status.data.failing = { since_unix: now - 600, words: "Ethereum's servers haven't given a newer final block that checks out yet." };
  const f = V.ethState(S);
  assert.match(f.detail, /Ethereum's servers haven't given a newer final block that checks out yet\. Failing for about 10 minutes\./, f.detail);
  assert.doesNotMatch(f.detail, /Its checks have failed/, "the failure said once");
  assert.equal(P.ethLine(S, f), "Ethereum's servers haven't given a newer final block that checks out yet.");
});

// Checks failing in a row: never "Up to date" or "catching up" beside
// them, on This computer and in Settings, whether the block is young or
// old (the CLI's row says "failing for" in both).
test("checks failing in a row are never shown as up to date or catching up", () => {
  const WHY = "Ethereum's servers haven't given a newer final block that checks out yet.";
  const at = (age, failing) => {
    const S = signer();
    const now = S.status.now_unix;
    S.status.data.anchor_block_unix = now - age;
    S.status.data.failing = failing ? { since_unix: now - 1800, words: WHY } : null;
    return S;
  };
  for (const [age, ok] of [[20 * 60, "Up to date"], [3 * 3600, "Behind, catching up"]]) {
    // without failing: the state from the block's age
    const fine = P.thisMachine(at(age, false), actions());
    assert.match(textOf(fine.main), new RegExp(`Ethereum ${ok}`), `${age}: ${textOf(fine.main).slice(0, 400)}`);
    const S = at(age, true);
    const e = V.ethState(S);
    assert.equal(e.failing, true, `${age}`);
    const m = textOf(P.thisMachine(S, actions()).main);
    assert.match(m, /Ethereum Not up to date/, `${age}: ${m.slice(0, 400)}`);
    assert.doesNotMatch(m, /Ethereum (Up to date|Behind, catching up)/, `${age}`);
    assert.ok(m.includes(WHY), `${age}: the node's words`);
    const set = P.settings(S, actions(), "");
    assert.match(textOf(set.main), /Not up to date/, `${age}`);
    assert.doesNotMatch(textOf(set.main), /Up to date(?!\w)/, `${age}: no green check under the failing line`);
    assert.equal(all(set.main, "span.mark.ok").filter((x) => /Up to date/.test(textOf(x))).length, 0, `${age}`);
  }
  // behind and failing: neither "catching up" nor working
  const B = at(3 * 3600, true);
  const e = V.ethState(B);
  assert.equal(e.right, "behind");
  assert.equal(e.working, false);
  assert.doesNotMatch(e.detail, /catching up/, e.detail);
  assert.match(e.detail, /about 3 hours behind, at block [\d,]+\. /, e.detail);
  assert.equal(e.lean, WHY);
  // not failing: behind and working, catching up
  const W = V.ethState(at(3 * 3600, false));
  assert.equal(W.working, true);
  assert.equal(W.failing, false);
  assert.match(W.detail, /and catching up\./);
});

// Joining, the steps card: the Ethereum step stays done while checks fail
// (readiness doesn't move back) but says "Not up to date" and the node's
// words, never "Done" (review, final 2).
test("joining, the Ethereum step never says Done while its checks fail", () => {
  store.clear();
  const WHY = "Ethereum's servers haven't given a newer final block that checks out yet.";
  const S = joining({ stage: "DOWNLOADING", need: 1, peers: 1, progress: 380 });
  const now = S.status.now_unix;
  S.status.data.anchor_block_unix = now - 20 * 60;
  const ethRow = (o) => all(V.readyCard(S, o), "li").find((x) => /^Ethereum/.test(textOf(x)));
  const before = V.readiness(S);
  assert.equal(step(before, "eth").state, "done");
  assert.match(textOf(ethRow({ lean: true })), /Done$/);
  S.status.data.failing = { since_unix: now - 1800, words: WHY };
  const R = V.readiness(S);
  assert.equal(step(R, "eth").state, "done", "readiness doesn't move back");
  assert.equal(R.done, before.done);
  for (const lean of [true, false]) {
    const t = textOf(ethRow({ lean }));
    assert.match(t, /Not up to date$/, t);
    assert.doesNotMatch(t, /Done$/, t);
    assert.ok(t.includes(WHY), `the node's words: ${t}`);
    // drawn open, never the green check
    const li = ethRow({ lean });
    assert.equal(li.getAttribute("class"), "now", "drawn as open");
    const sig = (n) => [n.tagName, JSON.stringify([...(n.attrs || [])].filter(([k]) => k !== "class")), ...n.children.map(sig)].join("|");
    const svg = all(li, "svg")[0];
    assert.notEqual(sig(svg), sig(L.icon("checkc", "")), "no green check");
    assert.equal(sig(svg), sig(L.icon("ring", "")));
  }
});
