// Language round 4 (B49): what the round's grade found
// false or baffling on This computer, Network, Keys, History, Settings,
// Update, Leave and the top bar, each fix held by a test.
//
//   node --test crates/node-ui/tools/pages4.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const CRATES = join(HERE, "..", "..");
const read = (...p) => readFileSync(join(CRATES, ...p), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, "CERTIFIED", { computed: true, cert: cert(day, { final: true, ...o }), keys: [outcome({ outcome: "SIGNED", inCert: true })] });

// The blocker: release night, the key authorized for day one, no history.
// This computer can't sign day one, so nothing says it starts that day.
test("This computer on release night: a Watcher until the key counts, its first signature once it has the history", () => {
  store.clear();
  const night = D1 - 1;
  const st = status({ today: night, history: "NONE", now: night * DAY + 20 * 3600, cycles: [rec(night, "OPEN")] });
  st.role = "WATCHER";
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = D1;
  const t = words(P.thisMachine(state(st, { grants: [grant({ from: D1 })] }), actions()));
  const first = L.dayDate(D1 + 1);
  // language round 6: while it waits for the history, one state whatever
  // the node calls it ("Watcher until Sun 1 Nov" beside "first signature
  // Mon 2 Nov or later" read as two dates); "Watcher until" once the
  // history is in (B76)
  // B100: the first signature as a fact, as Keys says it, never "or later"
  assert.match(t, new RegExp(`Role Getting ready to sign First signature ${first}, about `));
  assert.equal((t.match(/First signature/g) || []).length, 1, "said once");
  assert.doesNotMatch(t, /or later/);
  assert.match(t, /Getting ready to sign\. This computer runs the validator\. Today shows each step\./);
  assert.doesNotMatch(t, /Watcher until/);
  assert.doesNotMatch(t, /counts from/);
  assert.doesNotMatch(t, /It starts on|It becomes a Signer on|starts signing on/);
});

test("This computer with Tor blocked says all it stops, and Pause waits for a key", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.role = "SIGNER";
  st.tor.state = "BLOCKED";
  const t = words(P.thisMachine(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()));
  // language round 5: "On" beside "signs nothing", said once
  // language round 6: the headline the state, what it stops in the lede
  assert.match(t, /Tor is blocked on this network\. This computer can't read Ethereum or reach other validators until Tor gets through\. Bridges may help\./);
  assert.match(t, /Signing On, but blocked until Tor gets through/);
  assert.match(t, /Add bridges/);
  assert.match(t, /Stop your keys or uninstall/);
  const none = words(P.thisMachine(state(status({ today: T, noKey: true })), actions()));
  assert.doesNotMatch(none, /Pause signing/);
});

test("Network, day one: all who signed hold 100%, said as why", () => {
  store.clear();
  const c = { ...cert(D1, { final: true, acc: 5 }), signed_weight: 1000, w: 1000 };
  const S = state(status({ today: D1, now: D1 * DAY + 20 * 3600 + 600, cycles: [{ ...signedIn(D1), certificate: c }] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [c] });
  const t = words(P.network(S, actions()));
  // language round 5: the figure's base on a day with no day before
  // language round 6: a lede of 20 words
  assert.match(t, /5 identities signed the same result\. On day one only the identities that sign take part\./);
  assert.match(t, /100% of the TDH that took part signed\. 0 2\/3 of what your validator sees 1,000/);
  assert.doesNotMatch(t, /100% of the TDH that voted the day before/);
  assert.doesNotMatch(t, /Level|0 of 1|They are Watchers/);
});

test("Settings › Peers with Tor blocked: no count of connected validators", () => {
  store.clear();
  const st = status({ today: T, peers: 0, cycles: [rec(T, "OPEN")] });
  st.tor.state = "BLOCKED";
  const S = state(st);
  S.peers = { peers: [{ peer_id: "12D3KooWa", address: "/onion3/" + "b".repeat(56) + ":4001/p2p/12D3KooWa", kind: "onion", built_in: true, reachable: true, connected: true }], connected: 6, editable: true, tor: true, running: true, devnet: false, bootstrap: { available: false } };
  S.peersAt = Date.now();
  const t = words(P.settings(S, actions(), ""));
  assert.match(t, /Not connected to any validator now Tor is blocked on this network\./);
  assert.doesNotMatch(t, /Connected to 6 validators/);
});

test("History lists every day of the month not signed, also past the last 8", () => {
  store.clear();
  const cycles = [rec(T, "OPEN")];
  for (let d = T - 1; d >= D1 + 1; d--) if (d !== D1 + 3) cycles.push(signedIn(d));
  cycles.push(rec(D1 + 3, "NOT_SIGNED", { keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })] }));
  const st = status({ today: T, grantedFor: ACCOUNT, cycles });
  st.keys[0].first_signed_day = D1 + 1;
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.history(S, actions());
  // rc.18: the strip names it, its legend counts it, and "never a
  // fault" is said once
  assert.match(all(v.main, ".dbars")[0].getAttribute("aria-label"), new RegExp(`1 not signed \\(${L.dayDate(D1 + 3)}\\)`));
  assert.match(words(v), /1 not signed .*A day not signed is never a fault\./);
  // a week of rows, newest first, the older ones under "N more", in place
  const more = all(v.main, "#evmore")[0];
  assert.match(textOf(more), /^\d+ more$/);
  assert.doesNotMatch(words(v), new RegExp(`${L.dayDate(D1 + 3)} Not signed`));
  more.click();
  assert.equal(S.historyAll, true);
  const open = P.history(S, actions());
  assert.match(words(open), new RegExp(`${L.dayDate(D1 + 3)} Not signed Off or asleep for the whole signing time\\. Network: `));
  assert.equal(textOf(all(open.main, "#evmore")[0]), "Show fewer");
  assert.equal(all(open.main, "#evmore")[0].getAttribute("aria-expanded"), "true");
});

test("Keys: an excluded key's one action is a new key; another account has its own page", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.keys[0].excluded_until = T + 29;
  const v = P.keys(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "");
  const row = all(v.main, ".keyitem")[0];
  assert.deepEqual(all(row, ".btn").map(textOf), ["Make a new key"]);
  assert.match(textOf(row), /The network doesn't count your identity's signatures until /);
  const move = words(P.keys(state(status({ today: T, grantedFor: ACCOUNT }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "move"));
  // language round 5: named as what it is for
  // language round 6: "is my second wallet another account?"
  assert.match(move, /Use this computer for a different 6529 identity\. This computer makes a new key for that identity\./);
  // behind its How? (UI-04: Move was 177 words on its first screen)
  assert.match(move, /Another wallet of yours A second wallet in your identity is the same identity, so it needs no new key\./);
  assert.doesNotMatch(move, /Most holders never need it/);
  const replace = P.keys(state(status({ today: T, grantedFor: ACCOUNT }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "replace");
  assert.equal(all(replace.main, "[role=radiogroup]").length, 0, "Replace has one path");
  // 0.31.7: Keys as the account shown sees it (family.js viewOf)
  assert.match(read("node-ui", "assets", "app.js"), /p === "\/keys\/move"\) return keys\(V, A, "move"\)/);
  assert.match(read("node-ui", "src", "routes.rs"), /"\/keys\/move",/);
});

test("Update, unsafe: a Pause button where the page asks for it", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  st.release = "0.1.0-rc.5";
  st.update = { state: "UNSAFE", check: true, current: "0.1.0-rc.5", latest: "0.1.1", newer: true, severity: "urgent", unsafe_reason: "It can sign the wrong day.", reason: null, download_url: "https://6529.io/validator", files: [], notes: "", checked_unix: T * DAY, source: "6529.io" };
  const A = actions();
  const v = P.update(state(st), A);
  const b = all(v.main, "button").find((x) => textOf(x) === "Pause signing");
  assert.ok(b, "the button");
  b.click();
  assert.deepEqual(A.calls.filter((c) => c[0] === "control").map((c) => c[1]), [{ command: "pause_signing" }]);
  // language round 5: what to do and why it is safe
  // language round 6: the step first, why beside the button
  assert.match(words(v), /0\.1\.0-rc\.5 is listed as unsafe\. Press Pause signing now, then install 0\.1\.1\. A paused day is never a fault\. Pause signing Why it's unsafe It can sign the wrong day\. Nothing installs or pauses by itself\./);

});

test("the footer names the network, never a count, and says the guide's DM line", () => {
  const APP = read("node-ui", "assets", "app.js");
  assert.match(APP, /"Main network"/);
  assert.doesNotMatch(APP, /"Network: 6529 validators"|6529 will never DM you/);
});
