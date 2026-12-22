// rc.10, a Windows tester (rc.9): one PC, first authorization #1 with two
// keys at 50% each, the second shown as "Another computer" with no signing
// days. Setup's Authorize drafted every key the validator held, split
// evenly; Keys called only the first key this computer's; two presses of Make my
// key (the app and a browser, or across a reload) made two keys.
//
//   node --test crates/node-ui/tools/twokeys10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

const T = V.MAINNET_FIRST_DAY + 13;
const KEY2 = "0x" + "7c".repeat(32);
const PUB2 = "0x" + "c4".repeat(44) + "5e6f7a8b";
const words = (v) => textOf(v.main).replace(/ /g, " ");
const second = (o = {}) => ({ key: { key_id: KEY2, pubkey: PUB2, account: ACCOUNT, label: "Desktop PC", created_unix: 0 }, granted_for: null, share: null, weight: null, excluded_until: null, last_signed_day: null, streak_days: 0, locked: false, ...o });

test("Keys: every key this validator holds is This computer, with its own days; Another computer only for a key it doesn't hold", () => {
  store.clear();
  L.setLocalTime(false);
  const own = (key_id, outcome) => ({ key_id, outcome, reason: null, signed_unix: null, published_unix: null, grant_hash: null, in_certificate: outcome === "SIGNED" });
  const cycles = [T - 2, T - 1].map((d) => ({ ...rec(d, "CERTIFIED"), keys: [own(KEY_ID, "SIGNED"), own(KEY2, d === T - 1 ? "SIGNED" : "NOT_SIGNED")] }));
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [...cycles, rec(T, "OPEN")] });
  st.keys[0].standing = "AUTHORIZED";
  st.keys.push(second({ granted_for: ACCOUNT, standing: "AUTHORIZED", counts_from_day: T - 2 }));
  const S = state(st, { grants: [grant({ from: T - 2, state: "EFFECTIVE", keys: [[KEY_ID, 5000], [KEY2, 5000]] })] });
  S.keys.grants[0].pubkeys = [PUB, PUB2];
  const t = words(P.keys(S, actions()));
  assert.doesNotMatch(t, /Another computer/);
  assert.doesNotMatch(t, /No signing days yet/);
  const rows = all(P.keys(S, actions()).main, ".keyitem").map(textOf);
  assert.equal(rows.length, 2);
  for (const r of rows) assert.match(r, /This computer/, "both This computer's");
  assert.match(rows[1], /5e6f7a8b/);
  assert.match(rows[1], /Signer/);
  assert.match(rows[1], /50% share of your identity/);
  // one computer, two keys: its headline counts computers, and no key of
  // its own is "its previous key"
  const k = words(P.keys(S, actions()));
  assert.match(k, /This computer signs for your identity\./);
  assert.doesNotMatch(k, /Its previous key|2 computers/);
  // the two rows alike, one line saying why both are here, and the one
  // thing to do: stop the extra key (Replace waits for one key)
  assert.match(k, /Your identity's keys 2 keys The last 7 days, oldest first\. Today's is outlined, empty until it signs\. This computer holds 2 keys\. Both sign, so nothing is lost, and one is enough\. Stop key 5e6f7a8b/);
  const v = P.keys(S, actions());
  const acts = all(v.main, "div.kact").map((a) => all(a, "button, a").map(textOf).join(" | "));
  assert.deepEqual(acts, ["Rename", "Rename"], "the same buttons on both rows");
  const A = actions();
  const v2 = P.keys(S, A);
  const stop = all(v2.main, "button").find((b) => textOf(b) === "Stop key 5e6f7a8b");
  stop.click();
  assert.ok(S.keyEdit && S.keyEdit.rows.length === 1, "an authorization without the extra key");
  S.keyEdit = null;
  // a key the authorization lists and this validator doesn't hold: another computer's
  const S2 = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { grants: [grant({ from: T - 2, state: "EFFECTIVE", keys: [[KEY_ID, 5000], [KEY2, 5000]] })] });
  assert.match(words(P.keys(S2, actions())), /Another computer/);
});

test("setup's Authorize drafts only the key its key step shows, and says so when this computer holds more", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  st.setup_pending = ["GRANT"];
  st.keys.push(second());
  const S = state(st);
  S.path = "/setup/authorize";
  const plan = G.planOf(S);
  assert.equal(plan.variant, "setup");
  assert.deepEqual(plan.keys, [[KEY_ID, 10000]], "one key, never split");
  const v = U.authorize(S, actions());
  assert.match(words(v), /Your wallet signs for key 9f3a2c71 only\. This computer holds 2 keys\./);
  // one key: no such line
  const one = state(status({ today: T, cycles: [rec(T, "OPEN")] }));
  one.status.setup_pending = ["GRANT"];
  assert.match(words(U.authorize(one, actions())), /Your wallet signs one message\. It costs no gas and moves nothing\./);
  assert.deepEqual(G.planOf(one).keys, [[KEY_ID, 10000]]);
});

test("Make my key reads the validator first and makes nothing when a key already exists", async () => {
  store.clear();
  const st = status({ today: T, noKey: true, cycles: [rec(T, "OPEN")] });
  st.setup_pending = ["KEY", "GRANT"];
  const S = state(st);
  const A = actions();
  // meanwhile another window made one: the re-read finds it
  A.refresh = async () => { S.status = { ...S.status, keys: [status({ today: T }).keys[0]], setup_pending: ["GRANT"] }; };
  const v = U.lockKey(S, A);
  const b = all(v.main, "button").find((x) => textOf(x) === "Make my key");
  await b.listeners.click[0]({ currentTarget: b });
  assert.equal(A.calls.filter(([k]) => k === "control").length, 0, "no second key");
  // none meanwhile: it makes one
  const S2 = state({ ...st, keys: [] });
  const A2 = actions();
  const v2 = U.lockKey(S2, A2);
  const b2 = all(v2.main, "button").find((x) => textOf(x) === "Make my key");
  await b2.listeners.click[0]({ currentTarget: b2 });
  assert.deepEqual(A2.calls.filter(([k]) => k === "control").map(([, c]) => c.command), ["generate_key"]);
});

// The phone way (its QR and pasted signature) drafts
// through the same plan, so it takes the key shown too.
test("the phone way drafts the key the key step shows, through the same plan", async () => {
  const { readFileSync } = await import("node:fs");
  const grant = readFileSync(new URL("../assets/grant.js", import.meta.url), "utf8");
  assert.match(grant, /async function phoneConnect\(S, A, address\) \{[\s\S]{0,1200}?const plan = planOf\(S\);/);
  assert.doesNotMatch(grant, /keys: ks\.map\(\(k, i\) => \[k\.key\.key_id, shares\[i\]\]\)/, "no draft of every local key");
});

// The node lists its keys by keyId and the page takes the first as this
// computer's (Today's); with two, that one is listed first, whatever the
// authorization's order, and Stop key names the other, so the key kept is
// Today's.
test("two keys: Today's key first, Stop key names the other", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.keys[0].standing = "AUTHORIZED";
  st.keys.push(second({ granted_for: ACCOUNT, standing: "AUTHORIZED", counts_from_day: T - 2 }));
  const S = state(st, { grants: [grant({ from: T - 2, state: "EFFECTIVE", keys: [[KEY2, 5000], [KEY_ID, 5000]] })] });
  S.keys.grants[0].pubkeys = [PUB2, PUB];
  const v = P.keys(S, actions());
  const rows = all(v.main, ".keyitem").map(textOf);
  assert.match(rows[0], /9f3a2c71/, "Today's key first");
  assert.match(rows[1], /5e6f7a8b/);
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Stop key 5e6f7a8b"), "stops the lower row");
  assert.match(rows[0], /50% share of your identity/);
});
