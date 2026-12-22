// rc.27 (setup list item 5): when one of the account's validators on
// another computer stops signing, the node raises OTHER_KEY_STOPPED about
// the last day it is known to have signed (node-api other_keys.rs), naming
// its key. History says it in the node's words with the key by the name the
// holder gave it here, Keys says it under that key's days, and Today and
// the top bar count it as needing the holder.
//
//   node --test crates/node-ui/tools/otherkey27.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const L = await import("../assets/lib.js");

const T = V.MAINNET_FIRST_DAY + 30;
const NOW = T * DAY + 20 * 3600;
const CLOUD = "0x" + "c1".repeat(32);
const CLOUD_PUB = "0x" + "c2".repeat(44) + "b10f8947";
const RACK = "0x" + "d1".repeat(32);
const RACK_PUB = "0x" + "d2".repeat(44) + "7a00e4c1";
const WALLET = "0x" + "ab".repeat(20);
const words = (view) => textOf([view.banner, view.main].filter(Boolean));

// The node's alert, as it serves it: about the last day its keys are known
// to have signed, its keys named, in the node's own words (node-api
// other_keys.rs words).
const stopped = (since, ids, o = {}) => ({
  id: `OTHER_KEY_STOPPED:${since}`, code: "OTHER_KEY_STOPPED", level: "AL2", cycle_day: since, raised_unix: NOW - 600, acknowledged: false, needs_you: true,
  message: `Your validator b10f8947 on another computer hasn't signed since ${L.dayDate(since)}.`,
  keys: ids.map((key_id) => ({ key_id, wallet: WALLET })), ...o,
});

// This computer's Keys page: its key and two other computers' keys in the
// account's authorization, which the node lists as account keys.
function laptop(alerts) {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: NOW, alerts });
  const g = grant({ version: 2, state: "EFFECTIVE", from: T - 20, keys: [[KEY_ID, 4000], [CLOUD, 3000], [RACK, 3000]] });
  g.pubkeys = [PUB, CLOUD_PUB, RACK_PUB];
  const S = state(st, { grants: [g], alerts: st.alerts });
  S.path = "/keys";
  const key = (key_id, pubkey, signed) => ({ key_id, pubkey, standing: "AUTHORIZED", counts_from_day: T - 20, listed_since_day: T - 20, listed_since_settled: true, days_from: T - 30, signed_days: signed, place: null });
  S.keys.account_keys = [key(CLOUD, CLOUD_PUB, [T - 6, T - 5, T - 4, T - 3, T - 2]), key(RACK, RACK_PUB, [T - 6, T - 5, T - 4, T - 3, T - 2, T - 1, T])];
  return S;
}

test("History says which validator hasn't signed since when, with the key by its name here, else its code", () => {
  const al = stopped(T - 2, [CLOUD]);
  const S = laptop([al]);
  const want = `**Your validator b10f8947 on another computer has no newer signature here than ${L.dayDate(T - 2)}.**`;
  assert.equal(P.alertText(al, S), want);
  // The old node's message stays available. The page qualifies what it knows.
  assert.equal(P.alertText(al, S).replace(/\*\*/g, ""), al.message.replace("hasn't signed since", "has no newer signature here than"));
  // One sentence within a row's 12 words (docs/ui-words.md).
  assert.equal(al.message.split(/\s+/).length, 12, al.message);
  // The name the holder gave that key on this computer (Keys' Rename).
  S.session.key_names = { b10f8947: "Office Mac" };
  assert.equal(P.alertText(al, S), `**Your validator Office Mac on another computer has no newer signature here than ${L.dayDate(T - 2)}.**`);
  // In History: the step to the keys, as needing the holder.
  delete S.session.key_names;
  const v = P.history(S, actions());
  const t = words(v);
  assert.match(t, /1 alert\. 1 needs you\./);
  assert.ok(t.includes(want.replace(/\*\*/g, "")), t.slice(0, 600));
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/keys" && textOf(a) === "See your keys"), "See your keys");
});

test("two validators that stopped after one day are one alert that names both, plainly", () => {
  const al = stopped(T - 2, [CLOUD, RACK], { message: "" });
  const S = laptop([al]);
  assert.equal(P.alertText(al, S), `**Your validators b10f8947 and 7a00e4c1 on other computers have no newer signatures here than ${L.dayDate(T - 2)}.**`);
  // A key the node lists no more (an older node, a key since retired): its
  // short ID.
  S.keys.account_keys = [];
  assert.match(P.alertText(al, S), /^\*\*Your validators 0xc1c1…c1c1 and 0xd1d1…d1d1 on other computers/);
});

test("Keys says it under that computer's days; the other computers' rows and this one's don't", () => {
  const S = laptop([stopped(T - 2, [CLOUD])]);
  const items = all(P.keys(S, actions()).main, "div.keyitem");
  const row = (code) => textOf(items.find((x) => textOf(x).includes(code)));
  assert.match(row("b10f8947"), new RegExp(`Last signature seen here on ${L.dayDate(T - 2)}\\.`));
  assert.doesNotMatch(row("7a00e4c1"), /Last signature seen here/);
  assert.equal(all(P.keys(S, actions()).main, "p.keystopped").length, 1);
  // Acknowledged in History (no longer in the status's open alerts): Keys
  // still says it while History's list holds it.
  const seen = { ...stopped(T - 2, [CLOUD]), acknowledged: true, needs_you: false };
  const A = laptop([]);
  A.alerts = [seen];
  assert.equal(all(P.keys(A, actions()).main, "p.keystopped").length, 1);
  // None held: nothing.
  assert.equal(all(P.keys(laptop([]), actions()).main, "p.keystopped").length, 0);
});

test("Today and the top bar count it as needing the holder, and lead to it", () => {
  const S = laptop([stopped(T - 2, [CLOUD])]);
  S.path = "/";
  assert.equal(V.needsYou(S.status.alerts), 1);
  assert.equal(V.holderStep(S), "alert");
  const v = V.today(S, actions());
  assert.ok(all(v.main, "a.btn-primary").some((a) => textOf(a).includes("See what needs you") && a.getAttribute("href") === "/history"), words(v).slice(0, 400));
  // Acknowledged: nothing needs the holder.
  const seen = laptop([{ ...stopped(T - 2, [CLOUD]), acknowledged: true, needs_you: false }]);
  assert.equal(V.needsYou(seen.status.alerts), 0);
});

test("the red status opens the current reason even before the History list catches up", () => {
  const al = stopped(T - 2, [CLOUD]);
  const S = laptop([al]);
  S.alerts = [];
  const v = P.history(S, actions());
  assert.equal(V.statusTarget("need"), "/history#needs-you");
  assert.equal(V.statusTarget("ok"), "/history");
  const title = all(v.main, "span.label").find((x) => x.getAttribute("id") === "needs-you");
  assert.equal(title.getAttribute("tabindex"), "-1");
  assert.equal(textOf(title), "What needs you");
  assert.match(words(v), /Compare the same key and TDH day/);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/keys"));
  S.alerts = [{ ...al, raised_unix: al.raised_unix - 1, acknowledged: true, needs_you: false }];
  assert.equal(words(P.history(S, actions())).split("Compare the same key").length, 2);
  S.alerts = [al];
  assert.equal(words(P.history(S, actions())).split("Compare the same key").length, 2);
  S.alerts = [{ ...al, acknowledged: true, needs_you: false }];
  assert.doesNotMatch(words(P.history(S, actions())), /What needs you/);
});
