// Readers should see section titles and plain explanations in the app and TDH guide.
// Check examples and audit cards as well as the main text.
//
//   node --test crates/node-ui/tools/ids10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store, win } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const E = await import("../assets/explain.js");
const U = await import("../assets/setup.js");
const N = await import("../assets/network.js");

export const IDS = /\b(P\d{2}|D\d{2,3}|LC\d+|VA\d+|VR\d+|B\d{2,3})\b|§/g;
const T = V.MAINNET_FIRST_DAY + 13;

function found(text) {
  const out = [];
  for (const m of text.matchAll(IDS)) out.push(text.slice(Math.max(0, m.index - 40), m.index + 30).replace(/\s+/g, " "));
  return out;
}

function screens() {
  store.clear();
  win.innerWidth = 1440;
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] });
  const S = state(st, { grants: [grant({ from: V.MAINNET_FIRST_DAY, state: "EFFECTIVE" })] });
  const A = actions();
  const out = [];
  const add = (name, v) => { if (v) out.push([name, textOf([v.banner, v.main].filter(Boolean))]); };
  add("today", V.today(S, A));
  add("network", N.network(S, A));
  add("keys", P.keys(S, A, ""));
  add("history", P.history(S, A));
  add("this", P.thisMachine(S, A));
  add("update", P.update(S, A));
  for (const sub of ["", "access"]) add(`settings ${sub}`, P.settings(S, A, sub));
  for (const sub of ["", "uninstall"]) add(`leave ${sub}`, P.leave(S, A, sub));
  add("certificate", V.certificate(S, A, T - 1));
  add("help", E.help(S, A));
  for (const [id] of L.HELP) add(`help/${id}`, E.topic(S, A, id));
  // setup, before a key and before the authorization
  const fresh = state(status({ today: T, noKey: true, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] }));
  fresh.status.setup_pending = ["KEY", "GRANT"];
  add("welcome", U.welcome(fresh, A));
  add("key", U.lockKey(fresh, A));
  const keyed = state(status({ today: T, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] }));
  keyed.status.setup_pending = ["GRANT"];
  add("authorize", U.authorize(keyed, A));
  return out;
}

test("no internal design ID on the app's screens", () => {
  const bad = [];
  for (const [name, text] of screens()) for (const f of found(text)) bad.push(`${name}: …${f}…`);
  assert.deepEqual(bad, [], bad.join("\n"));
});

// Include all visible text, including expanded details.
export function tdhText(html) {
  const body = html.slice(html.indexOf("<body"));
  return body
    .replace(/<script[\s\S]*?<\/script>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&sect;|&#167;|&#xa7;/gi, "§");
}

test("no internal design ID on How TDH is computed", () => {
  const html = readFileSync(new URL("../assets/tdh.html", import.meta.url), "utf8");
  const bad = found(tdhText(html));
  assert.deepEqual(bad.slice(0, 40), [], `${bad.length} found:\n${bad.slice(0, 40).join("\n")}`);
});
