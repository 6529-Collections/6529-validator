// rc.20, testers 15 Nov: Rename kept a key's name in the browser's
// storage, and the app's window runs the page in a private webview, so the
// name was gone when the window closed. The validator keeps names now, as
// it keeps the theme; this browser's names from before go to it once; a
// page that isn't signed in says how to sign in instead of keeping
// nothing.
//
//   node --test crates/node-ui/tools/keynames20.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, PUB, KEY_ID, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const L = await import("../assets/lib.js");
const G = await import("../assets/grant.js");

const T = V.MAINNET_FIRST_DAY + 5;
const PUB2 = "0x" + "c4".repeat(44) + "4c1b77e0";
const KEY2 = "0x" + "7b".repeat(32);
const words = (v) => textOf([v.banner, v.main].filter(Boolean));
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");

function two(names) {
  const S = state(status({ today: T, grantedFor: ACCOUNT }), { grants: [grant({ version: 2, state: "EFFECTIVE", from: T - 3, keys: [[KEY_ID, 6000], [KEY2, 4000]] })] });
  S.keys.grants[0].pubkeys = [PUB, PUB2];
  if (names !== undefined) S.session.key_names = names;
  return S;
}
// fetch as the validator answers POST /api/v1/ui, recording each body.
function validator(answer) {
  const sent = [];
  globalThis.fetch = async (path, o) => {
    const body = JSON.parse(o.body);
    sent.push([path, body]);
    const a = answer(body);
    return { status: a.status || 200, ok: !a.status || a.status < 300, json: async () => a.json };
  };
  return sent;
}

test("Keys shows the names the validator keeps, on any browser and in the app's window", () => {
  store.clear();
  const S = two({ "9f3a2c71": "Office PC", "4c1b77e0": "Garage server" });
  const t = words(P.keys(S, actions(), ""));
  assert.match(t, /Office PC This computer/);
  assert.match(t, /Garage server Signer/);
  // the split editor and the wallet's preview use the same names
  S.keyEdit = G.splitInit(S, S.keys.grants[0], []);
  assert.match(words(P.keys(S, actions(), "")), /Office PC This computer .*Garage server/);
});

test("Save sends the name to the validator and keeps nothing in the browser", async () => {
  store.clear();
  const S = two({});
  const sent = validator((b) => ({ json: { moment_seen: null, key_names: { [b.key_name.code]: b.key_name.name } } }));
  S.naming = PUB;
  const v = P.keys(S, actions(), "");
  const box = all(v.main, "input.namein")[0];
  assert.ok(box, "the name box");
  assert.equal(box.getAttribute("aria-label"), "A name for key 9f3a2c71");
  assert.doesNotMatch(words(v), /in this browser/);
  // the box and Save on one line
  assert.ok(all(v.main, ".namerow").length === 1 && all(all(v.main, ".namerow")[0], "input.namein").length === 1);
  box.value = "  Desk Mac ";
  all(v.main, "button").find((b) => textOf(b) === "Save").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(sent, [["/api/v1/ui", { key_name: { code: "9f3a2c71", name: "Desk Mac" } }]]);
  assert.deepEqual(S.session.key_names, { "9f3a2c71": "Desk Mac" });
  assert.equal(S.naming, null);
  assert.equal(store.getItem("validator.keyname.9f3a2c71"), null);
  assert.match(words(P.keys(S, actions(), "")), /Desk Mac This computer/);
  // a blank name forgets it
  const forget = validator(() => ({ json: { key_names: {} } }));
  await L.saveKeyName(S, PUB, "   ");
  assert.deepEqual(forget[0][1], { key_name: { code: "9f3a2c71", name: null } });
  assert.deepEqual(S.session.key_names, {});
});

test("a page that isn't signed in says it can't rename, and shows no box that keeps nothing", () => {
  store.clear();
  const S = two({});
  S.session.admin = false;
  S.naming = PUB;
  const v = P.keys(S, actions(), "");
  assert.equal(all(v.main, "input.namein").length, 0);
  assert.match(words(v), /This page can't rename keys\./);
  // the strip at the top says why, and how back, once
  assert.equal((words(v).match(/open 6529 Validator/g) || []).length, 0, "not said again under the key");
});

test("a name the validator refuses is said, and a sign-in that ended reads the session again", async () => {
  store.clear();
  const S = two({});
  S.naming = PUB;
  validator(() => ({ status: 500, json: { error: "not kept: disk full" } }));
  const A = actions();
  let v = P.keys(S, A, "");
  all(v.main, "button").find((b) => textOf(b) === "Save").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.at(-1), ["flash", "The name wasn't kept. Try again."]);
  assert.equal(S.naming, PUB, "the box stays open");
  validator(() => ({ status: 403, json: { error: "signed out" } }));
  let refreshed = 0;
  const B = { ...actions(), refresh: async () => { refreshed++; } };
  v = P.keys(S, B, "");
  all(v.main, "button").find((b) => textOf(b) === "Save").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(refreshed, 1);
  assert.equal(S.naming, null);
});

test("this browser's names from before go to the validator once, then leave this browser", async () => {
  store.clear();
  store.setItem("validator.keyname.9f3a2c71", "Desk Mac");
  store.setItem("validator.keyname.4c1b77e0", "Old name");
  store.setItem("validator.keyname.0d4e7a91", "Frankfurt box");
  store.setItem("validator.keyname.1e2f3a4b", "Spare");
  store.setItem("validator.keyname.5c6d7e8f", "Bad");
  store.setItem("validator.theme", "dark");
  const S = two({ "4c1b77e0": "Garage server" });
  // before the import, a name this browser kept still shows
  assert.match(words(P.keys(S, actions(), "")), /Desk Mac This computer/);
  const sent = [];
  const post = async (path, body) => {
    sent.push(body.key_name);
    if (body.key_name.code === "0d4e7a91") throw Object.assign(new Error("not answering"), { status: 504 });
    if (body.key_name.code === "1e2f3a4b") throw Object.assign(new Error("too many names: forget one first"), { status: 409 });
    if (body.key_name.code === "5c6d7e8f") throw Object.assign(new Error("name: no control characters"), { status: 400 });
    return { key_names: { ...S.session.key_names, [body.key_name.code]: body.key_name.name } };
  };
  const n = await L.importKeyNames(S, post);
  assert.equal(n, 1);
  assert.deepEqual(sent.map((x) => x.code), ["9f3a2c71", "0d4e7a91", "1e2f3a4b", "5c6d7e8f"], "the validator's own name wins, so it isn't sent");
  assert.deepEqual(S.session.key_names, { "4c1b77e0": "Garage server", "9f3a2c71": "Desk Mac" });
  assert.equal(store.getItem("validator.keyname.9f3a2c71"), null);
  assert.equal(store.getItem("validator.keyname.4c1b77e0"), null);
  assert.equal(store.getItem("validator.keyname.0d4e7a91"), "Frankfurt box", "kept for the next time");
  assert.equal(store.getItem("validator.keyname.1e2f3a4b"), "Spare", "no room now is no reason to lose it");
  assert.equal(store.getItem("validator.keyname.5c6d7e8f"), null, "a name the validator refuses is dropped");
  assert.equal(store.getItem("validator.theme"), "dark", "nothing else touched");
  // a page that can only look sends nothing
  const ro = two({});
  ro.session.admin = false;
  assert.equal(await L.importKeyNames(ro, post), 0);
  assert.equal(sent.length, 4);
  // app.js imports once a page is signed in
  assert.match(APP, /importKeyNames\(S\)/);
  assert.match(APP, /S\.session\.admin && !S\.namesImported/);
});
