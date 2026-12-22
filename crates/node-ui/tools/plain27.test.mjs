// From rc.27 a release is a plain number (0.27.0, then 0.28.0), and every
// release below 1.0 is still a test release on the main network (D137):
// This computer, Settings and the Update page say so of 0.27.0 as they did
// of 0.1.0-rc.26; "rc.N means" stays for the rc names alone.
//
//   node --test crates/node-ui/tools/plain27.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const N = await import("../assets/network.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const authorized = (st) => state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });

test("a plain-numbered release is a test release, by the same words as an rc name", () => {
  for (const v of ["0.27.0", "0.27.1", "0.28.0", "0.1.0-rc.26"]) assert.equal(P.versionWords(v), `Test version ${v}`);
  // A release candidate of 1.0 or later is a test version too, as releases'
  // Version::is_test says.
  for (const v of ["1.0.0-rc.1", "2.3.0-rc.12"]) assert.equal(P.versionWords(v), `Test version ${v}`);
  // A name that is no release, or one from 1.0 on, as it is.
  for (const v of ["development", "1.0.0", "", null]) assert.equal(P.versionWords(v), String(v || ""));
  assert.equal(P.rcWords("0.27.0"), null, "no rc.N to explain");
  assert.equal(P.rcWords("0.1.0-rc.26"), "rc.26 means the 26th test version of 0.1.0.");
});

test("This computer: 0.27.0, a test release on the main network", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.release = "0.27.0";
  assert.match(words(P.thisMachine(authorized(st), actions())), /Version 0\.27\.0, a test release on the main network Where it runs/);
});

test("Update: 0.27.0 offered to 0.1.0-rc.26 is a test version too", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.release = "0.1.0-rc.26";
  st.update = {
    state: "AVAILABLE", check: true, url: "https://6529.io/validator/releases.json", current: "0.1.0-rc.26", listed: true,
    channel: "test", latest: "0.27.0", newer: true, severity: "normal", reason: null, notes: "The first plain number.",
    notes_url: null, date: "2026-11-24", commit: null, download_url: "https://6529.io/validator", files: [],
    deadline_unix: null, deadline_reason: null, unsafe_reason: null, sequence: 30, source: "6529.io",
    received_unix: st.now_unix - 600, checked_unix: st.now_unix - 60, attempted_unix: st.now_unix - 60,
    next_check_unix: st.now_unix + 3000, error: null,
  };
  const v = P.update(authorized(st), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "0.27.0 is available.");
  assert.match(words(v), /0\.27\.0 is available\. It's a test version too\. It keeps your key, your authorization and your history\./);
});

// A hotfix between trains is 0.N.1: Network's order
// puts 0.27.1 after 0.27.0 and before 0.28.0, above every candidate.
test("Network orders a hotfix between its release and the next train", () => {
  const order = ["0.1.0-rc.25", "0.1.0-rc.26", "0.27.0", "0.27.1", "0.28.0"];
  for (let i = 1; i < order.length; i++) assert.equal(N.releaseCmp(order[i - 1], order[i]), -1, `${order[i - 1]} before ${order[i]}`);
  assert.deepEqual([...order].reverse().sort((a, b) => N.releaseCmp(a, b)), order);
});
