// ONION_UNREACHABLE (a tester on 0.31.2: four validators connected in
// through its onion address while the page said none had reached it). The
// node raises it after 15 minutes of trouble in this computer's own checks
// of its onion address (node-net onion_health ALERT_AFTER), and the
// address can still answer some of them; it says the alert needs the
// holder once it has lasted a day (node-api alerts.rs, AfterHeld). Its
// words state the checks and how long they have failed, as a note and
// once held, as validator status says it (status.rs), never other
// validators' reach.
//
//   node --test crates/node-ui/tools/onion314.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

installDom();
const P = await import("../assets/pages.js");
const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");

const alert = (needs) => ({ id: "ONION_UNREACHABLE", code: "ONION_UNREACHABLE", level: "AL3", cycle_day: null, message: "x", raised_unix: 1, acknowledged: false, needs_you: needs, keys: [] });

test("held past a day: the checks and how long, in bold, then the report step with its link", () => {
  const t = P.alertText(alert(true), null);
  assert.match(t, /^\*\*This computer's own checks of its onion address have been failing for more than a day, so other validators may not be able to connect to it that way\.\*\* It keeps setting it up again\. Please report it /);
  assert.doesNotMatch(t, /haven't reached|can't reach|If this lasts/);
});

test("as a note: the checks failing right now, and nothing to do unless it lasts", () => {
  const t = P.alertText(alert(false), null);
  assert.match(t, /^This computer's own checks of its onion address are failing right now, so other validators may not be able to connect to it that way\./);
  assert.doesNotMatch(t, /haven't reached|can't reach/);
});

test("no page or validator status line claims other validators' reach", () => {
  for (const f of ["../assets/pages.js", "../assets/views.js", "../../validator/src/status.rs"]) {
    const s = src(f);
    assert.doesNotMatch(s, /(haven't reached|can't reach) this (computer|validator)'s onion address/, f);
  }
});
