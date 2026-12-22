// The Validators section's seat sentence takes its day from the node's
// schedule (GET /api/v1/chain `pending`: the rule set that runs the
// validator seat, and its first UTC day), never from a date in the page.
// Ahead of that day it says "From {day}"; once the day has come, "Since
// {day}", so it is true either way.
//
//   node --test crates/node-ui/tools/idseatday316.test.mjs
//
// IDW_ASSETS=<a folder of assets> runs it against another release's page.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const F = await import("./idfix-validators.mjs");
const DIR = process.env.IDW_ASSETS ? pathToFileURL(process.env.IDW_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const M = await import(DIR + "idvalidators.js");

const DAY = 86_400_000;
const P = "0x6e0f" + "3a9c".repeat(15);
const mine = { principalId: P, handle: "northlight", wallets: [F.PRIMARY, F.VALIDATOR, F.THIRD], validatorSeat: null, seatDefault: null, hasPolicy: false };
const ctxAt = (now) => ({ principalId: P, identity: mine, mine: true, session: {}, app: false, now, go() {}, rerender() {} });
// the schedule: rule version 12 from `day` (a UTC day number)
const chainFrom = (day) => ({ ...F.CHAIN, rule_version: 11, pending: [{ rule_version: 12, day, date: "", slot: 0, time: day * DAY }] });
function seat(now, day) {
  const ctx = ctxAt(now);
  const data = {};
  for (const r of M.reads(ctx)) data[r.key] = r.url === "/api/v1/chain" ? chainFrom(day) : F.routes[r.url] !== undefined ? F.routes[r.url] : { error: "Not on this validator.", status: 404 };
  data.chain = chainFrom(day);
  // the dated sentence sits under Why it's chosen
  return textOf(M.render(ctx, data));
}
const TUE_8_DEC = Math.floor(Date.UTC(2026, 11, 8) / DAY);

test("the seat sentence's day is the node's schedule's, whichever day it says", () => {
  const sat = Date.UTC(2026, 11, 5, 18);
  assert.match(seat(sat, TUE_8_DEC), /From Tue 8 Dec, an identity with signing rules chooses that wallet\.$/);
  assert.match(seat(sat, TUE_8_DEC - 1), /From Mon 7 Dec, an identity with signing rules chooses that wallet\.$/);
  assert.doesNotMatch(seat(sat, TUE_8_DEC), /Sun 6 Dec|Mon 7 Dec/);
});

test("once the scheduled day has come, the sentence says since then, not from", () => {
  const wed = Date.UTC(2026, 11, 9, 10);
  const t = seat(wed, TUE_8_DEC);
  assert.match(t, /Since Tue 8 Dec, an identity with signing rules chooses that wallet\.$/);
  assert.doesNotMatch(t, /From Tue 8 Dec/);
  // on the day itself
  assert.match(seat(Date.UTC(2026, 11, 8, 0, 30), TUE_8_DEC), /Since Tue 8 Dec/);
});
