// 0.31.7: with two or more identities on this computer, yours on the day
// ring says which identity it is. The ring's label is the identity's name
// (or its short address when no name was typed), and with a typed name
// the line under it starts with the short address. That holds on the ring
// of identities and on the 6529 chain's ring with its slices. With one
// identity it reads "Your identity", as 0.31.5's ring does. Every figure
// is made up.
//
//   node --test crates/node-ui/tools/ringname317.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";
import { DAY, ACCOUNT, outcome, rec, grant, status, state, root } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const L = await import("../assets/lib.js");

const T = 20792;
const ROOT = root(T);
const DAYROOT = "0x" + "0d".repeat(32);
const SAM = "0x5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e12";
const M = 1000000;
const O = { This: "This computer", this: "this computer", device: "PC" };
const authorized = { grants: [grant({ from: V.MAINNET_FIRST_DAY, state: "EFFECTIVE" })] };

// This computer's certificate of its own result: five others and yours
// (8M) signed it, two didn't; its weights fit the ring of identities.
function certificate() {
  const seen = [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], ys = 8 * M, unsigned = [30 * M, 10 * M];
  const sw = seen.reduce((a, b) => a + b, 0) + ys, w = sw + 40 * M;
  return {
    cycle_day: T, cycle_root: ROOT, level: "STRONG", signed_weight: sw, w, weight_own_node: 0, weight_verified: sw, raw_signed_tdh: sw, raw_registered_tdh: w, network_tdh: 3 * w,
    signing_accounts: 6, roster_count: 8, roster_root: root(T + 1), weight_basis: root(T - 1), flags: ["FINAL"], excluded_accounts: 0, verified_here: true,
    ours: true, key_count: 8, signed_keys: 6, roster_accounts: 8, signer_weights: seen, unsigned_weights: unsigned, own_weight: ys, own_signed: ys, reported_by: 0, strong_unix: null,
  };
}

// The chain agreed this computer's result, 80.3M of about 100M, and took
// its attestation.
const chainDays = () => ({
  active: true, catching_up: false, agree_from_day: T - 10, agree_from_date: "x", next_day: T + 1,
  days: [{
    day: T, date: "2026-12-05", own: { state: "computed", root: DAYROOT }, attest: { state: "included", round: T, block: 52001, keys: 1 },
    tally: { round: T, root: DAYROOT, weight: String(80.3 * M), needed: String(Math.floor((2 * 100 * M) / 3) + 1), by_class: [], passed: true },
    applied: { height: 52010, slot: 1, time: (T * DAY + 9000) * 1000 }, final: false,
    disagreeing: "0", abstaining: "0", withholding: [], withholding_weight: "0",
  }],
});

// The day as the page shows it for one identity of this computer's: `fam`,
// the family lens's identity (family.js lens), or none with one here;
// `chain`, with the 6529 chain's tally of the day (its ring with slices).
function scene(fam, chain) {
  const key = outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 960 });
  const r = rec(T, "CERTIFIED", { computed: true, keys: [key], cert: certificate() });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [], accounts: [] };
  S.chainDays = chain ? chainDays() : null;
  if (fam) S.family = fam;
  return V.dayMeterModel(S, O, T, { tdh: true });
}

const named = { address: SAM, name: "Sam", named: true };
const unnamed = { address: SAM, name: L.short(SAM), named: false };

test("the ring of identities: a named identity by its name, its address leading the line under it; an unnamed one by its address", () => {
  const n = scene(named, false);
  assert.equal(n.mode, "accounts");
  assert.equal(n.you.label, "Sam");
  assert.equal(n.you.sub, `${L.short(SAM)} · 8.0M TDH · signed`);
  const u = scene(unnamed, false);
  assert.equal(u.you.label, L.short(SAM));
  assert.equal(u.you.sub, "8.0M TDH · signed");
});

test("the 6529 chain's ring with its slices: the same label and line", () => {
  const n = scene(named, true);
  assert.ok(n.chain && n.slices && n.slices.you > 0, "the chain's ring, yours a slice");
  assert.equal(n.you.label, "Sam");
  assert.equal(n.you.sub, `${L.short(SAM)} · 8.0M TDH · signed`);
  const u = scene(unnamed, true);
  assert.equal(u.you.label, L.short(SAM));
  assert.equal(u.you.sub, "8.0M TDH · signed");
});

test("one identity here: \"Your identity\", on both rings, as 0.31.5's", () => {
  for (const chain of [false, true]) {
    const m = scene(null, chain);
    assert.equal(m.you.label, "Your identity", `chain ${chain}`);
    assert.equal(m.you.sub, "8.0M TDH · signed", `chain ${chain}`);
  }
});
