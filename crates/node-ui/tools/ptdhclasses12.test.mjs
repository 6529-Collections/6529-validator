// Rule version 12's classes for proxy TDH (P65's row): for an identity with
// signing rules, giving proxy TDH and moving when proxy TDH ends are money, and
// ending a proxy, from either side, and rating with proxy TDH stay one wallet's; for
// a wallet with its own rules (1.29), giving proxy TDH and a new end date are
// POLICY, ending a proxy is a revoke (any one member that isn't a recovery
// contact) and rating EVERYDAY. Below 12 nothing changes.
//
//   node --test crates/node-ui/tools/ptdhclasses12.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const R = await import("../assets/rules.js");
const WR = await import("../assets/wallet-rules.js");

const P = "0x" + "a1c4".repeat(16);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0x3c9e0000000000000000000000000000000071d4";
const OPS = { ops: ["POLICY_SET", "PTDH_GRANT", "PTDH_REVOKE", "PTDH_END_SET", "PTDH_RATE"].map((name) => ({ name })) };
const policy = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), recovery: false,
  rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) };
const state = (rv) => ({ chain: { rule_version: rv }, idv: { ops: OPS, mine: { principalId: P } }, rv: { id: { policy }, idFor: P } });
const spec = (op, body = {}) => ({ op, principal: P, signer: A1, body });

test("for an identity with rules, from rule version 12 giving proxy TDH and a proxy's new end date need its money rule; the other two stay one wallet's", () => {
  for (const op of ["PTDH_GRANT", "PTDH_END_SET"]) {
    assert.equal(R.ruledClass(spec(op), null, 11), null, `${op} before 12`);
    assert.equal(R.ruledClass(spec(op), null, 12), "money", `${op} from 12`);
    assert.equal(R.ruledClass(spec(op), null, 13), "money", `${op} after 12`);
  }
  for (const op of ["PTDH_REVOKE", "PTDH_RATE"]) {
    assert.equal(R.ruledClass(spec(op), null, 11), null);
    assert.equal(R.ruledClass(spec(op), null, 12), null, `${op} stays one wallet's`);
  }
  // a wallet's own change (no identity): never the identity's rules
  assert.equal(R.ruledClass({ op: "PTDH_GRANT", principal: null, signer: A1, body: {} }, null, 12), null);
  // the page reads the rule version where it reads it for every row
  const u12 = R.underRules(state(12), spec("PTDH_GRANT"));
  assert.equal(u12.op, "PTDH_GRANT");
  assert.deepEqual(u12.cosigners, [B1], "room for one more member of 2 of 3");
  assert.equal(R.underRules(state(11), spec("PTDH_GRANT")), null);
  assert.equal(R.underRules(state(12), spec("PTDH_REVOKE")), null);
  assert.ok(R.underRules(state(12), spec("PTDH_END_SET")));
  // unchanged rows
  assert.equal(R.ruledClass({ op: "BALANCE_TRANSFER", principal: P, signer: A1, body: {} }, null, 12), "money");
  assert.equal(R.ruledClass({ op: "DELEGATION_SET", principal: P, signer: A1, body: { useCase: 4 } }, null, 12), null);
});

test("for a wallet with its own rules, giving proxy TDH and a new end date are POLICY; from 12 ending a proxy is a revoke and rating EVERYDAY", () => {
  for (const rv of [9, 11]) {
    for (const op of ["PTDH_GRANT", "PTDH_REVOKE", "PTDH_END_SET", "PTDH_RATE"]) assert.equal(WR.ptdhWalletClass(op, rv), WR.POLICY, `${op} at ${rv}`);
  }
  assert.equal(WR.ptdhWalletClass("PTDH_GRANT", 12), WR.POLICY);
  assert.equal(WR.ptdhWalletClass("PTDH_END_SET", 12), WR.POLICY);
  assert.equal(WR.ptdhWalletClass("PTDH_REVOKE", 12), WR.REVOKE);
  assert.equal(WR.ptdhWalletClass("PTDH_RATE", 12), WR.EVERYDAY);
  assert.equal(WR.ptdhWalletClass("PTDH_RATE", 13), WR.EVERYDAY);
  assert.equal(WR.ptdhWalletClass("BALANCE_TRANSFER", 12), null, "only proxy TDH's four");
});

test("rule version 12, proxy TDH under the identity's rules: every wallet the money rule names signs first, its co-signers after; one it doesn't name is stopped before Sign, told which can", () => {
  // how many sign, this wallet among them
  const t = (op, of, k) => ({ op, ...(k ? { k } : {}), of: of.map((member) => ({ op: "member", member })) });
  assert.equal(R.signersWith(R.thresholdTree(2, 3), 0), 2);
  assert.equal(R.signersWith(R.thresholdTree(3, 5), 4), 3);
  assert.equal(R.signersWith(R.thresholdTree(1, 3), 2), 1);
  assert.equal(R.signersWith({ op: "member", member: 0 }, 0), 1);
  assert.equal(R.signersWith({ op: "member", member: 0 }, 1), Infinity, "not in the rule: its signature never counts");
  const either = { op: "any", of: [{ op: "member", member: 0 }, t("all", [1, 2, 3])] };
  assert.equal(R.signersWith(either, 0), 1);
  assert.equal(R.signersWith(either, 2), 3);
  // a member in two branches counts once: all of (A or B), (A or C) and D
  const twice = t("all", []);
  twice.of = [t("any", [0, 1]), t("any", [0, 2]), { op: "member", member: 3 }];
  assert.equal(R.signersWith(twice, 3), 2, "A and D");
  assert.equal(R.signersWith(twice, 0), 2);
  assert.equal(R.signersWith(twice, 1), 3, "B, C and D");
  // 2 of 3, no one alone: a request for the co-signer, giving and a new end date alike
  assert.equal(R.lentTdhStop(state(12), "PTDH_GRANT", A1), null);
  assert.equal(R.lentTdhStop(state(12), "PTDH_END_SET", A1), null);
  assert.deepEqual(R.underRules(state(12), spec("PTDH_END_SET")).cosigners, [B1]);
  assert.equal(R.lentTdhStop(state(11), "PTDH_GRANT", A1), null, "before 12");
  assert.equal(R.lentTdhStop(state(12), "PTDH_REVOKE", A1), null, "one wallet's");
  assert.equal(R.lentTdhStop({ ...state(12), rv: {} }, "PTDH_GRANT", A1), undefined, "while the rules are read");
  // A1 alone, or B1, C1 and D1 together; E1 in no money rule
  const D1 = "0x2e7d000000000000000000000000000000004c19", E1 = "0x9b0e000000000000000000000000000000002f37";
  const mixed = { version: 1, members: [A1, B1, C1, D1, E1].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: [{ class: "money", tree: either, direct: true, fewest: 1, most: 3, alone: [0] }, { class: "policy", tree: t("atLeast", [0, 1, 2, 3, 4], 3), direct: true, fewest: 3, most: 3, alone: [] }] };
  const S = { ...state(12), rv: { id: { policy: mixed }, idFor: P } };
  // a wallet that meets them alone goes through the same request, which
  // the node sends at once (rules.js signFirst); one that needs two more
  // is a request for them
  assert.equal(R.lentTdhStop(S, "PTDH_GRANT", A1), null);
  assert.ok(R.underRules(S, spec("PTDH_GRANT")), "one path for every member");
  assert.ok(R.underRules(S, spec("BALANCE_TRANSFER")));
  assert.equal(R.lentTdhStop(S, "PTDH_GRANT", B1), null);
  assert.equal(R.underRules(S, { ...spec("PTDH_GRANT"), signer: B1 }).cosigners.length, 2);
  assert.equal(R.lentTdhStop(S, "PTDH_GRANT", E1), "Your identity's rules don't let this wallet grant proxy TDH. Grant proxy TDH from 0x7a3f…c91e, which meets them on its own.");
  // no wallet meets them alone: the wallets the money rule names, never "an update"
  const nobody = { ...state(12), rv: { id: { policy: { ...mixed, rules: [{ ...mixed.rules[0], alone: [] }, mixed.rules[1]] } }, idFor: P } };
  assert.equal(R.lentTdhStop(nobody, "PTDH_GRANT", E1), "Your identity's rules don't let this wallet grant proxy TDH. Grant proxy TDH from a wallet they name for it: 0x7a3f…c91e, 0x5eed…a1b2, 0x3c9e…71d4 or 0x2e7d…4c19.");
  assert.equal(R.lentTdhStop(nobody, "PTDH_END_SET", E1), "Your identity's rules don't let this wallet change when a proxy ends. Change it from a wallet they name for it: 0x7a3f…c91e, 0x5eed…a1b2, 0x3c9e…71d4 or 0x2e7d…4c19.");
  // the node's list of who meets a rule alone is what counts; without one, the tree
  assert.equal(R.meetsAlone({ ...mixed, rules: [{ ...mixed.rules[0], alone: undefined }] }, "money", A1), true);
  assert.equal(R.meetsAlone({ ...mixed, members: mixed.members.map((m) => ({ ...m, bound: m.index !== 0 })) }, "money", A1), false, "no longer bound");
  // no money rule at all
  const none = { ...mixed, rules: [mixed.rules[1]] };
  assert.equal(R.lentTdhStop({ ...state(12), rv: { id: { policy: none }, idFor: P } }, "PTDH_GRANT", A1), "Your identity's rules have no rule for granting proxy TDH, so no wallet can sign it.");
  assert.equal(R.lentTdhStop({ ...state(12), rv: { id: { policy: none }, idFor: P } }, "PTDH_END_SET", A1), "Your identity's rules have no rule for when a proxy ends, so no wallet can sign it.");
  // a money rule that names only a wallet no longer in the identity
  const gone = { ...mixed, members: mixed.members.map((m) => ({ ...m, bound: m.index !== 3 })), rules: [{ ...mixed.rules[0], tree: { op: "member", member: 3 }, alone: [3] }, mixed.rules[1]] };
  assert.equal(R.lentTdhStop({ ...state(12), rv: { id: { policy: gone }, idFor: P } }, "PTDH_GRANT", A1), "Your identity's rules don't let this wallet grant proxy TDH. No wallet of your identity can grant proxy TDH under these rules.");
  assert.equal(R.lentTdhStop({ ...state(12), rv: { id: { policy: gone }, idFor: P } }, "PTDH_END_SET", A1), "Your identity's rules don't let this wallet change when a proxy ends. No wallet of your identity can change it under these rules.");
});
