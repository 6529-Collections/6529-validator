// A wallet joining an identity (identity.js addWalletForm, where this
// validator's wallet joins one): the identities it joins, as GET
// /api/v1/chain/id/policy/{p} answers for them (chain-api
// api_mode/policy.rs account_rules, policy_json, rule_json, tree and
// body_json). One whose signing rules let either of its two wallets
// approve a new wallet by itself, one whose rules need both, and one with
// no signing rules, which the route answers 200 with `policy` null (its 404
// is for an id no identity has). Every identity, wallet and key here is
// made up.
//
// `routes`: each read's URL and the JSON the node answers.

const ID = "/api/v1/chain/id";
const H = "?at=head";

// made-up identities
export const ONE = "0x" + "c3".repeat(32); // either wallet approves a new one
export const BOTH = "0x" + "c4".repeat(32); // both wallets approve
export const NONE = "0x" + "c5".repeat(32); // no signing rules
// made-up wallets of each
export const A = "0x3c9e0000000000000000000000000000000071d4";
export const B = "0x5eed00000000000000000000000000000000a1b2";
export const NOW_MS = "1797000000000";

const word = (a) => "0x" + "0".repeat(24) + a.slice(2);
const member = (i) => ({ op: "member", member: i });
// a rule's nodes as POLICY_SET's body holds them: the two members, then
// ALL (2) or ANY (3) over them; class 1 money, 2 policy
const nodes = (cls, op) => [
  { class: cls, op: 1, inputs: [], arg: "0x00" },
  { class: cls, op: 1, inputs: [], arg: "0x01" },
  { class: cls, op, inputs: [0, 1], arg: "0x" },
];
// a two-wallet identity's rules: money needs both; changing wallets needs
// both (`both`) or either (else)
function policy(both) {
  const all = { op: "all", of: [member(0), member(1)] };
  const any = { op: "any", of: [member(0), member(1)] };
  return {
    version: 1,
    members: [A, B].map((address, index) => ({ index, address, bound: true })),
    rules: [
      { class: "money", tree: all, direct: true, fewest: 2, most: 2, alone: [] },
      both ? { class: "policy", tree: all, direct: true, fewest: 2, most: 2, alone: [] }
        : { class: "policy", tree: any, direct: true, fewest: 1, most: 1, alone: [0, 1] },
    ],
    recovery: false,
    body: { version: 1, members: [A, B].map((a) => ({ kind: 1, id: word(a) })), nodes: [...nodes(1, 2), ...nodes(2, both ? 2 : 3)] },
  };
}
// { read, data }, as chain-api api_mode/routes.rs:193 answers a route
const answer = (p, pol) => ({
  read: { at: "head" },
  data: {
    account: p, kind: "identity", status: "active", policy: pol, pending: null, seq: pol ? "2" : null, nowMs: NOW_MS,
    ...(pol ? { cameDue: false } : {}),
    wallets: [A, B].map((address) => ({ address, proven: true })),
  },
});

// The identity control rule's view of an identity (GET
// identities/{p}/control, chain-api api_mode/reads.rs:998-1062): with no
// signing rules in force it decides a join. Both wallets here are
// long-standing, so one signature isn't more than half of them and a
// join from this form waits memberChangeDelayMs, 3 days here.
export const control = (p, o = {}) => ({
  read: { at: "head" },
  data: {
    principalId: p, controlRule: true, decides: true, policyInForce: false, tdhDay: 20797,
    wallets: [A, B].map((wallet) => ({ wallet, standing: "senior" })), seniors: 2, atOnceSigners: 2,
    memberChangeDelayMs: 3 * 86400000, pending: [], lapsed: [], ...o,
  },
});

export const routes = {
  [`${ID}/policy/${ONE}${H}`]: answer(ONE, policy(false)),
  [`${ID}/policy/${BOTH}${H}`]: answer(BOTH, policy(true)),
  [`${ID}/policy/${NONE}${H}`]: answer(NONE, null),
  [`${ID}/identities/${NONE}/control${H}`]: control(NONE),
};
