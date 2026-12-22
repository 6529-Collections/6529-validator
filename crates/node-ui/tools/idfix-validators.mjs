// Made-up node answers for the identity page's Validators (idvalidators.js),
// shaped like a large identity's: northlight's two validators, this
// computer since the network's first day and a second one since Thu 12
// Nov, and the day's roster with quietharbor and a few other identities;
// and both identities' validators as the chain holds them.
// Every address, key and figure is made up. The page's render script merges
// `routes` with the other sections' answers.

import { DAY, KEY_ID, PUB, rec, cert, outcome, status } from "./fixtures.mjs";

export const NOW = Date.UTC(2026, 11, 11, 13, 0, 0);
export const T = Math.floor(NOW / 1000 / DAY);        // Fri 11 Dec
export const D1 = 20758;                               // Sun 1 Nov, the network's first day
export const PRIMARY = "0x5eed4c1f8e2b7a9d3c6e0f1a2b3c4d5e6f70a1b2";
export const VALIDATOR = "0xa1c47b3e9d2f0c8a6b5e4d3c2b1a0f9e8d7c9f02";
export const THIRD = "0x3c9e2d8f1a7b6c5d4e3f2a1b0c9d8e7f6a5b71d4";
export const OTHER_W1 = "0x9d41e6a2b8c3f7d5e9a1b4c6d8e2f3a5b7c9e0d3";
export const OTHER_W2 = "0x47c0b9e8d7f6a5b4c3d2e1f0a9b8c7d6e5f4a3c8";
// The identity's second validator, on another computer.
export const KEY2_ID = "0x" + "2c".repeat(32);
export const KEY2_PUB = "0x" + "8e".repeat(44) + "c7d2e9a4";
export const STARTED2 = 20769;                         // Thu 12 Nov
export const OWN_MISSED = [20762];
export const KEY2_MISSED = [20780];
export const TDH = 91204330;

const span = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);
const plain = (x) => JSON.parse(JSON.stringify(x));

// This computer's record of each day: signed, but OWN_MISSED; today's
// signing time still open at 13:00 UTC, its own signature in.
const dayRec = (d) => {
  const final = d < T;
  if (OWN_MISSED.includes(d)) return rec(d, "CERTIFIED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(d, { final, sw: 86 }) });
  return rec(d, final ? "CERTIFIED" : "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: d * DAY + 900 })], cert: cert(d, { final, sw: final ? 86 : 61 }) });
};
export const CYCLES = span(Math.max(D1, T - 40), T).map(dayRec).reverse();

const st = plain(status({ today: T, grantedFor: VALIDATOR, lastSigned: T, now: Math.floor(NOW / 1000), cycles: CYCLES.slice(0, 8) }));
st.network.chain_id = "6529-validator-2";
st.keys[0] = { ...st.keys[0], standing: "AUTHORIZED", counts_from_day: D1, listed_since_day: D1, listed_since_settled: true, first_signed_day: D1, share: 5000 };
st.record = { certificates: CYCLES.filter((r) => r.day < T && !OWN_MISSED.includes(r.day)).length, signed_not_final: [T], first_day: D1, network_first_day: true };
export const STATUS = st;

export const KEYS = {
  keys: st.keys,
  grants: [{ account: VALIDATOR, auth_version: 3, grant_hash: "0x" + "ab".repeat(32), ref_block_number: 26315346, keys: [[KEY_ID, 5000], [KEY2_ID, 5000]], state: "EFFECTIVE", effective_from_day: STARTED2, effective_from_settled: true, seen_by: 4, received_unix: STARTED2 * DAY - 7200 }],
  account_keys: [{ key_id: KEY2_ID, pubkey: KEY2_PUB, standing: "AUTHORIZED", counts_from_day: STARTED2, listed_since_day: STARTED2, listed_since_settled: true, days_from: D1, days_to: T,
    // through today, as this computer's own days are counted, so both lines count alike
    signed_days: span(STARTED2, T).filter((d) => !KEY2_MISSED.includes(d)), place: { cycle_day: T, infrastructure: "Office", continent: "Europe", country: null } }],
};

export const NETWORK = { cycle_day: T, first_day: D1, first_day_exact: true, accounts: 162, keys: 241, w: 632900000, parties: 162, cap_inactive: false, recent: [], continents: [], next_keys: 241, next_accounts: 162 };

// The day's roster: the identities whose authorizations list keys, with
// what each signed. northlight's account is its validator wallet's.
const ROSTER = [
  { wallet: "0x6529d1e4" + "0".repeat(28) + "b07e", tdh: 126500000, limit: "EXEMPT", keys: 3 },
  { wallet: VALIDATOR, tdh: TDH, keys: 2, mine: true },
  { wallet: "0x71f3a2c9" + "0".repeat(28) + "44a0", tdh: 58300000, keys: 1 },
  { wallet: OTHER_W1, tdh: 1211820, keys: 2, other: true },
  { wallet: "0x0c5b88d1" + "0".repeat(28) + "e913", tdh: 355684180, keys: 18 },
];
const detail = (d) => {
  const r = dayRec(d);
  const open = d >= T;
  const accounts = ROSTER.map((a) => {
    let n = a.keys;
    if (a.mine) n = (OWN_MISSED.includes(d) ? 0 : 1) + (d >= STARTED2 && !KEY2_MISSED.includes(d) && !open ? 1 : 0);
    // quietharbor missed Wed 2 Dec; one of its two keys signed Thu 3 Dec
    if (a.other) n = d === T - 3 ? 0 : d === T - 2 ? 1 : open ? 0 : 2;
    if (!a.mine && !a.other && open) n = Math.floor(a.keys / 2);
    const keys = a.mine ? (d >= STARTED2 ? 2 : 1) : a.keys;
    const w = Math.round(a.tdh * (n / keys));
    return { wallet: a.wallet, tdh: a.tdh, weight: a.tdh, limit: a.limit || "NONE", own: !!a.mine, keys, signed: n ? [{ root: r.cycle_root, keys: n, weight: w, first_unix: d * DAY + 1200 }] : [] };
  });
  return { record: r, accounts };
};

export const DAYS = Object.fromEntries(span(T - 6, T).map((d) => [d, detail(d)]));

// The chain two days before rule version 12, which starts Mon 7 Dec as the
// release schedule has it.
export const CHAIN = { state: "live", reason: null, rule_version: 11, seat_default: true, network_id: "0x" + "65".repeat(32), pending: [{ rule_version: 12, day: T + 2, date: "Mon 7 Dec", slot: 0, time: (T + 2) * DAY * 1000 }] };

// The chosen wallet's validator on the chain, for the cases where the
// identity chose one (tests).
export const CHOSEN_AUTH = { wallet: VALIDATOR, state: "in_roster", auth_version: 3, keys: [{ code: "9f3a2c71", pubkey: PUB, name: null, share: 5000, status: "named", seated: true }, { code: "c7d2e9a4", pubkey: KEY2_PUB, name: null, share: 5000, status: "named", seated: true }] };

// quietharbor's validators: two keys its first wallet names (made up).
export const OTHER_AUTH = { wallet: OTHER_W1, state: "in_roster", auth_version: 2, keys: [{ code: "51c0e7a2", pubkey: "0x" + "3d".repeat(44) + "51c0e7a2", name: null, share: 6000, status: "named", seated: true }, { code: "a4e9b310", pubkey: "0x" + "71".repeat(44) + "a4e9b310", name: null, share: 4000, status: "named", seated: true }] };
// a wallet with no authorization on the chain: the node's 404
const noAuth = { __status: 404, body: { error: "not found" } };

// ---------------------------------------------------------------- GET identities/{p}/validators
// Each identity's validators as the chain's state holds them (chain-api
// api_mode/validators.rs): each wallet's row, its keys with the day the
// chain named each (namedDay), and the wallet that stands for it.
export const P = "0x6e0f" + "3a9c".repeat(15);
export const OTHER = "0x2b7d" + "c4e1".repeat(15);
// quietharbor's keys, named the day it came to the chain (Mon 9 Nov)
export const OTHER_NAMED = 20766;
const MS = DAY * 1000;
const env = (data) => ({ read: { at: "head", height: 61820, time: NOW, finalizedHeight: 61815, headHeight: 61820 }, data });
const word = (w) => "0x" + "0".repeat(24) + w.slice(2);
const noneRow = (w, spendable) => ({ state: "none", runs: false, leaseEndsMs: null, authVersion: null, weight: null, spendable, keys: [], wallet: w });
const named = (keyId, code, share, namedDay, lastAmount) => ({ keyId, code, share, status: "named", namedDay, awards: { lastDay: T - 1, settledDay: T - 1, lastAmount, vesting: "0" } });
export const VALS = {
  principalId: P, day: T - 1, standsFor: { wallet: VALIDATOR, account: word(VALIDATOR), how: "chain" }, count: 2,
  wallets: [
    noneRow(PRIMARY, "12480500000000000000000"),
    { state: "candidate", runs: true, leaseEndsMs: NOW + 2 * MS, authVersion: 3, weight: String(TDH), spendable: "3200000000000000000000", keys: [named(KEY_ID, "9f3a2c71", 5000, D1, "1250000000000000000"), named(KEY2_ID, "c7d2e9a4", 5000, STARTED2, "1250000000000000000")], wallet: VALIDATOR },
    noneRow(THIRD, "0"),
  ],
  identityAccount: null,
};
export const OTHER_VALS = {
  principalId: OTHER, day: T - 1, standsFor: { wallet: OTHER_W1, account: word(OTHER_W1), how: "chain" }, count: 2,
  wallets: [
    { state: "candidate", runs: true, leaseEndsMs: NOW + 2 * MS, authVersion: 2, weight: "1211820", spendable: "840250000000000000000", keys: [named("0x" + "3e".repeat(32), "51c0e7a2", 6000, OTHER_NAMED, "40000000000000000"), named("0x" + "72".repeat(32), "a4e9b310", 4000, OTHER_NAMED, "27000000000000000")], wallet: OTHER_W1 },
    noneRow(OTHER_W2, "120000000000000000000"),
  ],
  identityAccount: null,
};
export const VALS_ROUTES = {
  [`/api/v1/chain/id/identities/${P}/validators?at=head`]: env(VALS),
  [`/api/v1/chain/id/identities/${OTHER}/validators?at=head`]: env(OTHER_VALS),
};

export const routes = {
  "/api/v1/status": STATUS,
  "/api/v1/keys": KEYS,
  "/api/v1/network": NETWORK,
  "/api/v1/chain": CHAIN,
  [`/api/v1/cycles?from=${T - 40}&to=${T}`]: CYCLES,
  ...Object.fromEntries(Object.entries(DAYS).map(([d, v]) => [`/api/v1/cycles/${d}`, v])),
  // each wallet's authorization: northlight's validator wallet names both
  // its validators, quietharbor's first wallet its two; the rest none
  [`/api/v1/chain/authorization?wallet=${VALIDATOR}`]: CHOSEN_AUTH,
  [`/api/v1/chain/authorization?wallet=${OTHER_W1}`]: OTHER_AUTH,
  ...Object.fromEntries([PRIMARY, THIRD, OTHER_W2].map((w) => [`/api/v1/chain/authorization?wallet=${w}`, noAuth])),
  ...VALS_ROUTES,
};

// One held week with one gap, for the signing history disclosure.
export const historyOf = ({ principalId, wallets }) => ({
  [`/api/v1/chain/id/identities/${principalId}/validators/days`]: env({
    principalId, from: T - 41, to: T - 1, held: { from: T - 7, to: T - 1 }, gaps: [T - 3],
    keys: wallets.flatMap(({ wallet, keys }) => keys.map(({ code, keyId, status }) => ({
      code, keyId, status, wallet, listed: 6,
      signed: [T - 7, T - 6, T - 5, T - 2, T - 1], missed: [T - 4],
    }))),
  }),
});
