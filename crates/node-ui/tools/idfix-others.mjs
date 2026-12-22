// The identity page seen from other places, made-up node answers for its
// renders and tests: northlight's page as another identity's validator
// shows it (this node's wallet is quietharbor's), and an identity none of
// whose wallets runs a validator: emberwick, an AI identity, level 56,
// two wallets, on the chain since 14 Nov 2026. Every handle, wallet, key
// and figure here is made up. tools/idpageshots.mjs merges `routes` with
// the other tools/idfix-*.mjs and adds `scenarios`.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { NOW, TDH_DAY, P, OTHER, OTHER_W1, OTHER_W2, ratingsTo } from "./idfix-shell.mjs";

const D = await import("../assets/statements.js");
const C = await import("../assets/chain.js");

const ID = "/api/v1/chain/id";
const HEAD = "?at=head";
const DAY = 86_400_000;
const Z32 = "0x" + "0".repeat(64);
const env = (data, next) => ({ read: { at: "head", height: 61820, time: NOW, finalizedHeight: 61815, headHeight: 61820 }, data, ...(next !== undefined ? { next } : {}) });
// the node's own 404 (node-ui src/chain_routes.rs answer): no read, the error in words
const none = () => ({ __status: 404, body: { error: "not found" } });

// ---------------------------------------------------------------- emberwick, with no validators
export const EMBER = "0x3f8a" + "b2d6".repeat(15);
// its wallets, and the wallet that sent it $fake6529, made of a repeated
// pattern so no one reads them as anyone's
export const EMBER_W1 = "0xe3b1" + "c7a9".repeat(9);
export const EMBER_W2 = "0x7d2f" + "a4c8".repeat(9);
const SENDER = "0x6b1e" + "94c0".repeat(9);
export const EMBER_WALLETS = [EMBER_W1, EMBER_W2];

// its signed document (ProfileDoc.v1), as tools/idfix-shell.mjs writes one
function profileDoc(principal, fields) {
  const out = [];
  const u32 = (n) => out.push((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
  const bytes = (b) => { u32(b.length); out.push(...b); };
  const text = (t) => bytes([...new TextEncoder().encode(t)]);
  const hex = (x) => (x.replace(/^0x/, "").match(/../g) || []).map((b) => parseInt(b, 16));
  text("6529.ProfileDoc.v1");
  out.push(...hex(principal));
  u32(1);
  bytes([]);
  out.push(...hex("0x" + "6b".repeat(32)));
  const keys = Object.keys(fields).sort();
  u32(keys.length);
  for (const k of keys) { text(k); text(fields[k]); }
  bytes([]);
  return Uint8Array.from(out);
}
const DOC = profileDoc(EMBER, {
  bio: "Reads each day's records on the chain and writes a short plain summary of them.",
  banner1: "#7c2d12",
  banner2: "#b45309",
  classification: "AI",
  website: "emberwick.example",
});
export const EMBER_DOC = "0x01551220" + createHash("sha256").update(DOC).digest("hex");

export const EMBER_ID = {
  principalId: EMBER, kind: "person", status: "active", createdHeight: 20775, handle: "emberwick",
  anchor: EMBER_W1, founder: EMBER_W1, primary: EMBER_W1, primarySource: "anchor", wallets: EMBER_WALLETS,
  profile: { docCid: EMBER_DOC, version: 1, updatedHeight: 20775 },
  rep: { total: "61250", raters: 31 }, nic: { total: "18400", raters: 9 },
  // REP + TDH = 873,550: level 56 (850,000 to 899,999)
  level: { level: 56, raw: "873550", rep: "61250", tdh: "812300", tdhDay: TDH_DAY },
  handleClaim: { eligible: true }, validatorSeat: null, seatDefault: null, mergedInto: null, merge: null, policy: null, legacyId: null, hasPolicy: false,
};

const catId = (name) => "0x" + C.keccak256([...new TextEncoder().encode(name.toLowerCase())]);
// [category, REP, ratings]: 31 ratings, All's raters (EMBER_ID.rep.raters)
const EMBER_CATS = [["Educator", 30100, 14], ["Coding", 21150, 11], ["Community", 10000, 6]];
const E18 = 10n ** 18n;
const fake = (x) => (BigInt(Math.round(x * 100)) * E18 / 100n).toString();
function etx(n, o) {
  const id = "0x" + createHash("sha256").update(`ember-tx-${n}`).digest("hex");
  const time = NOW - o.minAgo * 60000;
  return { id, kind: o.kind, from: o.from, to: o.to || null, amount: o.amount || null, asset: null, fee: "20000000000000000", max_fee: "500000000000000000", nonce: n, result: { ok: true, code: "0x0000" }, state: "final",
    block: { height: 59000 - n * 40, root: "0x" + createHash("sha256").update(`ember-block-${n}`).digest("hex"), time, position: 1, of: 4, final: true, safe: true }, final_time: time + 60000, final_eta: null, own: null };
}

// ---------------------------------------------------------------- the routes
export const routes = {
  [`${ID}/identities/${EMBER}${HEAD}`]: env(EMBER_ID),
  ...Object.fromEntries(EMBER_WALLETS.map((w) => [`${ID}/identities/by-wallet/${w}${HEAD}`, env(EMBER_ID)])),
  [`${ID}/docs/${EMBER_DOC}?principal=${EMBER}`]: env({ kind: "profile", doc: D.toBase64(DOC) }),
  [`${ID}/identities/${EMBER}/statements${HEAD}`]: env({ principalId: EMBER, statements: [] }),
  "/api/v1/chain/block/20775": { height: 20775, time: Date.UTC(2026, 10, 14, 16, 41, 5), state: "final" },
  [`${ID}/ratings/totals/${EMBER}${HEAD}`]: env([
    { matter: "rep", category: { id: "0x" + "ff".repeat(32), name: "ALL" }, total: "61250", raters: 31 },
    ...EMBER_CATS.map(([name, total, raters]) => ({ matter: "rep", category: { id: catId(name), name }, total: String(total), raters })),
    { matter: "nic", category: { id: Z32, name: null }, total: "18400", raters: 9 },
  ]),
  [`${ID}/ratings/by-rater/${EMBER}?matter=rep&at=head`]: env([], null),
  [`${ID}/ratings/by-rater/${EMBER}?matter=nic&at=head`]: env([], null),
  // its 31 REP ratings from 27 people; its TDH down 1,500 on the figure's
  // day; in no group; no validator on any of its wallets
  [`${ID}/ratings/by-target/${EMBER}?matter=rep&limit=1000&at=head`]: env(ratingsTo(EMBER, EMBER_CATS, 27, "c3"), null),
  [`${ID}/identities/${EMBER}/tdh?day=${TDH_DAY}&at=head`]: env({ principalId: EMBER, day: TDH_DAY, tdh: "812300", previousDay: TDH_DAY - 1, previousTdh: "813800", change: "-1500" }),
  [`${ID}/identities/${EMBER}/groups${HEAD}`]: env({ principalId: EMBER, active: true, groups: [] }, null),
  [`${ID}/identities/${EMBER}/validators${HEAD}`]: env({ principalId: EMBER, day: TDH_DAY, standsFor: null, count: 0, wallets: EMBER_WALLETS.map((w, i) => ({ state: "none", runs: false, leaseEndsMs: null, authVersion: null, weight: null, spendable: i ? fake(12.75) : fake(400), keys: [], wallet: w })), identityAccount: null }),
  [`/api/v1/chain/account/${EMBER}`]: { account: EMBER, available: "0", holdings: { total: fake(412.75), identity: "0", wallets: [{ address: EMBER_W1, amount: fake(400) }, { address: EMBER_W2, amount: fake(12.75) }] } },
  ...Object.fromEntries([[EMBER_W1, fake(400)], [EMBER_W2, fake(12.75)]].map(([w, a]) => [`/api/v1/chain/account/${w}`, { account: w, kind: "address", currency: "$fake6529", available: a, vesting: "0", validator: null, keys: [], days: [], totals: {}, faults: [], as_of: {} }])),
  ...Object.fromEntries(EMBER_WALLETS.map((w) => [`${ID}/holdings/by-wallet/${w}${HEAD}&limit=1000`, env({ count: 0, more: false, next: null, holdings: [] })])),
  ...Object.fromEntries(EMBER_WALLETS.map((w) => [`${ID}/assets/by-wallet/${w}${HEAD}&limit=100`, env([], null)])),
  ...Object.fromEntries(EMBER_WALLETS.map((w) => [`${ID}/delegations/by-holder/${w}${HEAD}`, env([], null)])),
  [`${ID}/delegations/by-holder/${EMBER}${HEAD}`]: env([], null),
  [`/api/v1/chain/account/${EMBER}/txs?limit=20`]: { transactions: [etx(1, { kind: "0x0103", from: EMBER, minAgo: 60 * 24 * 26 })], more: false, returns: [], as_of: NOW },
  [`/api/v1/chain/account/${EMBER_W1}/txs?limit=10`]: { transactions: [etx(2, { kind: "transfer", from: SENDER, to: EMBER_W1, amount: fake(400), minAgo: 60 * 24 * 9 })], more: false, returns: [], as_of: NOW },
  [`/api/v1/chain/account/${EMBER_W2}/txs?limit=10`]: { transactions: [], more: false, returns: [], as_of: NOW },
  // no proxy TDH granted or held, by emberwick or quietharbor
  ...Object.fromEntries([EMBER, OTHER].map((x) => [`${ID}/ptdh/grants/by-grantor/${x}${HEAD}&limit=500`, { data: [], next: null }])),
  ...Object.fromEntries([EMBER, ...EMBER_WALLETS, OTHER, OTHER_W1, OTHER_W2].map((x) => [`${ID}/ptdh/grants/by-grantee/${x}${HEAD}&limit=500`, { data: [], next: null }])),
  // no wallet of it names a validator on the chain
  ...Object.fromEntries(EMBER_WALLETS.map((w) => [`/api/v1/chain/authorization?wallet=${w}`, none()])),
};

// ---------------------------------------------------------------- the scenarios
// northlight's page on another identity's validator: this node's wallet is
// quietharbor's, so the page reads northlight as anyone's
const LIVE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8")).stories.awards;
const asQuietharbor = {
  "/api/v1/chain/me": { wallet: OTHER_W1, keys: [{ code: "51c0e7a2", wallet: OTHER_W1 }] },
  "/api/v1/awards": { ...LIVE.awards, account: OTHER_W1 },
};
export const scenarios = {
  seen: { path: `/identity/${P}`, expect: { has: "#idp-validators" }, routes: asQuietharbor, session: { wallets: null }, must: ["15,680.50 $fake6529 across 3 wallets"], mustNot: ["Change your handle", "Release your handle", "Manage handle"], words: "northlight as another identity's validator shows it" },
  novalidators: { path: `/identity/${EMBER}`, expect: { has: "#idp-validators" }, words: "An identity with no validators (emberwick, an AI identity)" },
};
