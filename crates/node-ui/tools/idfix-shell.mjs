// The identity page's first three sections, made-up answers of this
// node's routes, shaped like a large identity: level 134, REP in the
// millions from 236 raters in 497 ratings, NIC with raters, 3 wallets, on
// the chain since 1 Nov 2026, in 4 groups. Every handle, wallet and figure
// here is made up. `routes` maps each read's URL to its answer; an answer
// with `__status` is that status with `body`. tools/idpageshots.mjs merges
// this with every other tools/idfix-*.mjs.
//
// Needs a DOM first (tools/dom.mjs installDom): it builds the details'
// documents with assets/statements.js.

import { createHash } from "node:crypto";
import { VALS_ROUTES } from "./idfix-validators.mjs";

const D = await import("../assets/statements.js");
const C = await import("../assets/chain.js");

const ID = "/api/v1/chain/id";
const DAY = 86_400_000;
// Fri 11 Dec 2026, 13:00 UTC: the page's now in renders
export const NOW = Date.UTC(2026, 11, 11, 13, 0, 0);
export const TDH_DAY = Math.floor(NOW / DAY) - 1;
const Z32 = "0x" + "0".repeat(64);

// the identity's three wallets: its primary, this validator's, and one made on this computer
export const PRIMARY = "0x5eed4c1f8e2b7a9d3c6e0f1a2b3c4d5e6f70a1b2";
export const VALIDATOR = "0xa1c47b3e9d2f0c8a6b5e4d3c2b1a0f9e8d7c9f02";
export const THIRD = "0x3c9e2d8f1a7b6c5d4e3f2a1b0c9d8e7f6a5b71d4";
export const WALLETS = [PRIMARY, VALIDATOR, THIRD];
export const P = "0x6e0f" + "3a9c".repeat(15);
// another identity, seen on its own page
export const OTHER = "0x2b7d" + "c4e1".repeat(15);
// the work quietharbor holds, made by another identity
export const OTHER_WORK = "0x8f3a61c2d94e07b5a3c18e6f20d7b94c5e1a08f3d27c6b91e4a50d8c3f7e2a16";
export const OTHER_MAKER = "0x5c3b" + "e8a7".repeat(15);
export const OTHER_W1 = "0x9d41e6a2b8c3f7d5e9a1b4c6d8e2f3a5b7c9e0d3";
export const OTHER_W2 = "0x47c0b9e8d7f6a5b4c3d2e1f0a9b8c7d6e5f4a3c8";
// a shared wallet the primary is a member of, and its payment waiting
export const SHARED = "0x8a2f" + "61b9".repeat(15);
export const PROPOSAL = "0x" + "5a".repeat(32);
// the shared wallet's payment: 250.00 $fake6529 to a made-up wallet
export const PAY_TO = "0x51a7e3c09b2d" + "4f6a8e1c3b5d7f9a2c4e6b8d0f13";
const PAYMENT = { assetId: "0x" + "80".repeat(32), amount: "250000000000000000000", recipientKind: 2, recipient: "0x" + "0".repeat(24) + PAY_TO.slice(2), to: { kind: "address", address: PAY_TO }, memo: "0x" + "0".repeat(64) };

const env = (data, next) => ({ read: { at: "head", height: 61820, time: NOW, finalizedHeight: 61815, headHeight: 61820 }, data, ...(next !== undefined ? { next } : {}) });
const missing = (message) => ({ __status: 404, body: { read: { at: "head" }, error: { code: "not_found", message } } });

// ---------------------------------------------------------------- the profile document (ProfileDoc.v1)
export function profileDoc(principal, fields, version = 1) {
  const out = [];
  const u32 = (n) => out.push((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
  const bytes = (b) => { u32(b.length); out.push(...b); };
  const text = (t) => bytes([...new TextEncoder().encode(t)]);
  const hex = (x) => (x.replace(/^0x/, "").match(/../g) || []).map((b) => parseInt(b, 16));
  text("6529.ProfileDoc.v1");
  out.push(...hex(principal));
  u32(version);
  bytes([]);
  out.push(...hex("0x" + "5a".repeat(32)));
  const keys = Object.keys(fields).sort();
  u32(keys.length);
  for (const k of keys) { text(k); text(fields[k]); }
  bytes([]);
  return Uint8Array.from(out);
}
// a document the holder signed: version 2, written after the import
const DOC = profileDoc(P, {
  bio: "Collector and builder. Here for the long run: art, open networks and the people who make them.",
  banner1: "#1f3a8a",
  banner2: "#0f766e",
  classification: "PSEUDONYM",
  // signed with its scheme, so the header links it (idwho.js websiteOf)
  website: "https://northlight.example",
}, 2);
export const DOC_CID = "0x01551220" + createHash("sha256").update(DOC).digest("hex");

// ---------------------------------------------------------------- the details (statements)
function detail(slot, type, value, nonceByte, setBy = "wallet") {
  const nonce = "0x" + nonceByte.repeat(32);
  const bytes = D.docBytes(type, value);
  const contentHash = D.commitment(nonce, bytes);
  return { row: { slot, type, walletOnly: false, version: 1, contentHash, setBy }, doc: { kind: "statement", doc: D.toBase64(bytes), nonce } };
}
const ABOUT = detail(1, 0x0001, "Collecting since 2021. Mostly Memes, some generative art.", "a3");
// set by a signed-in device (a session key), which the list says
const DISCORD = detail(2, 0x0201, "northlight", "b4", "device");
// another identity's detail whose words this computer doesn't hold
const OTHER_ABOUT = detail(1, 0x0001, "Words this computer never saw.", "c5");

// ---------------------------------------------------------------- the identities
export const MINE = {
  principalId: P, kind: "person", status: "active", createdHeight: 212, handle: "northlight",
  anchor: VALIDATOR, founder: VALIDATOR, primary: PRIMARY, primarySource: "delegation", wallets: WALLETS,
  profile: { docCid: DOC_CID, version: 2, updatedHeight: 61200 },
  rep: { total: "4952507", raters: 497 }, nic: { total: "2818500", raters: 141 },
  // REP + TDH sits inside level 134 (94,857,877 to 98,652,191)
  level: { level: 134, raw: "96156837", rep: "4952507", tdh: "91204330", tdhDay: TDH_DAY },
  handleClaim: { eligible: true }, validatorSeat: null, seatDefault: null, mergedInto: null, merge: null, policy: null, legacyId: null, hasPolicy: false,
};
export const OTHER_ID = {
  principalId: OTHER, kind: "person", status: "active", createdHeight: 13025, handle: "quietharbor",
  anchor: OTHER_W1, founder: OTHER_W1, primary: OTHER_W1, primarySource: "anchor", wallets: [OTHER_W1, OTHER_W2],
  profile: null,
  // REP from 64 raters in 67 ratings: the chain counts ratings (below)
  rep: { total: "318400", raters: 67 }, nic: { total: "142000", raters: 23 },
  // REP + TDH = 1,530,220: level 61 (1,500,000 to 1,749,999)
  level: { level: 61, raw: "1530220", rep: "318400", tdh: "1211820", tdhDay: TDH_DAY },
  handleClaim: { eligible: true }, validatorSeat: null, seatDefault: null, mergedInto: null, merge: null, policy: null, legacyId: null, hasPolicy: false,
};

// [category, REP, ratings]: a category's raters are people, one rating
// each; All's `raters` (MINE.rep.raters, 497) counts every rating, one per
// rater per category, as the chain's totals do (chain-exec
// ratings/lists.rs add_totals). 236 people gave them (RATERS).
const CATS = [["Builder", 1820400, 140], ["Artist", 1104900, 98], ["Collector", 806250, 76], ["Community", 512000, 61], ["Educator", 300100, 41], ["Memes", 208857, 37], ["Curation", 120000, 26], ["Coding", 80000, 18]];
export const RATERS = 236;
// quietharbor's: 67 ratings from 64 people
const OTHER_CATS = [["Artist", 201000, 40], ["Community", 81400, 18], ["Memes", 36000, 9]];
const catId = (name) => D && typeof name === "string" ? "0x" + C.keccak256([...new TextEncoder().encode(name.toLowerCase())]) : Z32;
// The REP ratings an identity was given, as GET ratings/by-target lists them
// (chain-api api_mode/reads.rs ratings_by_target), in its key order
// (category, then rater): each category's ratings from `people` made-up
// raters taken in turn, so each rates at least once and once at most in a
// category.
export function ratingsTo(target, cats, people, tag) {
  const rater = (i) => "0x" + tag + i.toString(16).padStart(4, "0") + "5d".repeat(29);
  const rows = [];
  let at = 0;
  for (const [name, total, n] of cats) {
    const base = Math.floor(total / n);
    for (let j = 0; j < n; j++) rows.push({ rater: rater((at + j) % people), target, matter: "rep", category: { id: catId(name), name }, value: base + (j === 0 ? total - base * n : 0), updatedHeight: 60000 - j * 7, viaGrant: null });
    at += n;
  }
  const key = (r) => r.category.id + r.rater;
  return rows.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}
const totals = (rep, nic, cats) => [
  { matter: "rep", category: { id: "0x" + "ff".repeat(32), name: "ALL" }, total: rep.total, raters: rep.raters },
  ...cats.map(([name, total, raters]) => ({ matter: "rep", category: { id: catId(name), name }, total: String(total), raters })),
  { matter: "nic", category: { id: Z32, name: null }, total: nic.total, raters: nic.raters },
];
const given = (rater, matter, rows) => rows.map(([target, name, value, h]) => ({ rater, targetKind: 1, target, matter, category: { id: name ? catId(name) : Z32, name: name || null }, value, updatedHeight: h, viaGrant: null }));
const T = (i) => "0x" + String(i).padStart(4, "0") + "7e".repeat(30);
const GIVEN_REP = given(P, "rep", [[OTHER, "Builder", 25000, 61000], [T(1), "Artist", 12000, 60800], [T(2), "Builder", 40000, 60100], [T(3), "Community", 5000, 59900], [T(4), "Educator", 8000, 59000], [T(2), "Collector", 3000, 58800]]);
const GIVEN_NIC = given(P, "nic", [[OTHER, null, 5000, 61000], [T(1), null, 2500, 60800], [T(5), null, 1000, 60000]]);

// The groups an identity is in, as GET identities/{p}/groups gives them
// (chain-api api_mode/waves.rs identity_groups): three imported from
// 6529.io (by their made-up ids there) and one made on the chain.
const group = (n, legacyId, how, version = 1) => ({ groupId: "0x" + n.repeat(32), legacyId, version, controller: "0x" + "9e".repeat(32), member: true, how });
const GROUPS = [group("1b", "7c41e2a9-3b5d-4f60-9e18-2d4c6a8b0f13", "criteria", 3), group("2d", "b2e8d4f1-6a93-4c07-8d5e-1f3b7a9c2e64", "include"), group("4f", "e5a17c3d-9f28-4b6e-a041-c8d2f6b9e317", "criteria", 2), group("6a", null, "include")];
// The TDH of the figure's day and the day before (GET identities/{p}/tdh).
const tdhOf = (p, tdh, before) => env({ principalId: p, day: TDH_DAY, tdh: String(tdh), previousDay: TDH_DAY - 1, previousTdh: String(before), change: String(tdh - before) });

// A transaction as the account list gives it, made up, in a final block.
function otx(n, o) {
  const id = "0x" + createHash("sha256").update(`other-tx-${n}`).digest("hex");
  const time = NOW - o.minAgo * 60000;
  return { id, kind: o.kind, from: o.from, to: o.to || null, amount: o.amount || null, asset: null, fee: "20000000000000000", max_fee: "500000000000000000", nonce: n, result: { ok: true, code: "0x0000" }, state: "final",
    block: { height: 60000 - n * 40, root: "0x" + createHash("sha256").update(`other-block-${n}`).digest("hex"), time, position: 0, of: 3, final: true, safe: true }, final_time: time + 60000, final_eta: null, own: null };
}

// ---------------------------------------------------------------- the routes
export const routes = {
  // this validator's wallet, and its identity
  "/api/v1/chain/me": { wallet: VALIDATOR, keys: [{ code: "9f3a2c71", wallet: VALIDATOR }] },
  [`${ID}/identities/by-wallet/${VALIDATOR}?at=head`]: env(MINE),
  [`${ID}/identities/by-wallet/${PRIMARY}?at=head`]: env(MINE),
  [`${ID}/identities/by-wallet/${THIRD}?at=head`]: env(MINE),
  [`${ID}/identities/${P}?at=head`]: env(MINE),
  [`${ID}/membership?at=head`]: env({ log: { head: Z32, changes: 9000, wallets: 9000 }, import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 30 * DAY, doneHeight: 900, completed: true }, daysSaved: [] }),
  [`${ID}/ops`]: env({ ruleVersion: 12, currencyAsset: "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e", rejoinWaitMs: DAY, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "PROFILE_REPLACE", "HANDLE_CLAIM", "RATING_SET", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "PROFILE_STATEMENT_SET", "PROFILE_STATEMENT_REMOVE", "IDENTITY_MERGE", "PENDING_CLAIM", "PROPOSAL_CREATE", "HANDLE_RELEASE", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "PTDH_GRANT"].map((name, i) => ({ opType: i + 1, opVersion: 1, name, primaryType: name, body: [], principalZero: false })) }),
  [`${ID}/ratings/totals/${P}?at=head`]: env(totals(MINE.rep, MINE.nic, CATS)),
  [`${ID}/ratings/by-rater/${P}?matter=rep&at=head`]: env(GIVEN_REP, null),
  [`${ID}/ratings/by-rater/${P}?matter=nic&at=head`]: env(GIVEN_NIC, null),
  // its REP ratings, one page, its raters counted from them; its TDH
  // change on the figure's day (+61,420); its groups; its validators
  [`${ID}/ratings/by-target/${P}?matter=rep&limit=1000&at=head`]: env(ratingsTo(P, CATS, RATERS, "a1"), null),
  [`${ID}/identities/${P}/tdh?day=${TDH_DAY}&at=head`]: tdhOf(P, 91204330, 91142910),
  [`${ID}/identities/${P}/groups?at=head`]: env({ principalId: P, active: true, groups: GROUPS }, null),
  ...VALS_ROUTES,
  [`${ID}/delegations/by-holder/${P}?at=head`]: env([], null),
  ...Object.fromEntries(WALLETS.map((w) => [`${ID}/delegations/by-holder/${w}?at=head`, env([], null)])),
  [`/api/v1/chain/account/${P}`]: { account: P, kind: "identity", own: false, currency: "$fake6529", available: "0", holdings: { total: "15680500000000000000000", identity: "0", wallets: [{ address: PRIMARY, amount: "12480500000000000000000" }, { address: VALIDATOR, amount: "3200000000000000000000" }, { address: THIRD, amount: "0" }] }, vesting: "0", validator: null, keys: [], days: [], totals: {}, faults: [], as_of: {} },
  // section 1: its profile document, its details, the block it was made in
  [`${ID}/docs/${DOC_CID}?principal=${P}`]: env({ kind: "profile", doc: D.toBase64(DOC) }),
  [`${ID}/identities/${P}/statements?at=head`]: env({ principalId: P, statements: [ABOUT.row, DISCORD.row] }),
  [`${ID}/docs/${ABOUT.row.contentHash}`]: env(ABOUT.doc),
  [`${ID}/docs/${DISCORD.row.contentHash}`]: env(DISCORD.doc),
  "/api/v1/chain/block/212": { height: 212, time: Date.UTC(2026, 10, 1, 3, 23, 20), state: "final" },
  // section 2: 250 $fake6529 waiting at the third wallet, a payment waiting for the primary's approval
  ...Object.fromEntries(WALLETS.map((w) => [`${ID}/held/${w}?at=head`, env({ address: w, waitingForYou: w === THIRD ? [{ pendingId: "0x" + "91".repeat(32), amount: "200000000000000000000", expiresAt: String(NOW + 21 * DAY) }, { pendingId: "0x" + "92".repeat(32), amount: "50000000000000000000", expiresAt: String(NOW + 26 * DAY) }] : [], minPendingAmount: "1000000000000000000", pendingExpiryMs: String(30 * DAY) })])),
  [`${ID}/wallets/${PRIMARY}?at=head`]: { __status: 404, body: { read: { at: "head" }, error: { code: "no_rules", message: "this wallet has no rules" } } },
  [`${ID}/wallets/${VALIDATOR}?at=head`]: { __status: 404, body: { read: { at: "head" }, error: { code: "no_rules", message: "this wallet has no rules" } } },
  [`${ID}/wallets/${THIRD}?at=head`]: env({ wallet: THIRD, balance: "0", policy: { members: [] }, lock: null, pending: null }),
  // the route's shape (chain-api api_mode/policy.rs by_member): the wallet's
  // facts and the accounts it is a member of, none for the other two
  ...Object.fromEntries(WALLETS.map((w) => [`${ID}/policy/by-member/${w}?at=head`, env({ wallet: w, proven: true, boundTo: P, accounts: w === PRIMARY ? [{ account: SHARED, kind: "shared", handle: null, member: true, inWaitingChange: false, classes: ["money"] }] : [] })])),
  [`${ID}/shared/${SHARED}/proposals?at=head`]: env([{ proposalId: PROPOSAL, account: SHARED, status: "open", takesApprovals: true, closedWhy: null, memberApprovals: 1, approvals: 1, createdMs: "1796821200000", expiresMs: "1797426000000", action: PAYMENT }]),
  [`${ID}/proposal/${PROPOSAL}?at=head`]: env({ account: SHARED, status: "open", takesApprovals: true, action: PAYMENT, members: [{ address: OTHER_W1, approved: true }, { address: PRIMARY, approved: false }], approvers: [OTHER] }),
  // another identity's page
  [`${ID}/identities/${OTHER}?at=head`]: env(OTHER_ID),
  [`${ID}/identities/by-wallet/${OTHER_W1}?at=head`]: env(OTHER_ID),
  [`${ID}/ratings/totals/${OTHER}?at=head`]: env(totals(OTHER_ID.rep, OTHER_ID.nic, OTHER_CATS)),
  [`${ID}/ratings/by-target/${OTHER}?matter=rep&limit=1000&at=head`]: env(ratingsTo(OTHER, OTHER_CATS, 64, "b2"), null),
  [`${ID}/identities/${OTHER}/tdh?day=${TDH_DAY}&at=head`]: tdhOf(OTHER, 1211820, 1209680),
  [`${ID}/identities/${OTHER}/groups?at=head`]: env({ principalId: OTHER, active: true, groups: [GROUPS[0]] }, null),
  [`${ID}/ratings/by-rater/${OTHER}?matter=rep&at=head`]: env(given(OTHER, "rep", [[P, "Builder", 9000, 60500]]), null),
  [`${ID}/ratings/by-rater/${OTHER}?matter=nic&at=head`]: env([], null),
  [`${ID}/identities/${OTHER}/statements?at=head`]: env({ principalId: OTHER, statements: [OTHER_ABOUT.row] }),
  [`${ID}/docs/${OTHER_ABOUT.row.contentHash}`]: missing("this computer holds no such document"),
  "/api/v1/chain/block/13025": { height: 13025, time: Date.UTC(2026, 10, 9, 14, 3, 20), state: "final" },
  // each wallet's own account, as the node answers it for any address
  ...Object.fromEntries([[PRIMARY, "12480500000000000000000"], [VALIDATOR, "3200000000000000000000"], [THIRD, "0"], [OTHER_W1, "840250000000000000000"], [OTHER_W2, "120000000000000000000"]].map(([w, a]) => [`/api/v1/chain/account/${w}`, { account: w, kind: "address", currency: "$fake6529", available: a, vesting: "0", validator: null, keys: [], days: [], totals: {}, faults: [], as_of: {} }])),
  // its money and what its wallets hold: anyone may see them
  [`/api/v1/chain/account/${OTHER}`]: { account: OTHER, available: "0", holdings: { total: "960250000000000000000", identity: "0", wallets: [{ address: OTHER_W1, amount: "840250000000000000000" }, { address: OTHER_W2, amount: "120000000000000000000" }] } },
  [`${ID}/holdings/by-wallet/${OTHER_W1}?at=head&limit=1000`]: env({ count: 1, more: false, next: null, holdings: [{ workId: OTHER_WORK, classIndex: 1, numbered: true, quantity: "2", locked: "0", granted: "0", primaryQty: "0", openReceipts: 0, avgAcquiredMs: NOW - 12 * DAY }] }),
  // its transactions: the handle it claimed, the REP it gave, money sent to it
  [`/api/v1/chain/account/${OTHER}/txs?limit=20`]: { transactions: [
    otx(1, { kind: "0x0701", from: OTHER, minAgo: 60 * 30 }),
    otx(2, { kind: "0x0103", from: OTHER, minAgo: 60 * 24 * 26 }),
  ], more: false, returns: [], as_of: NOW },
  [`/api/v1/chain/account/${OTHER_W1}/txs?limit=10`]: { transactions: [
    otx(3, { kind: "transfer", from: PRIMARY, to: OTHER_W1, amount: "500000000000000000000", minAgo: 60 * 20 }),
    otx(4, { kind: "transfer", from: "0x6b1e94c0d73a25f8e14b9c06a3d8f27e5c40b19d", to: OTHER_W1, amount: "340250000000000000000", minAgo: 60 * 24 * 3 }),
  ], more: false, returns: [], as_of: NOW },
  [`/api/v1/chain/account/${OTHER_W2}/txs?limit=10`]: { transactions: [
    otx(5, { kind: "transfer", from: "0x6b1e94c0d73a25f8e14b9c06a3d8f27e5c40b19d", to: OTHER_W2, amount: "120000000000000000000", minAgo: 60 * 24 * 6 }),
  ], more: false, returns: [], as_of: NOW },
  [`${ID}/holdings/by-wallet/${OTHER_W2}?at=head&limit=1000`]: env({ count: 0, more: false, next: null, holdings: [] }),
  [`${ID}/assets/by-wallet/${OTHER_W1}?at=head&limit=100`]: env([], null),
  [`${ID}/assets/by-wallet/${OTHER_W2}?at=head&limit=100`]: env([], null),
  // quietharbor's rating, as its transaction's page gives it: 9,000 REP to
  // northlight in Builder (the by-rater row above)
  [`/api/v1/chain/tx/${otx(1, { minAgo: 0 }).id}`]: { ...otx(1, { kind: "0x0701", from: OTHER, minAgo: 60 * 30 }), op: { type: "rating_set", target: P, target_kind: "identity", matter: "rep", category_name: "Builder", value: "9000" } },
  // the work quietharbor holds, and its maker
  [`${ID}/works/${OTHER_WORK}?at=head`]: env({ workId: OTHER_WORK, collectionId: "0x" + "c7".repeat(32), maker: OTHER_MAKER, controller: OTHER_MAKER, status: "OPEN", creators: [OTHER_MAKER], accepted: "1", classCount: 1, bornMs: NOW - 15 * DAY, expiresMs: null }),
  [`${ID}/identities/${OTHER_MAKER}?at=head`]: env({ principalId: OTHER_MAKER, kind: "person", status: "active", handle: "tidewright", wallets: [] }),
};
