// The identity page's sections 6 to 8 (Collected and created, Control
// and safety, History): the node's answers for a made-up identity shaped
// like a long-time holder's: handle northlight, three wallets (one in a
// browser wallet app, this validator's, one made on this computer with a
// recovery code and a recovery contact). Every key, address and figure is
// made up.
//
// `routes`: each read's URL and the JSON the node answers. `missing`: the
// URLs that answer 404 (a wallet with no rules of its own), which a
// section shows as "none", not as an error. The identity's signing rules,
// none here, answer 200 with `policy` null, as the route does for an
// identity it has (chain-api api_mode/policy.rs account_rules).
// `scenarios`: renders of these answers, below.

import { defaultPolicy } from "../assets/wallet-rules.js";
import { routes as SHELL_ROUTES, OTHER_ID } from "./idfix-shell.mjs";
import * as J from "./idfix-join.mjs";

// the same identity and wallets as tools/idfix-shell.mjs, so the whole
// page renders one identity
export const P = "0x6e0f" + "3a9c".repeat(15);
export const W1 = "0x5eed4c1f8e2b7a9d3c6e0f1a2b3c4d5e6f70a1b2"; // primary, in a browser wallet app
export const W2 = "0xa1c47b3e9d2f0c8a6b5e4d3c2b1a0f9e8d7c9f02"; // this validator's wallet
export const W3 = "0x3c9e2d8f1a7b6c5d4e3f2a1b0c9d8e7f6a5b71d4"; // made on this computer
export const WALLETS = [W1, W2, W3];
// W3's devices: this computer's passkey, its recovery code, its recovery contact.
const PASSKEY = "0x7b21c9e4a0d35f18e6b24c9a07d1e53f8c26b4a0";
const CODE = "0x0dd5e82b4c71a39f6e05d2c8b14a7e930f6c2b18";
const CONTACT = "0x42f0a9c3e17b5d28f6a04c9e3b71d5a2c8f06e39";
// Others: wallets this identity delegated to, and one that names it.
const FRIEND = "0x9a3d51e7c20b48f6a1d93e5c07b2f84a6e1c3d57";
const MINTER = "0x61b8e4d2a95c07f3e1b6d48a2c9f05e73b1a4d86";
const HOLDER = "0xc5e2097a3b14d6f8e05c2a9b7d31f4e6a08b2c71";
const MEMES = "0x33fd426905f149f8376e227d0c9d3340aad17af1";
const ALL = "0x" + "88".repeat(20);

export const NOW = Date.UTC(2026, 11, 11, 13, 0, 0);
const ago = (min) => NOW - min * 60000;
// A made-up 32-byte ID for each number, its digits spread like a real one's.
const hex = (n) => { let x = (Math.imul(n, 2654435761) + 12345) >>> 0, out = ""; for (let i = 0; i < 64; i++) { x = (Math.imul(x, 1664525) + 1013904223) >>> 0; out += "0123456789abcdef"[x >>> 28]; } return "0x" + out; };
const E = 10n ** 18n;
const amt = (x) => (BigInt(Math.round(x * 100)) * E / 100n).toString();

// The identity read the page already makes (GET id/identities/{P}).
export const IDENTITY = { principalId: P, kind: "person", status: "active", handle: "northlight", wallets: WALLETS, primary: W1, hasPolicy: false, mergedInto: null, merge: null };

const ID = "/api/v1/chain/id";
const H = "?at=head";

// ---------------------------------------------------------------- 6 Collected and created
const work = (n) => hex(0x5a10 + n);
const works = [
  { workId: work(1), collectionId: hex(0xc011), status: "OPEN", maker: P, controller: P, creators: [P], accepted: "1", classCount: 2, bornMs: Date.UTC(2026, 10, 21, 15), expiresMs: null },
  { workId: work(2), collectionId: hex(0xc011), status: "OPEN", maker: P, controller: P, creators: [P, hex(0xbeef)], accepted: "3", classCount: 1, bornMs: Date.UTC(2026, 10, 27, 11), expiresMs: null },
  { workId: work(3), collectionId: hex(0xc011), status: "DRAFT", maker: P, controller: P, creators: [P], accepted: "1", classCount: 1, bornMs: Date.UTC(2026, 11, 4, 18), expiresMs: Date.UTC(2026, 11, 11, 18) },
  // one it only controls, made by another identity
  { workId: work(4), collectionId: hex(0xc012), status: "OPEN", maker: hex(0xbeef), controller: P, creators: [hex(0xbeef)], accepted: "1", classCount: 1, bornMs: Date.UTC(2026, 10, 18, 9), expiresMs: null },
];
const held = (n, q, c = 0) => ({ workId: work(n), classIndex: c, numbered: true, quantity: String(q), locked: "0", granted: "0", primaryQty: "0", openReceipts: 0, avgAcquiredMs: ago(60 * 24 * 5) });
const others = (n, q) => ({ workId: hex(0x7000 + n), classIndex: 0, numbered: false, quantity: String(q), locked: "0", granted: "0", primaryQty: "0", openReceipts: 0, avgAcquiredMs: ago(60 * 24 * 9) });
// The chain's currency as GET assets/by-wallet lists it (reads.rs:780-800, kind 1 "currency").
const CURRENCY = (x) => ({ assetId: "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e", amount: (BigInt(Math.round(Number(x) * 100)) * 10n ** 16n).toString(), kind: 1, kindName: "currency", symbol: "$fake6529", decimals: 18 });
const asset = (id, sym, d, x) => ({ assetId: hex(id), amount: (BigInt(Math.round(x * 100)) * 10n ** BigInt(d) / 100n).toString(), kind: 2, kindName: "created", symbol: sym, decimals: d });

// ---------------------------------------------------------------- 7 Control and safety
const deleg = (o) => ({ scope: "identity", holder: P, collection: MEMES, delegate: FRIEND, useCase: 4, allTokens: true, tokenId: "0x" + "0".repeat(64), expiry: String(Math.floor(Date.UTC(2027, 5, 1) / 1000)), expired: false, source: "set", setHeight: 41200, setBy: W1, ...o });
const walletRules = (w, pol, o = {}) => ({ wallet: w, policy: { ...pol, members: pol.members.map((m) => ({ ...m, kindName: m.kind === 3 ? "helper" : "wallet", address: "0x" + m.id.slice(-40) })) }, lock: null, lockCooldown: [], pending: null, everyday: { dailyLimit: pol.dailyLimit, used: "0", usedNow: "0", left: pol.dailyLimit, fullAtMs: NOW }, balance: "0", seq: 3, ...o });
const W3_RULES = defaultPolicy([PASSKEY], CODE, CONTACT);

// ---------------------------------------------------------------- 8 History
// how long ago each made-up transaction was, in minutes: over the last
// four weeks, the newest a few minutes ago
const AGO = { 2: 60 * 24 * 27 + 200, 6: 60 * 24 * 19 + 75, 8: 60 * 24 * 12 + 410, 9: 60 * 24 * 8 + 30, 10: 60 * 24 * 5 + 260, 11: 60 * 24 * 3 + 95, 12: 60 * 24 + 340, 13: 60 * 5 + 12, 14: 3 };
const block = (n, min, fin = true) => ({ height: 52000 + n, root: hex(0xb10c + n), time: ago(min), position: 0, of: 3, final: fin, safe: fin });
const tx = (n, o) => ({ id: hex(0x7c00 + n), kind: "transfer", from: P, to: null, amount: null, asset: null, fee: amt(0.02), max_fee: amt(0.5), nonce: n, result: { ok: true, code: "0x0000" }, state: "final", block: block(n, AGO[n] || 600 - n * 10), final_time: null, final_eta: null, own: null, ...o });

export const routes = {
  [`${ID}/works/by-identity/${P}${H}&limit=200`]: { data: { count: works.length, more: false, next: null, works } },
  [`${ID}/collections/by-identity/${P}${H}&limit=200`]: { data: { count: 2, more: false, next: null, collections: [
    { collectionId: hex(0xc011), controller: P, creator: P, workCount: "3", bornMs: Date.UTC(2026, 10, 20, 14) },
    { collectionId: hex(0xc012), controller: P, creator: hex(0xbeef), workCount: "1", bornMs: Date.UTC(2026, 10, 17, 10) },
  ] } },
  [`${ID}/holdings/by-wallet/${W1}${H}&limit=1000`]: { data: { count: 4, more: false, next: null, holdings: [held(1, 3), held(2, 1), others(1, 5), others(2, 2)] } },
  [`${ID}/holdings/by-wallet/${W2}${H}&limit=1000`]: { data: { count: 2, more: false, next: null, holdings: [held(1, 2, 1), others(3, 1)] } },
  [`${ID}/holdings/by-wallet/${W3}${H}&limit=1000`]: { data: { count: 0, more: false, next: null, holdings: [] } },
  // each wallet's $fake6529 first, as the node lists it (kind 1, the currency)
  [`${ID}/assets/by-wallet/${W1}${H}&limit=100`]: { data: [CURRENCY("12480.5"), asset(0xa551, "GLOW", 2, 1250), asset(0xa552, "TIDE", 2, 40)], next: null },
  [`${ID}/assets/by-wallet/${W2}${H}&limit=100`]: { data: [CURRENCY("3200"), asset(0xa551, "GLOW", 2, 250)], next: null },
  [`${ID}/assets/by-wallet/${W3}${H}&limit=100`]: { data: [], next: null },

  [`${ID}/delegations/by-holder/${P}${H}`]: { data: [
    deleg({}),
    deleg({ useCase: 2, collection: ALL, delegate: MINTER, setHeight: 40990, expiry: String(Math.floor(Date.UTC(2027, 2, 1) / 1000)) }),
    deleg({ useCase: 5, allTokens: false, tokenId: "0x" + (1204).toString(16).padStart(64, "0"), delegate: FRIEND, setHeight: 40980, source: "imported", expiry: "0" }),
    // a manager, appointed for every collection
    deleg({ useCase: 998, collection: ALL, delegate: FRIEND, setHeight: 40500 }),
    // an old one that ended
    deleg({ useCase: 3, delegate: MINTER, expired: true, expiry: String(Math.floor(Date.UTC(2026, 10, 30) / 1000)), setHeight: 39000 }),
  ] },
  [`${ID}/delegations/by-holder/${W1}${H}`]: { data: [deleg({ scope: "wallet", holder: W1, useCase: 1, collection: MEMES, delegate: FRIEND, setHeight: 41300, expiry: "0" })] },
  [`${ID}/delegations/by-holder/${W2}${H}`]: { data: [] },
  [`${ID}/delegations/by-holder/${W3}${H}`]: { data: [] },
  [`${ID}/delegations/by-delegate/${W1}${H}&limit=500`]: { data: [deleg({ scope: "wallet", holder: "0x" + "0".repeat(24) + HOLDER.slice(2), delegate: W1, useCase: 5, collection: MEMES, setHeight: 41010 })] },
  [`${ID}/delegations/by-delegate/${W2}${H}&limit=500`]: { data: [] },
  [`${ID}/delegations/by-delegate/${W3}${H}&limit=500`]: { data: [] },
  [`${ID}/wallets/${W3}${H}`]: { data: walletRules(W3, W3_RULES) },
  [`${ID}/identities/${P}/keys${H}`]: { data: { principalId: P, timeMs: NOW, more: false, keys: [
    { keyId: hex(0x4b01), keyType: 6, status: "active", addedHeight: 51800, revokedHeight: null, grantId: hex(0x6a01), grant: { grantor: PASSKEY, ops: [], flags: 0, scopes: [], budgets: [], notBefore: ago(60 * 24), expiresAt: Date.UTC(2026, 11, 19), status: "active", live: true } },
  ] } },
  [`${ID}/ptdh/grants/by-grantor/${P}${H}&limit=500`]: { data: [{ grantId: hex(0x9d01), grantor: P, grantee: { kind: "identity", principalId: hex(0xbeef) }, status: "active", amount: "50000", held: "50000", used: { rep: "1200", nic: "0", waveRep: "0" }, endDay: Date.UTC(2027, 2, 1) / 86400000, scope: { unlimited: true } }], next: null },
  [`${ID}/ptdh/grants/by-grantee/${P}${H}&limit=500`]: { data: [], next: null },
  ...Object.fromEntries(WALLETS.map((w) => [`${ID}/ptdh/grants/by-grantee/${w}${H}&limit=500`, { data: [], next: null }])),

  // a node that took the chain update at block 52,007: the ratings the
  // identity received before it may be missing here, so the list isn't
  // complete; each wallet's is (no rating names a wallet)
  [`/api/v1/chain/account/${P}/txs?limit=20`]: { transactions: [
    tx(14, { kind: "0x0131", state: "in_block", block: block(14, 3, false), final_eta: NOW + 4 * 60000 }),
    tx(11, { kind: "0x0120" }),
    tx(9, { kind: "0x0701" }),
    tx(6, { kind: "0x0103" }),
    tx(2, { kind: "0x0131" }),
  ], more: false, returns: [], as_of: NOW, complete: false, ratings_received_from: 52007 },
  [`/api/v1/chain/account/${W1}/txs?limit=10`]: { transactions: [
    tx(13, { kind: "transfer", from: W1, to: FRIEND, amount: amt(250), own: null }),
    tx(8, { kind: "transfer", from: HOLDER, to: W1, amount: amt(1200), own: null }),
  ], more: false, returns: [], as_of: NOW, complete: true, ratings_received_from: null },
  [`/api/v1/chain/account/${W2}/txs?limit=10`]: { transactions: [
    tx(12, { kind: "0x0905", from: W2, amount: amt(25) }),
  ], more: false, returns: [], as_of: NOW, complete: true, ratings_received_from: null },
  [`/api/v1/chain/account/${W3}/txs?limit=10`]: { transactions: [
    tx(10, { kind: "0x0105", from: W3 }),
  ], more: false, returns: [], as_of: NOW, complete: true, ratings_received_from: null },
  // that block, at 07:20 UTC on 26 Nov: the page names that day
  "/api/v1/chain/block/52007": { height: 52007, time: ago(60 * 24 * 15 + 340), state: "final" },
  // no signing rules: the route's answer for an identity with none
  [`${ID}/policy/${P}${H}`]: { data: { account: P, kind: "identity", status: "active", policy: null, pending: null, seq: null, nowMs: String(NOW), wallets: WALLETS.map((address) => ({ address, proven: true })) } },
};

// The node answers every identity route as { read, data }: each answer
// above carries its read, as the other sections' own unwrapping expects.
for (const v of Object.values(routes)) if (v && typeof v === "object" && !Array.isArray(v) && "data" in v && !("read" in v)) v.read = { at: "head" };

// The people named above, by the identities route: a delegate's identity by
// its wallet, and the identity given proxy TDH. MINTER's wallet is in no
// identity, so it shows by its short address.
routes[`${ID}/identities/by-wallet/${FRIEND}${H}`] = { data: { principalId: hex(0xf1e0), kind: "person", status: "active", handle: "lanternfish", wallets: [FRIEND] } };
routes[`${ID}/identities/${hex(0xf1e0)}${H}`] = { data: { principalId: hex(0xf1e0), kind: "person", status: "active", handle: "lanternfish", wallets: [FRIEND] } };
// Two changes as one transaction's page gives them (GET chain/tx/{id}),
// with what they did: a rating of lanternfish, and a detail added.
routes[`/api/v1/chain/tx/${hex(0x7c00 + 9)}`] = { ...tx(9, { kind: "0x0701" }), op: { type: "rating_set", target: hex(0xf1e0), target_kind: "identity", matter: "rep", category_name: "Memes", value: "500" } };
// the handle the identity read holds
routes[`/api/v1/chain/tx/${hex(0x7c00 + 6)}`] = { ...tx(6, { kind: "0x0103" }), op: { type: "handle_claim", handle: "northlight", previous: null } };
// the details the details list holds (idfix-shell.mjs): Discord, set by a
// signed-in device, and About
routes[`/api/v1/chain/tx/${hex(0x7c00 + 14)}`] = { ...tx(14, { kind: "0x0131" }), op: { type: "profile_statement_set", statement_type: 0x0201, version: 0, set_by: "device" } };
routes[`/api/v1/chain/tx/${hex(0x7c00 + 2)}`] = { ...tx(2, { kind: "0x0131" }), op: { type: "profile_statement_set", statement_type: 0x0001, version: 0, set_by: "wallet" } };
// the works it holds but didn't make, each by its own record
// (the chain keeps no title: a work is its maker, its day and its editions)
[hex(0xbeef), hex(0xf1e0), hex(0xbeef)].forEach((maker, i) => { routes[`${ID}/works/${hex(0x7000 + i + 1)}${H}`] = { data: { workId: hex(0x7000 + i + 1), collectionId: hex(0xc012), maker, controller: maker, status: "OPEN", retired: false, creators: [maker], accepted: "1", classCount: i + 1, bornMs: Date.UTC(2026, 10, 12 + i, 16), expiresMs: null } }; });
routes[`${ID}/identities/${hex(0xbeef)}${H}`] = { data: { principalId: hex(0xbeef), kind: "person", status: "active", handle: "saltmarsh", wallets: [] } };

// The chain at rule version 12 runs signing rules (rule version 9): GET
// ops lists POLICY_SET, POLICY_CANCEL and RECOVERY_START beside the
// shell's list, so the page draws the identity's signing rules.
{
  const url = `${ID}/ops`, v = SHELL_ROUTES[url];
  const ops = v && v.data && Array.isArray(v.data.ops) ? v.data.ops : null;
  if (ops) {
    const have = new Set(ops.map((o) => o.name));
    const add = ["POLICY_SET", "POLICY_CANCEL", "RECOVERY_START"].filter((n) => !have.has(n))
      .map((name, i) => ({ opType: ops.length + i + 1, opVersion: 1, name, primaryType: name, body: [], principalZero: false }));
    routes[url] = { ...v, data: { ...v.data, ops: [...ops, ...add] } };
  }
}

export const missing = [
  `${ID}/identities/by-wallet/${MINTER}${H}`,
  `${ID}/wallets/${W1}${H}`,
  `${ID}/wallets/${W2}${H}`,
];

// Renders of these answers (tools/idpageshots.mjs): All your transactions
// with the received-ratings line; and, where the node gives no most
// wallets an identity holds, an identity at 16, the most any rule set
// allows: your own, and the one this validator's wallet would join.
const MORE_WALLETS = Array.from({ length: 14 }, (_, i) => "0x" + (0x1600 + i).toString(16) + "c0de".repeat(9));
const with16 = (v, more) => ({ ...v, data: { ...v.data, wallets: [...v.data.wallets, ...more] } });
const OWN16 = {
  ...Object.fromEntries([...WALLETS.map((w) => `${ID}/identities/by-wallet/${w}${H}`), `${ID}/identities/${P}${H}`].map((u) => [u, with16(SHELL_ROUTES[u], MORE_WALLETS.slice(0, 13))])),
  // the added wallets name no validator key: the node's 404
  ...Object.fromEntries(MORE_WALLETS.map((w) => [`/api/v1/chain/authorization?wallet=${w}`, { __status: 404, body: { error: "not found" } }])),
};
const JOIN16 = (() => {
  const id = { ...OTHER_ID, principalId: J.NONE, createdHeight: 41214, handle: "harborview", anchor: J.A, founder: J.A, primary: J.A, primarySource: "anchor", wallets: [J.A, J.B, ...MORE_WALLETS], policy: null, hasPolicy: false };
  const at = { read: { at: "head" }, data: id };
  return {
    [`${ID}/identities/by-wallet/${W2}${H}`]: { __status: 404, body: { read: { at: "head" }, error: { code: "not_found", message: "none on the chain" } } },
    [`${ID}/identities/by-wallet/${J.A}${H}`]: at,
    [`${ID}/identities/by-wallet/${J.B}${H}`]: at,
    [`${ID}/identities/${J.NONE}${H}`]: at,
  };
})();
export const scenarios = {
  history: { path: "/transactions/history", expect: { has: "div.txp-head" }, must: ["Ratings you received up to Thu 26 Nov 2026 may be missing here."], mustNot: ["Ratings it received", "aren't listed"], words: "All your transactions, where ratings you received up to a block's day may be missing" },
  walletmap: { path: "/identity", expect: { has: "#idp-standing" }, press: [[".idp-walletmap summary", "wallets"]], must: ["Primary", "This validator"], mustNot: ["Release your handle"], words: "Your wallets with their roles" },
  managehandle: { path: "/identity", expect: { has: "#idp-standing" }, press: [[".idp-manage summary", "Manage handle"]], must: ["Change your handle", "Release your handle", "Its page on Chain"], words: "Your handle controls" },
  full16: { path: "/identity", expect: { has: "#idp-standing" }, routes: OWN16, must: ["No more wallets can join this identity.", "16 wallets · 2 validators"], mustNot: ["Add a wallet", "of 16", "the most an identity holds"], words: "Your own identity at 16 wallets, where the node gives no most" },
  join16: { path: "/identity/wallets/add", wallet: J.A, expect: { has: "button.wallet" }, routes: JOIN16, press: [["button.wallet", "Rabby"]], must: ["That's more wallets than an identity can hold."], mustNot: ["holds at most", "of 16", "That wallet can join."], words: "This validator's wallet joining an identity of 16 wallets, where the node gives no most" },
};

// The data a section gets for its reads (its `reads(ctx)` keys), from the
// routes above: an answer, or { error: { status: 404 } } for a missing one.
export function dataFor(list) {
  const out = {};
  for (const { key, url } of list) out[key] = url in routes ? routes[url] : missing.includes(url) ? { error: { status: 404, code: "not_found" } } : undefined;
  return out;
}

// A section's data as the page gathers it: its reads, then the reads its
// answers name (the page asks up to four rounds, idpage.js sectionData).
export function dataRounds(m, ctx) {
  let data = {}, seen = null;
  for (let i = 0; i < 4; i++) {
    const list = m.reads(ctx, data);
    const k = JSON.stringify(list.map((r) => r.url));
    data = dataFor(list);
    if (k === seen) break;
    seen = k;
  }
  return data;
}
