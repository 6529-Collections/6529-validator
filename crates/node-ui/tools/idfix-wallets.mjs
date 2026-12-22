// The identity page's Wallets and money section: made-up answers of this
// node's routes for the made-up identity "northlight" (3 wallets), for the
// section's tests and the page's renders. Every address, ID and figure here
// is made up. `routes` maps each URL the section reads to its answer;
// `session` is what GET /api/v1/session adds for this computer's wallets.

import { defaultPolicy, twoSignerPolicy } from "../assets/wallet-rules.js";

const E18 = 10n ** 18n;
const fake = (x) => (BigInt(Math.round(x * 100)) * E18 / 100n).toString();
const ID = "/api/v1/chain/id";
const HEAD = "?at=head";

// the same identity and wallets as tools/idfix-shell.mjs, so the whole
// page renders one identity
export const PRINCIPAL = "0x6e0f" + "3a9c".repeat(15);
// the primary, in Rabby in this browser
export const PRIMARY = "0x5eed4c1f8e2b7a9d3c6e0f1a2b3c4d5e6f70a1b2";
// this validator's wallet, on no wallet app here
export const VALIDATOR = "0xa1c47b3e9d2f0c8a6b5e4d3c2b1a0f9e8d7c9f02";
// a wallet made on this computer
export const MADE = "0x3c9e2d8f1a7b6c5d4e3f2a1b0c9d8e7f6a5b71d4";
export const WALLETS = [PRIMARY, VALIDATOR, MADE];

// the signers' made-up keys
const RABBY_KEY = PRIMARY;
const CODE_KEY = "0x" + "c0de".repeat(10);
const HELPER_KEY = "0x" + "4e1f".repeat(10);
const PASSKEY = "0x" + "9a55".repeat(10);
const CODE2 = "0x" + "c0d2".repeat(10);

export const IDENTITY = {
  principalId: PRINCIPAL, kind: "person", handle: "northlight", anchor: PRIMARY, primary: PRIMARY, primarySource: "anchor",
  wallets: WALLETS, createdHeight: 212, rep: { total: "4952507", raters: 497 }, nic: { total: "2818500", raters: 141 },
  // REP + TDH inside level 134 (94,857,877 to 98,652,191)
  level: { level: 134, raw: "96156837", rep: "4952507", tdh: "91204330", tdhDay: 20797 },
};

const read = { at: "head", height: 88412 };
const wrap = (data) => ({ read, data });

export const routes = {
  [`/api/v1/chain/account/${PRINCIPAL}`]: {
    account: PRINCIPAL, available: "0",
    holdings: { total: fake(15680.5), identity: "0", wallets: [{ address: PRIMARY, amount: fake(12480.5) }, { address: VALIDATOR, amount: fake(3200) }, { address: MADE, amount: "0" }] },
  },
  // 6529 NFTs: 8 pieces of 2 works in the primary
  [`${ID}/holdings/by-wallet/${PRIMARY}${HEAD}&limit=1000`]: wrap({ count: 3, more: false, next: null, holdings: [
    { workId: "0x6d2e8f41a09c3b57e1d46a8b2c0f93e75a1d84c6b0e29f37d5a18c4e60b2f9a3", classIndex: 1, numbered: true, quantity: "5", locked: "0", granted: "0", primaryQty: "5", openReceipts: 0, avgAcquiredMs: 1764547200000 },
    { workId: "0x6d2e8f41a09c3b57e1d46a8b2c0f93e75a1d84c6b0e29f37d5a18c4e60b2f9a3", classIndex: 2, numbered: false, quantity: "2", locked: "0", granted: "0", primaryQty: "0", openReceipts: 0, avgAcquiredMs: 1764633600000 },
    { workId: "0xb81c4e27d05a93f6e2a17c8d40b5f39e1d6a24c07b8e5f13a9d62c0e47f1b85d", classIndex: 1, numbered: true, quantity: "1", locked: "0", granted: "0", primaryQty: "1", openReceipts: 0, avgAcquiredMs: 1764720000000 },
  ] }),
  [`${ID}/holdings/by-wallet/${VALIDATOR}${HEAD}&limit=1000`]: wrap({ count: 0, more: false, next: null, holdings: [] }),
  [`${ID}/holdings/by-wallet/${MADE}${HEAD}&limit=1000`]: wrap({ count: 0, more: false, next: null, holdings: [] }),
  // assets: two made on the chain in the primary (the currency's row is left out)
  [`${ID}/assets/by-wallet/${PRIMARY}${HEAD}&limit=100`]: { read, data: [
    { assetId: "0x" + "00".repeat(31) + "01", amount: fake(12480.5), kind: 1, kindName: "currency", symbol: "$fake6529", decimals: 18 },
    { assetId: "0x" + "6a".repeat(32), amount: fake(120), kind: 2, kindName: "created", symbol: "GOLD", decimals: 18 },
    { assetId: "0x" + "9c".repeat(32), amount: "4500000", kind: 4, kindName: "share", symbol: "POOL", decimals: 6 },
  ], next: null },
  [`${ID}/assets/by-wallet/${VALIDATOR}${HEAD}&limit=100`]: { read, data: [], next: null },
  [`${ID}/assets/by-wallet/${MADE}${HEAD}&limit=100`]: { read, data: [], next: null },
  // the primary: Rabby, a daily limit of 100, its recovery code and one recovery contact
  [`${ID}/wallets/${PRIMARY}${HEAD}`]: wrap({ wallet: PRIMARY, policy: defaultPolicy([RABBY_KEY], CODE_KEY, HELPER_KEY), everyday: { used: fake(40), atMs: 1764936000000 }, lock: null, pending: null }),
  // the validator's wallet: no rules on the 6529 chain (the node's 404)
  [`${ID}/wallets/${VALIDATOR}${HEAD}`]: { __status: 404, body: { read: { at: "head" }, error: { code: "no_rules", message: "this wallet has no rules" } } },
  // the wallet made here: a daily limit of 250 and its recovery code
  [`${ID}/wallets/${MADE}${HEAD}`]: wrap({ wallet: MADE, policy: twoSignerPolicy([PASSKEY], CODE2, { dailyLimit: 250n * E18 }), everyday: { used: "0", atMs: 0 }, lock: null, pending: null }),
  // 25 $fake6529 waiting for the validator's wallet to claim
  [`${ID}/held/${PRIMARY}${HEAD}`]: wrap({ address: PRIMARY, waitingForYou: [] }),
  [`${ID}/held/${VALIDATOR}${HEAD}`]: wrap({ address: VALIDATOR, waitingForYou: [{ pendingId: "0x" + "5d".repeat(32), amount: fake(25), expiresAt: "1767225600000" }] }),
  [`${ID}/held/${MADE}${HEAD}`]: wrap({ address: MADE, waitingForYou: [] }),
};

// GET /api/v1/session's record of this computer's wallets: the wallet made
// here (its passkey) and the primary's daily limit set here with Rabby.
export const session = {
  wallets: { wallets: [
    { address: MADE, handle: "", signers: [{ keyType: 6, keyAddress: PASSKEY, label: "This computer", rpId: "localhost", createdMs: 1764849600000 }, { keyType: 5, keyAddress: CODE2, label: "Recovery code" }] },
    { address: PRIMARY, handle: "northlight", signers: [{ keyType: 1, keyAddress: RABBY_KEY, label: "Rabby" }, { keyType: 5, keyAddress: CODE_KEY, label: "Recovery code" }] },
  ] },
};
