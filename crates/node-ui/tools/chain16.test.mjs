// The 6529 chain's page logic (assets/chain.js): amounts, the vesting rule
// against P61 7.4's vector V1, and the checks every draft passes before a
// wallet sees it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MAINNET_SALT } from "../assets/grant.js";
import { BASE, units, amount, feeAmount, parseAmount, rawParts, release, projection, addressWord, checkTransferDraft, TX_HEADER, TRANSFER_BODY, checkAuthDraft, AUTH_PURPOSE, AUTH_TYPE, keysWord, ledgerSums, ledgerLines, centsText, GRANT_BODY, BUDGET_LIMIT, SCOPE, keccak256, checksummed, checksumOk, MAINNET_NETWORK_ID, MAINNET_REGISTRY_DOMAIN, eip712Digest } from "../assets/chain.js";

const E = BASE;

test("amounts are base units, as strings, and never floats", () => {
  assert.equal(units("25000000000000000000000"), 25000n * E);
  for (const bad of ["1.5", "-1", "", "1e21", " 1", 25, null]) assert.throws(() => units(bad), JSON.stringify(bad));
  // rounded down by default: the page never shows more than there is
  assert.equal(amount("28843440809579035000000"), "28,843.44");
  assert.equal(amount("28843449999999999999999"), "28,843.44");
  assert.equal(amount("0"), "0.00");
  assert.equal(amount("999999999999999999"), "0.99");
  assert.equal(amount((21n * 10n ** 27n).toString()), "21,000,000,000.00");
  // a fee: four places under 1, and the most a fee can be rounded up
  assert.equal(feeAmount("220100000000000000"), "0.22");
  assert.equal(feeAmount("284000000000000000"), "0.28");
  assert.equal(feeAmount("568000000000000000", true), "0.57");
  assert.equal(feeAmount("560000000000000001", true), "0.57");
  // the most rounds up, so the cap shown is never below what the wallet signs
  assert.equal(feeAmount("354800000000000000", true), "0.36", "0.3548 shown as 0.36");
  assert.equal(feeAmount("350000000000000000", true), "0.35", "an exact cent stays");
  assert.equal(feeAmount("354800000000000000"), "0.35", "an about rounds to nearest");
  // at rule version 5's floors a transfer's fee is under 0.01: two
  // significant digits, never 0.00, and the most still rounded up
  assert.equal(feeAmount("2872000000000000"), "0.0029", "about 0.002872");
  assert.equal(feeAmount("7902000000000000", true), "0.0080", "at most 0.007902");
  assert.equal(feeAmount("7900000000000000", true), "0.0079", "an exact figure stays");
  assert.equal(feeAmount("16000000000"), "0.000000016", "one RU at the new floor");
  assert.equal(feeAmount("1"), "0.000000000000000001");
  assert.equal(feeAmount("0"), "0.00");
  assert.equal(feeAmount("10000000000000000"), "0.01", "0.01 and up keep two decimals");
  assert.equal(feeAmount("9999600000000000"), "0.0100");
  assert.equal(amount("568000000000000000", { mode: "ceil" }), "0.57");
});

test("what a holder types in Amount", () => {
  assert.deepEqual(parseAmount("10,000"), { units: 10000n * E });
  assert.deepEqual(parseAmount(" 10000.5 "), { units: 10000n * E + E / 2n });
  assert.deepEqual(parseAmount(".5"), { units: E / 2n });
  assert.deepEqual(parseAmount("0.000000000000000001"), { units: 1n });
  assert.equal(parseAmount("0.0000000000000000001").problem, "At most 18 decimal places.");
  assert.equal(parseAmount("").problem, "Enter an amount.");
  assert.equal(parseAmount("0").problem, "Enter more than 0.");
  for (const bad of ["abc", "1,0000", "-5", "1e5", "1.2.3", "."]) assert.ok(parseAmount(bad).problem, bad);
});

test("the amount as the wallet prints it, split for the check", () => {
  assert.deepEqual(rawParts((10000n * E).toString()), { whole: "10000", decimals: "000000000000000000", text: "10000000000000000000000" });
  assert.deepEqual(rawParts("1"), { whole: "0", decimals: "000000000000000001", text: "1" });
});

test("vesting follows P61 7.4, vector V1, to the base unit", () => {
  // One award of 1,000 at cycle 0: each later cycle's release and what is still vesting.
  const p = projection((1000n * E).toString(), 700);
  const at = (k) => p[k - 1];
  const want = [
    [1, 10989010989010989011n, 989010989010989010989n],
    [2, 10868252626494384737n, 978142736384494626252n],
    [3, 10748821278950490399n, 967393915105544135853n],
    [4, 10630702363797188307n, 956763212741746947546n],
    [91, 4064986880936367639n, 365848819284273087487n],
    [182, 1487170650796630086n, 133845358571696707726n],
    [365, 196863516606440279n, 17717716494579625038n],
  ];
  for (const [k, r, u] of want) {
    assert.equal(at(k).released, r, `release at cycle ${k}`);
    assert.equal(at(k).vesting, u, `vesting after cycle ${k}`);
  }
  assert.ok(at(626).vesting > 0n);
  assert.equal(at(627).vesting, 0n, "gone after 627 days");
  assert.equal(at(627).total, 1000n * E, "the releases add up to the award exactly");
  // the dust rule: at or below one whole unit, all of it at once
  assert.equal(release(E), E);
  assert.equal(release(E + 1n), (E + 1n + 90n) / 91n);
  assert.equal(release(0n), 0n);
  // about 63% after 3 months, the words the page uses
  const pct = Number((at(91).total * 1000n) / (1000n * E)) / 10;
  assert.ok(pct > 63 && pct < 64, `${pct}%`);
});

test("the rule's values come from the node", () => {
  const p = projection((1000n * E).toString(), 1, { vest_divisor: 10, vest_dust: (2n * E).toString() });
  assert.equal(p[0].released, 100n * E);
});

// ---------------------------------------------------------------- the transfer's draft
// 6529-validator-2's NETWORK_ID, the daily network's and the vectors' (T4
// below), used here as a network off the main one. The main network's is
// the live chain's: see "the main network's NETWORK_ID is the live
// chain's" below.
const NET = "0x25e6b17a932ef0ac9ee3d4931c7fa43f6a90758493f8939617d28dbfe043a070";
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const FROM = "0x7a3f00000000000000000000000000000000c91e";
const TO = "0x91c2000000000000000000000000000000004b2e";
const Z = "0x" + "0".repeat(64);
const NOW = 1795390200000;
function draft(change = (x) => x) {
  const t = {
    domain: { name: "6529 Network", version: "1", salt: NET },
    primaryType: "BalanceTransfer",
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
      BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }],
      TxHeader: TX_HEADER.map(([name, type]) => ({ name, type })),
      BalanceTransferBody: TRANSFER_BODY.map(([name, type]) => ({ name, type })),
    },
    message: {
      header: { ruleVersion: 1, principal: Z, keyType: 1, keyId: addressWord(FROM), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "568000000000000000", maxWork: "143200", tipPerRU: "0" },
      body: { assetId: ASSET, amount: (10000n * E).toString(), recipientKind: 2, recipient: addressWord(TO), memo: Z },
    },
  };
  change(t);
  return t;
}
const want = { networkId: NET, assetId: ASSET, from: FROM, to: TO, amount: (10000n * E).toString(), mostFee: "568000000000000000", now: NOW };

test("a draft that is exactly the transfer asked for passes", () => {
  assert.deepEqual(checkTransferDraft(draft(), want), []);
  // the address's case doesn't matter, only its value
  assert.deepEqual(checkTransferDraft(draft(), { ...want, to: TO.toUpperCase().replace("0X", "0x") }), []);
});

test("every field that could move money elsewhere is refused", () => {
  const cases = [
    ["another network", (t) => { t.domain.salt = Z; }],
    ["another domain", (t) => { t.domain.name = "6529 Validator"; }],
    ["a chainId in the domain", (t) => { t.domain.chainId = 1; }],
    ["another primary type", (t) => { t.primaryType = "PayoutSet"; }],
    ["an extra type", (t) => { t.types.Mail = []; }],
    ["a header field moved", (t) => { t.types.TxHeader.reverse(); }],
    ["another asset", (t) => { t.message.body.assetId = "0x" + "11".repeat(32); }],
    ["more than asked", (t) => { t.message.body.amount = (10001n * E).toString(); }],
    ["an amount as a float", (t) => { t.message.body.amount = 1e22; }],
    ["another recipient", (t) => { t.message.body.recipient = addressWord("0x" + "22".repeat(20)); }],
    ["a principal recipient", (t) => { t.message.body.recipientKind = 1; }],
    ["a memo", (t) => { t.message.body.memo = "0x" + "33".repeat(32); }],
    ["an identity", (t) => { t.message.header.principal = "0x" + "44".repeat(32); }],
    ["another signer", (t) => { t.message.header.keyId = addressWord(TO); }],
    ["a session key", (t) => { t.message.header.keyType = 2; }],
    ["a grant", (t) => { t.message.header.authRef = "0x" + "55".repeat(32); }],
    ["the ratings lane", (t) => { t.message.header.nonceLane = 1; }],
    ["a sponsor", (t) => { t.message.header.feeMode = 1; }],
    ["an Ethereum read", (t) => { t.message.header.ethRefNumber = "5"; }],
    ["a tip", (t) => { t.message.header.tipPerRU = "1"; }],
    ["a higher most fee", (t) => { t.message.header.maxFee = "568000000000000001"; }],
    ["a day's validity", (t) => { t.message.header.expiresAt = String(NOW + 86400000); }],
  ];
  for (const [name, change] of cases) assert.ok(checkTransferDraft(draft(change), want).length > 0, name);
  assert.deepEqual(checkTransferDraft(null, want), ["it isn't EIP-712 typed data"]);
});

// ---------------------------------------------------------------- the chain authorization's draft
const SALT = "0x" + "ab".repeat(32);
const MINE = "0x" + "9f".repeat(44) + "9f3a2c71";
function auth(change = (x) => x) {
  const t = {
    domain: { name: "6529 Validator", version: "1", salt: SALT },
    primaryType: "ValidatorAuthorization",
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
      ValidatorAuthorization: AUTH_TYPE.map(([name, type]) => ({ name, type })),
      ValidatorKey: [{ name: "pubkey", type: "bytes" }, { name: "share", type: "uint16" }],
      CapabilityGrantBody: GRANT_BODY.map(([name, type]) => ({ name, type })),
      BudgetLimit: BUDGET_LIMIT.map(([name, type]) => ({ name, type })),
      Scope: SCOPE.map(([name, type]) => ({ name, type })),
    },
    message: { purpose: AUTH_PURPOSE, wallet: FROM, authVersion: String(NOW), refBlockNumber: "21000000", refBlockHash: "0x" + "cd".repeat(32), keys: [{ pubkey: MINE, share: 10000 }], networkId: NET, principal: Z, machineGroup: Z, limitedKey: [] },
  };
  change(t);
  return t;
}
const authWant = { salt: SALT, networkId: NET, wallet: FROM, mine: [MINE], named: [], lastVersion: 0, now: NOW };

test("the wallet's sentence is the spec's v1 text, byte for byte", () => {
  const b = Buffer.from(AUTH_PURPOSE, "utf8");
  assert.equal(b.length, 112);
  assert.equal(b.toString("hex"), "5468657365206b657973206d6179207369676e20626c6f636b7320616e6420626c6f636b20766f74657320666f722074686973206163636f756e74206f6e207468652036353239204e6574776f726b2e20546865792063616e6e6f74206d6f7665204e465473206f722066756e64732e");
  assert.ok(!AUTH_PURPOSE.includes("daily TDH"), "the chain authorization is separate from the daily grant");
});

test("the chain authorization's draft", () => {
  assert.deepEqual(checkAuthDraft(auth(), authWant), []);
  const cases = [
    ["the old sentence", (t) => { t.message.purpose = "These keys may sign daily TDH roots, blocks and block votes for this account on the 6529 Network. They cannot move NFTs or funds."; }],
    ["another wallet", (t) => { t.message.wallet = TO; }],
    ["another network", (t) => { t.message.networkId = Z; }],
    ["the grant's domain salt of another network", (t) => { t.domain.salt = Z; }],
    ["an identity", (t) => { t.message.principal = "0x" + "44".repeat(32); }],
    ["a machine group", (t) => { t.message.machineGroup = "0x" + "66".repeat(32); }],
    ["a limited key", (t) => { t.message.limitedKey = [{ granteeKind: 1 }]; }],
    ["no keys", (t) => { t.message.keys = []; }],
    ["this computer's key left out", (t) => { t.message.keys = [{ pubkey: "0x" + "77".repeat(48), share: 10000 }]; }],
    ["a key twice", (t) => { t.message.keys = [{ pubkey: MINE, share: 5000 }, { pubkey: MINE, share: 5000 }]; }],
    ["a share of 0", (t) => { t.message.keys[0].share = 0; }],
    ["a version far from the signing time", (t) => { t.message.authVersion = "5"; }],
    ["a version as a number", (t) => { t.message.authVersion = NOW; }],
    ["an extra type", (t) => { t.types.Mail = []; }],
  ];
  for (const [name, change] of cases) assert.ok(checkAuthDraft(auth(change), authWant).length > 0, name);
  assert.ok(checkAuthDraft(auth(), { ...authWant, lastVersion: NOW }).length > 0, "not above the last version");
  assert.equal(keysWord(1), "your key");
  assert.equal(keysWord(2), "your 2 keys");
});

// ---------------------------------------------------------------- Awards' ledger, to the cent
const CENT = 10n ** 16n;
function rand(seed) {
  let x = BigInt(seed) || 1n;
  return (max) => { x = (x * 6364136223846793005n + 1442695040888963407n) % (1n << 64n); return max === 0n ? 0n : (x * 7919n + (x >> 13n)) % (max + 1n); };
}
// A random ledger whose totals add up; `quiet`, one with no transfers and no
// fees, as most of the first days are.
function totals(r, quiet = false) {
  const earned = r(10n ** 24n);
  const vesting = r(earned);
  const forfeited = !quiet && r(5n) === 0n ? r(earned - vesting) : 0n;
  const released = earned - vesting - forfeited;
  const fees_earned = quiet ? 0n : r(10n ** 20n), received = quiet ? 0n : r(10n ** 22n);
  const pool = released + fees_earned + received;
  const sent = quiet ? 0n : r(pool), fees_paid = quiet ? 0n : r(pool - sent);
  const spendable = pool - sent - fees_paid;
  return Object.fromEntries(Object.entries({ earned, vesting, forfeited, released, fees_earned, received, sent, fees_paid, spendable }).map(([k, v]) => [k, v.toString()]));
}

test("the ledger's sums: exact in base units, and as shown each line rounded down on its own", () => {
  const r = rand(6529);
  let missed = 0;
  for (let i = 0; i < 2000; i++) {
    const t = totals(r);
    const L = ledgerSums(t);
    assert.ok(L.exact, `the node's totals add up: ${JSON.stringify(t)}`);
    // shown, each line its own value rounded down: the sums miss by at most
    // two cents, and when they don't miss, ledgerSums says so
    const c = Object.fromEntries(Object.entries(t).map(([k, v]) => [k, BigInt(v) / CENT]));
    const m1 = c.earned - c.vesting - c.forfeited - c.released;
    const m2 = c.released + c.fees_earned + c.received - c.sent - c.fees_paid - c.spendable;
    assert.ok(m1 >= -2n && m1 <= 2n && m2 >= -2n && m2 <= 2n, "within two cents");
    assert.equal(L.shown, m1 === 0n && m2 === 0n);
    if (!L.shown) missed++;
  }
  assert.ok(missed > 0, "some amounts miss when shown, which is why the card says so");
});

test("over 2,000 random ledgers, every equation on the card holds exactly as shown", () => {
  for (const quiet of [false, true]) {
    const r = rand(quiet ? 91 : 6529);
    let most = { released: 0n, earned: 0n };
    for (let i = 0; i < 2000; i++) {
      const t = totals(r, quiet);
      const c = ledgerLines(t);
      assert.ok(c, `lines exist: ${JSON.stringify(t)}`);
      assert.equal(c.earned - c.vesting - c.forfeited, c.released, "earned − still vesting − forfeited = released");
      assert.equal(c.released + c.fees_earned + c.received - c.sent - c.fees_paid, c.spendable, "… = to spend");
      // the page's own figures and the lines that stay put: rounded down on their own
      for (const k of ["vesting", "spendable", "forfeited", "fees_earned", "received", "sent", "fees_paid"]) assert.equal(c[k], BigInt(t[k]) / CENT, k);
      // the two running totals: their difference, a few cents from their own value
      for (const k of ["released", "earned"]) {
        const off = c[k] * CENT - BigInt(t[k]), a = off < 0n ? -off : off;
        if (a > most[k]) most[k] = a;
      }
    }
    // no transfers: released within a cent, earned within two; with them,
    // within three and five, the sums of the lines' own roundings
    const [rMax, eMax] = quiet ? [1n, 2n] : [3n, 5n];
    assert.ok(most.released < rMax * CENT, `released ${most.released}`);
    assert.ok(most.earned < eMax * CENT, `earned ${most.earned}`);
  }
});

test("the example card adds up as shown", () => {
  const t = { earned: "253108011800000000000000", vesting: "229438674900000000000000", forfeited: "0", released: "23669336900000000000000", fees_earned: "30150000000000000000", received: "500000000000000000000", sent: "6000000000000000000000", fees_paid: "439900000000000000", spendable: "18199047000000000000000" };
  assert.deepEqual(ledgerSums(t), { exact: true, shown: false }, "each line rounded on its own misses");
  const c = ledgerLines(t);
  assert.equal(centsText(c.spendable), "18,199.04");
  assert.equal(centsText(c.vesting), "229,438.67");
  assert.equal(c.earned - c.vesting, c.released);
  assert.equal(c.released + c.fees_earned + c.received - c.sent - c.fees_paid, c.spendable);
});

test("totals that don't add up show no signs", () => {
  const t = totals(rand(7));
  t.released = (BigInt(t.released) + 5n * CENT).toString();
  assert.equal(ledgerSums(t).exact, false);
  assert.equal(ledgerLines(t), null);
});

// ---------------------------------------------------------------- round 1 (numbers and safety)
// EIP-712's encodeType from the page's own field lists, compared with the
// strings the spec's vectors hash (the reference, vectors.json 1/tx/T4
// and 8/authorization/typeString).
function encodeType(primary, types) {
  const deps = new Set();
  const walk = (t) => { for (const [, ty] of types[t]) { const base = ty.replace(/\[\]$/, ""); if (types[base] && !deps.has(base) && base !== primary) { deps.add(base); walk(base); } } };
  walk(primary);
  const one = (t) => `${t}(${types[t].map(([n, ty]) => `${ty} ${n}`).join(",")})`;
  return one(primary) + [...deps].sort().map(one).join("");
}
test("the type strings are the spec's, as its vectors hash them", () => {
  assert.equal(encodeType("BalanceTransfer", { BalanceTransfer: [["header", "TxHeader"], ["body", "BalanceTransferBody"]], TxHeader: TX_HEADER, BalanceTransferBody: TRANSFER_BODY }),
    "BalanceTransfer(TxHeader header,BalanceTransferBody body)BalanceTransferBody(bytes32 assetId,uint128 amount,uint8 recipientKind,bytes32 recipient,bytes32 memo)TxHeader(uint32 ruleVersion,bytes32 principal,uint8 keyType,bytes32 keyId,bytes32 authRef,uint32 nonceLane,uint64 nonce,uint64 notBefore,uint64 expiresAt,uint64 ethRefNumber,bytes32 ethRefHash,uint8 feeMode,bytes32 sponsorRef,uint128 maxFee,uint64 maxWork,uint128 tipPerRU)");
  assert.equal(encodeType("ValidatorAuthorization", { ValidatorAuthorization: AUTH_TYPE, ValidatorKey: [["pubkey", "bytes"], ["share", "uint16"]], CapabilityGrantBody: GRANT_BODY, BudgetLimit: BUDGET_LIMIT, Scope: SCOPE }),
    "ValidatorAuthorization(string purpose,address wallet,uint64 authVersion,uint64 refBlockNumber,bytes32 refBlockHash,ValidatorKey[] keys,bytes32 networkId,bytes32 principal,bytes32 machineGroup,CapabilityGrantBody[] limitedKey)BudgetLimit(uint8 kind,bytes32 assetId,uint128 limit)CapabilityGrantBody(uint8 granteeKind,bytes32 grantee,uint8 granteeKeyType,bytes granteePublicKey,uint16[] ops,uint16 flags,Scope[] scopes,BudgetLimit[] budgets,uint64 notBefore,uint64 expiresAt,uint8 acceptMode)Scope(uint16 objectKind,bytes32 objectId)ValidatorKey(bytes pubkey,uint16 share)");
  assert.equal(MAINNET_NETWORK_ID, "0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf", "6529-chain-1's NETWORK_ID");
  assert.equal(MAINNET_REGISTRY_DOMAIN, "0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0", "the vectors' registryDomain");
});

// ---------------------------------------------------------------- the main network's values, from the repo
// chain.js holds the main network's NETWORK_ID and registryDomain as
// constants. These tests read them from the files the node is built from,
// so a new genesis or ID breaks a test here instead of Send on the main
// network: rc.16 to rc.18 held 6529-validator-2's ID there, and the page
// refused every transfer on the live chain.
const repoFile = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");
const fromHex = (x) => [...Buffer.from(x.replace(/^0x/, ""), "hex")];
// `pub const NAME: B32 = [0x.., ...];` in a Rust file, as 0x and 64 hex digits
function rustB32(src, name) {
  const m = src.match(new RegExp(String.raw`pub const ${name}: B32 = \[([^\]]*)\];`));
  const bytes = m ? m[1].split(",").map((b) => b.trim()).filter(Boolean) : [];
  return bytes.length === 32 && bytes.every((b) => /^0x[0-9a-f]{2}$/i.test(b)) ? "0x" + bytes.map((b) => b.slice(2).toLowerCase()).join("") : null;
}
// the networkId line of the genesis the release ships
function liveNetworkId() {
  const m = repoFile("crates/chain-node/genesis/genesis.hashes").match(/^networkId (0x[0-9a-f]{64})\s*$/m);
  assert.ok(m, "crates/chain-node/genesis/genesis.hashes has a networkId line");
  return m[1];
}

test("the main network's NETWORK_ID is the live chain's, as its genesis and chain-tx give it", () => {
  const live = liveNetworkId();
  assert.equal(MAINNET_NETWORK_ID, live, "crates/chain-node/genesis/genesis.hashes networkId");
  // A relaunch to 6529-chain-2 changes genesis.hashes; this line then
  // names chain-tx's constant for that chain.
  const ids = repoFile("crates/chain-tx/src/ids.rs");
  assert.equal(MAINNET_NETWORK_ID, rustB32(ids, "NETWORK_ID_CHAIN_1"), "chain-tx NETWORK_ID_CHAIN_1");
  // chain 2's ID is the daily network's, never the chain's
  const daily = rustB32(ids, "NETWORK_ID_VALIDATOR_2");
  assert.match(String(daily), /^0x[0-9a-f]{64}$/, "chain-tx NETWORK_ID_VALIDATOR_2");
  assert.notEqual(MAINNET_NETWORK_ID, daily);
});

test("the main network's registryDomain is the one a node's genesis check holds it to", () => {
  // chain_tx::consensus::registry_domain(), which chain-node's genesis
  // check requires of every 6529-chain-k launch: H(tag, keccak256(family))
  const m = repoFile("crates/chain-tx/src/consensus.rs").match(/pub fn registry_domain\(\) -> B32 \{\s*Abi::tagged\("([^"]+)"\)\.bytes32\(&crate::hash::keccak256\(b"([^"]+)"\)\)\.hash\(\)\s*\}/);
  assert.ok(m, "chain-tx consensus::registry_domain() is H(tag, keccak256(family))");
  const word = (s) => keccak256([...Buffer.from(s, "ascii")]);
  assert.equal(MAINNET_REGISTRY_DOMAIN, "0x" + keccak256(fromHex(word(m[1]) + word(m[2]))), `H("${m[1]}", keccak256("${m[2]}"))`);
  // and the value the validator's own network settings carry
  const k = repoFile("crates/keys/src/provisional.rs").match(/encode0x\(&registry_domain\(\)\),\s*"(0x[0-9a-f]{64})"/);
  assert.ok(k, "keys::provisional's test names registry_domain()'s value");
  assert.equal(MAINNET_REGISTRY_DOMAIN, k[1], "keys::provisional::registry_domain()");
  // the daily grant's check (grant.js) holds the same value
  assert.equal(MAINNET_SALT, MAINNET_REGISTRY_DOMAIN, "grant.js MAINNET_SALT");
});

test("on the main network, the live chain's drafts pass and 6529-validator-2's ID is refused", () => {
  const live = liveNetworkId(), RD = MAINNET_REGISTRY_DOMAIN;
  const other = "this validator names another network than the main one";
  // a transfer, its digest checked too
  const t = draft((x) => { x.domain.salt = live; });
  assert.deepEqual(checkTransferDraft(t, { ...want, networkId: live, txId: eip712Digest(t), mainnet: true }), []);
  assert.ok(checkTransferDraft(draft(), { ...want, mainnet: true }).includes(other), "6529-validator-2's ID");
  assert.deepEqual(checkTransferDraft(draft(), want), [], "off the main network, the node's own ID");
  // the chain authorization
  const a = auth((x) => { x.domain.salt = RD; x.message.networkId = live; });
  assert.deepEqual(checkAuthDraft(a, { ...authWant, salt: RD, networkId: live, mainnet: true }), []);
  const a2 = auth((x) => { x.domain.salt = RD; });
  assert.ok(checkAuthDraft(a2, { ...authWant, salt: RD, mainnet: true }).includes(other), "6529-validator-2's ID");
});

test("keccak256 and EIP-55, against the standard's own vectors", () => {
  assert.equal(keccak256([]), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(keccak256([...Buffer.from("abc")]), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(keccak256([...Buffer.from(AUTH_PURPOSE)]), "f493e4c885c85cc2048564f49d0200855c96238b28d6910c78c412de4a790acf", "the purpose's hash, as the spec gives it");
  for (const a of ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"]) {
    assert.equal(checksummed(a.toLowerCase()), a);
    assert.ok(checksumOk(a));
    assert.ok(checksumOk(a.toLowerCase()) && checksumOk("0x" + a.slice(2).toUpperCase()), "one case carries no checksum");
    assert.ok(!checksumOk(a.replace(/[a-f]/, (c) => c.toUpperCase())), "a letter in the wrong case is refused");
  }
});

test("an amount's commas belong in its whole part only", () => {
  assert.deepEqual(parseAmount("1,234.5"), { units: 12345n * E / 10n });
  for (const bad of ["1,234.567,890", "12,34", ",123", "1,2345"]) assert.ok(parseAmount(bad).problem, bad);
});

test("a transfer drafted while the node's head is behind its clock starts at the head and passes", () => {
  // the head's slot start, 150 s and 5 h back; at most a day before the end
  for (const back of [150_000, 5 * 3_600_000]) {
    assert.deepEqual(checkTransferDraft(draft((t) => { t.message.header.notBefore = String(NOW - back); }), want), [], `${back} ms back`);
  }
  assert.deepEqual(checkTransferDraft(draft((t) => { t.message.header.notBefore = String(NOW + 3_600_000 - 86_400_000); }), want), []);
  const refused = (change) => checkTransferDraft(draft(change), want).join("; ");
  assert.match(refused((t) => { t.message.header.notBefore = String(NOW + 3_600_000 - 86_400_000 - 1); }), /longer than the chain allows/, "more than a day before its end");
  assert.match(refused((t) => { t.message.header.notBefore = String(NOW + 60_001); }), /start time isn't now/, "starts after now");
  // made more than ten minutes before now: told by its end
  assert.deepEqual(checkTransferDraft(draft(), { ...want, now: NOW + 600_000 }), []);
  assert.match(checkTransferDraft(draft(), { ...want, now: NOW + 600_001 }).join("; "), /made more than ten minutes ago/);
  assert.match(refused((t) => { t.message.header.expiresAt = String(NOW + 3_660_001); }), /more than an hour/);
});

test("a transfer to itself or to the zero address, other rules, more work or another start time is refused", () => {
  const cases = [
    ["to itself", (t) => { t.message.body.recipient = addressWord(FROM); }, { to: FROM }],
    ["to the zero address", (t) => { t.message.body.recipient = addressWord("0x" + "0".repeat(40)); }, { to: "0x" + "0".repeat(40) }],
    ["rule version 7", (t) => { t.message.header.ruleVersion = 7; }],
    ["6,000,000 of work", (t) => { t.message.header.maxWork = "6000000"; }],
    ["a start at 0", (t) => { t.message.header.notBefore = "0"; }],
    ["a nonce that isn't a number", (t) => { t.message.header.nonce = "x"; }],
  ];
  for (const [name, change, o] of cases) assert.ok(checkTransferDraft(draft(change), { ...want, ...(o || {}) }).length > 0, name);
  // on the main network, the node's own network ID must be the main one
  const DEV = "0x" + "de".repeat(32);
  assert.ok(checkTransferDraft(draft((t) => { t.domain.salt = DEV; }), { ...want, networkId: DEV, mainnet: true }).length > 0, "a devnet ID on the main network");
  assert.deepEqual(checkTransferDraft(draft((t) => { t.domain.salt = MAINNET_NETWORK_ID; }), { ...want, networkId: MAINNET_NETWORK_ID, mainnet: true }), []);
  // a missing network ID refuses every draft
  assert.ok(checkTransferDraft(draft(), { ...want, networkId: undefined }).length > 0);
});

test("a field its types don't name is refused, in a transfer and in the authorization", () => {
  for (const [name, change] of [["header.extra", (t) => { t.message.header.extra = "1"; }], ["body.note", (t) => { t.message.body.note = "x"; }], ["message.sponsor", (t) => { t.message.sponsor = Z; }]]) {
    assert.match(checkTransferDraft(draft(change), want).join("; "), /it carries fields its types don't name/, name);
  }
  assert.match(checkAuthDraft(auth((t) => { t.message.note = "x"; }), authWant).join("; "), /it carries fields its types don't name/);
  assert.match(checkAuthDraft(auth((t) => { t.message.keys[0].weight = 1; }), authWant).join("; "), /it carries fields its types don't name/);
});

test("after the switch with no rule version from the node, a later one only", () => {
  for (const [rv, ok] of [[1, false], [2, true], [3, true], [0, false]]) {
    const p = checkTransferDraft(draft((t) => { t.message.header.ruleVersion = rv; }), { ...want, ruleVersion: undefined, minRuleVersion: 2 });
    assert.equal(p.length === 0, ok, `rule version ${rv}`);
  }
});

test("the work a draft may claim is the node's transfer_max_work", () => {
  // a later rule version may allow more: the node's figure decides
  assert.deepEqual(checkTransferDraft(draft((t) => { t.message.header.maxWork = "190000"; }), { ...want, maxWork: 200000 }), []);
  assert.ok(checkTransferDraft(draft((t) => { t.message.header.maxWork = "190000"; }), want).length > 0, "rule version 1's 185,300 when the node doesn't say");
  // or less, and then 143,200 is too much
  assert.ok(checkTransferDraft(draft(), { ...want, maxWork: 100000 }).length > 0);
  assert.ok(checkTransferDraft(draft(), { ...want, maxWork: "lots" }).length > 0, "a figure that isn't a number refuses");
});

test("the chain authorization names exactly the chain's keys, shares kept, and this computer's", () => {
  const OTHER = "0x" + "11".repeat(44) + "1c07e9b4";
  const two = (change = (x) => x) => auth((t) => { t.message.keys = [{ pubkey: MINE, share: 10000 }, { pubkey: OTHER, share: 10000 }]; change(t); });
  const named = [{ code: "1c07e9b4", share: 10000, status: "named" }];
  assert.deepEqual(checkAuthDraft(two(), { ...authWant, named }), []);
  assert.ok(checkAuthDraft(two((t) => { t.message.keys[1].share = 5000; }), { ...authWant, named }).length, "a changed share");
  assert.ok(checkAuthDraft(auth(), { ...authWant, named }).length, "the other computer's key dropped");
  assert.ok(checkAuthDraft(two((t) => { t.message.keys.push({ pubkey: "0x" + "22".repeat(48), share: 10000 }); }), { ...authWant, named }).length, "an extra key");
  assert.ok(checkAuthDraft(auth((t) => { t.types.CapabilityGrantBody = [{ name: "granteeKind", type: "uint8" }]; }), authWant).length, "another grant body");
  assert.ok(checkAuthDraft(auth(), { ...authWant, salt: undefined }).length, "no registry domain");
  assert.ok(checkAuthDraft(auth(), { ...authWant, mainnet: true }).length, "a devnet registry domain on the main network");
});

test("a named key is its full public key when the node gives it, and two keys never share a code", () => {
  const OTHER = "0x" + "11".repeat(44) + "1c07e9b4";
  const SAMECODE = "0x" + "66".repeat(44) + "1c07e9b4"; // the last 4 bytes of OTHER, found by trying
  const keys = (...ks) => auth((t) => { t.message.keys = ks.map((pubkey) => ({ pubkey, share: 10000 })); });
  const byCode = [{ code: "1c07e9b4", share: 10000, status: "named" }];
  const byKey = [{ code: "1c07e9b4", share: 10000, status: "named", pubkey: OTHER }];
  assert.deepEqual(checkAuthDraft(keys(MINE, OTHER), { ...authWant, named: byKey }), []);
  assert.ok(checkAuthDraft(keys(MINE, SAMECODE), { ...authWant, named: byKey }).length, "another key with the named key's code");
  assert.ok(checkAuthDraft(keys(MINE, OTHER, SAMECODE), { ...authWant, named: byCode }).length, "two keys with one code");
  assert.match(checkAuthDraft(keys(MINE, OTHER, SAMECODE), { ...authWant, named: byCode }).join("; "), /two of its keys end in the same characters/);
});

test("the digest a wallet signs is the spec's txId (vectors 1/tx/T4)", () => {
  // T4's header and body, read from its canonical bytes; tx_id must be this digest
  // T4 is hashed under 6529-validator-2's NETWORK_ID (NET), not the live chain's
  const t4 = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer",
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }], TxHeader: TX_HEADER.map(([name, type]) => ({ name, type })), BalanceTransferBody: TRANSFER_BODY.map(([name, type]) => ({ name, type })) },
    message: { header: { ruleVersion: 1, principal: "0x15e9bf487b79f2785b7026f2949f2affad63173af06313474317113737581a97", keyType: 1, keyId: "0x00000000000000000000000045fecbe4e9dbbb1ffb5a27ebb4eb78f7d0fde9f0", authRef: Z, nonceLane: 0, nonce: "1", notBefore: "1794445200000", expiresAt: "1794448800000", ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "1000000000000000000", maxWork: "100000", tipPerRU: "0" },
      body: { assetId: "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e", amount: "25000000000000000000", recipientKind: 2, recipient: "0x000000000000000000000000ee5c9c469ad48537b6385396cdf815551289f271", memo: Z } } };
  assert.equal(eip712Digest(t4), "0xab3d0b7cebba80dc423d8e01577a8c97ef79ef33acada7818d5b52455c3f7b78");
  const moved = JSON.parse(JSON.stringify(t4)); moved.message.body.amount = "25000000000000000001";
  assert.notEqual(eip712Digest(moved), eip712Digest(t4), "one base unit more is another transfer");
  assert.equal(eip712Digest({ ...t4, message: { header: t4.message.header } }), null, "data that can't be hashed has no digest");
  // the page's own draft passes with its digest, and fails with another
  const d = draft();
  assert.deepEqual(checkTransferDraft(d, { ...want, txId: eip712Digest(d) }), []);
  assert.ok(checkTransferDraft(d, { ...want, txId: "0x" + "de".repeat(32) }).length);
  assert.deepEqual(checkTransferDraft(d, { ...want, txId: "0x" + eip712Digest(d).slice(2).toUpperCase() }), [], "hex in either case");
  assert.ok(checkTransferDraft(d, { ...want, txId: undefined }).length, "a draft without its ID");
});
