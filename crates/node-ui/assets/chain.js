import { tr } from "./language.js";
// The 6529 chain on the validator's page (rc.16): amounts, the vesting
// rule, and the checks every draft passes before a wallet sees it.
// Awards, Send and the chain authorization build on this module. Nothing
// here fetches anything: the node's answers come in, words go out.
//
// Amounts are base units, 10^-18 of the chain's currency, carried as
// decimal strings and computed as BigInt, never as floating point (P61 0,
// 7.4). The currency's name always comes from the node, so the switch from
// $fake6529 to $6529 changes no code here.

export const BASE = 10n ** 18n;
const ZERO32 = "0x" + "0".repeat(64);

// A decimal string of base units, as the node sends it, to a BigInt. Anything
// else is refused, so a malformed answer can never show as a number.
export function units(s) {
  if (typeof s === "bigint") return s;
  if (typeof s !== "string" || !/^\d{1,40}$/.test(s)) throw new Error(`not a whole number of base units: ${JSON.stringify(s)}`);
  return BigInt(s);
}

const group = (digits) => digits.replace(/\B(?=(\d{3})+(?!\d))/g, ",");

// An amount for the page, with `dp` decimals. A balance or an award is
// rounded down by default, so the page never shows more than there is; the
// most a fee can be is rounded up ("ceil"), so it is never shown as less.
export function amount(s, o = {}) {
  const dp = o.dp == null ? 2 : o.dp;
  let v = units(s);
  const unit = 10n ** BigInt(18 - dp);
  let q = v / unit;
  if (o.mode === "ceil" && v % unit !== 0n) q += 1n;
  if (o.mode === "round" && (v % unit) * 2n >= unit) q += 1n;
  const p = 10n ** BigInt(dp);
  const whole = group((q / p).toString());
  return dp ? `${whole}.${(q % p).toString().padStart(dp, "0")}` : whole;
}

// What is left in an identity, to the cent and rounded down (29
// Nov: one rule on Balance and Identity): above 0 and under a cent it says
// so, never 0.00 and never a cent it doesn't hold.
export const UNDER_A_CENT = "under 0.01";
export const centsOrUnder = (s) => { const v = units(s); return v > 0n && v < 10n ** 16n ? UNDER_A_CENT : amount(v); };

// A fee, with two decimals as every amount on the page: rounded, and
// rounded up when it is the most a transfer can pay. A fee above 0 and
// under 0.01, as a transfer's is at rule version 5's floors (about
// 0.0029), shows two significant digits instead, so it never reads 0.00.
export function feeAmount(s, most = false) {
  const mode = most ? "ceil" : "round";
  const v = units(s);
  let dp = 2;
  if (v > 0n && v < 10n ** 16n) for (dp = 3; dp < 18 && v < 10n ** BigInt(19 - dp); dp++);
  return amount(s, { dp, mode });
}

// What a holder types in the Amount field, to base units: digits, an
// optional point and at most 18 decimals, with thousands commas allowed.
// Returns { units } or { problem } with the words the field shows.
export function parseAmount(text) {
  const raw = String(text == null ? "" : text).trim();
  if (raw === "") return { problem: tr("Enter an amount.") };
  const [whole, ...rest] = raw.split(".");
  if (rest.some((x) => x.includes(","))) return { problem: tr("An amount is digits, with a point for decimals.") };
  // thousands commas, in the whole part only, each before three digits
  if (whole.includes(",") && !/^\d{1,3}(,\d{3})+$/.test(whole)) return { problem: tr("An amount is digits, with a point for decimals.") };
  const t = [whole.replace(/,/g, ""), ...rest].join(".");
  const m = /^(\d*)(?:\.(\d*))?$/.exec(t);
  if (!m || (m[1] === "" && (m[2] === undefined || m[2] === ""))) return { problem: tr("An amount is digits, with a point for decimals.") };
  const frac = m[2] || "";
  if (frac.length > 18) return { problem: "At most 18 decimal places." };
  const v = BigInt(m[1] || "0") * BASE + BigInt((frac + "0".repeat(18)).slice(0, 18) || "0");
  if (v === 0n) return { problem: tr("Enter more than 0.") };
  return { units: v };
}

// The amount as a wallet prints a uint128, split so the page can show the
// whole part apart from its 18 decimal places: 10,000 is "10000" and
// "000000000000000000".
export function rawParts(s) {
  const d = units(s).toString().padStart(19, "0");
  const whole = d.slice(0, -18).replace(/^0+(?=\d)/, "");
  return { whole, decimals: d.slice(-18), text: units(s).toString() };
}

// ---------------------------------------------------------------- vesting (P61 7.4)
// One day's release from a vesting balance U: all of it at or below the
// dust, else 1/divisor of it rounded up, so every balance reaches zero.
export function release(U, divisor = 91n, dust = BASE) {
  const u = units(U);
  if (u === 0n) return 0n;
  if (u <= dust) return u;
  return (u + BigInt(divisor) - 1n) / BigInt(divisor);
}

// What the balance vesting now releases over the next `days` settles if
// nothing more is earned: for day k (1-based), that day's release, the sum
// released by then and what is still vesting after it. This is the figure
// on Awards under vestRule 1; the node gives the rule's values, so a change
// of them moves the curve with no change here.
export function projection(U, days, rules = {}) {
  const divisor = BigInt(rules.vest_divisor == null ? 91 : rules.vest_divisor);
  const dust = rules.vest_dust == null ? BASE : units(String(rules.vest_dust));
  let u = units(U), sum = 0n;
  const out = [];
  for (let k = 1; k <= days; k++) {
    const r = release(u, divisor, dust);
    u -= r;
    sum += r;
    out.push({ day: k, released: r, total: sum, vesting: u });
  }
  return out;
}

// Under vestRule 2 (from rule version 3, D181) each award is released in
// equal parts over vestDivisor days, and the node gives the schedule of
// what is vesting now: GET /awards' `projection`. A node before rc.18
// gives none, and its next payout is still rule version 1's arithmetic.
export const vestsLinearly = (c) => !!(c && c.rules && c.rules.vest_rule === 2);
export const linearSchedule = (a) => !!(a && a.projection && Array.isArray(a.projection.released));
// The page can't show the holder's own vesting figures: vestRule 2 and
// no schedule from the node.
export const linearFallback = (c, a) => vestsLinearly(c) && !linearSchedule(a);

// The node's schedule as the figure reads it: for day k from today, k from
// 1, what is released by the morning of today + k. The node counts by the
// day each release is for, from its head's day, and each is paid the next
// morning. After its last figure nothing more is released.
export function nodeProjection(p, today, days) {
  const list = p.released.map(units), off = today - p.from_day;
  const out = [];
  for (let k = 1; k <= days; k++) {
    const n = k - 1 + off;
    out.push({ day: k, total: n < 0 || !list.length ? 0n : list[Math.min(n, list.length - 1)] });
  }
  return out;
}

// One award of U base units under vestRule 2, from the morning it starts
// vesting: by the k-th morning after it, k parts of floor(U / divisor), and
// all of it on the last (P61 7.4).
export function linearProjection(U, days, divisor) {
  const u = units(U), d = BigInt(divisor), part = u / d;
  return Array.from({ length: days }, (_, i) => ({ day: i + 1, total: BigInt(i + 1) >= d ? u : BigInt(i + 1) * part }));
}

// ---------------------------------------------------------------- addresses
export const isAddress = (a) => typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a);

// Rule version 7's money (29 Nov: addresses hold $fake6529, and an
// identity holds what its wallets hold): no transfer goes into an identity,
// and an identity's fee comes from its leftover only when that covers it
// all, else from the signing wallet. Told by GET /chain's rule_version, the
// rules in force at the next slot; the one place the pages ask.
export const rulesV7 = (c) => Number(c && c.rule_version) >= 7;
// Rule version 11's held transfers (P61 "Held transfers from addresses";
// chain-tx held_transfers.rs ENTRY): from it, MIN_WAITING or more sent to
// an address that has never signed anything waits for it to take it in,
// and goes back to the sender after WAITING_DAYS (0x0612 minPendingAmount,
// 1 $fake6529; 0x060C pendingExpiryMs, 30 days).
export const HELD_FROM_RULE_VERSION = 11;
export const MIN_WAITING = 10n ** 18n;
export const WAITING_DAYS = 30;
export const heldTransfers = (c) => Number(c && c.rule_version) >= HELD_FROM_RULE_VERSION;
// Whether this validator has read the chain's rule version yet: until it
// has, rulesV7 says false without knowing.
export const ruleKnown = (c) => !!c && c.rule_version != null && c.rule_version !== "" && Number.isFinite(Number(c.rule_version));
// Rule version 8's handles (30 Nov): an identity is
// created without a handle, and a handle is claimed after, when the chain
// says the identity may (GET identities/{p} handleClaim). Told the same way.
export const rulesV8 = (c) => Number(c && c.rule_version) >= 8;

// Rule 21. Keep the full prefix in every lookup and in signed fields.
// Only a display label changes case. Never apply these to arbitrary text.
export const levelHandles = (c) => ruleKnown(c) && Number(c.rule_version) >= 21;
export const isTestHandle = (value) => typeof value === "string" && /^t-[a-z0-9_]{8,13}$/.test(value);
export const displayHandle = (value) => isTestHandle(value) ? "T-" + value.slice(2) : value;
export const isHandle = (value, tests = true) =>
  typeof value === "string" && (/^[a-z0-9_]{3,15}$/.test(value) || (tests && isTestHandle(value)));

// A lookup accepts a leading @ and either case, unlike a claim. Check
// ASCII first so Unicode case folding cannot turn a different name into one.
export function lookupHandle(text, tests = true) {
  const name = String(text || "").trim().replace(/^@/, "");
  if (!/^[A-Za-z0-9_-]+$/.test(name)) return null;
  const key = name.toLowerCase();
  return isHandle(key, tests) ? key : null;
}

// Compare the whole name in either direction. Direct identity lookups
// have no name to check. Older replies can omit a regular handle.
export function matchesHandle(key, id) {
  if (!isHandle(key)) return true;
  return id?.handle == null ? !isTestHandle(key) : id.handle === key;
}

// A test handle pays the primary address from this identity. Its wallet
// list is not ranked and the first entry need not be the primary.
export function paymentAddress(key, id) {
  if (!isAddress(id?.primary) || !matchesHandle(key, id)) return null;
  const address = id.primary.toLowerCase();
  if (isTestHandle(key) && (/^0x0{40}$/.test(address) || !Array.isArray(id.wallets) ||
      !id.wallets.some((w) => isAddress(w) && w.toLowerCase() === address))) return null;
  return address;
}

// The node supplies the same limits on handle-rules and handleClaim.
export const testHandleFormat = (rules = {}) => `T- + ${rules.testMinSuffix ?? 8}–${rules.testMaxSuffix ?? 13} (a–z, 0–9, _)`;
export const handleWait = (days) => `${tr("Change your handle")} · ${tr`a wait of ${tr`${days} days`}`}`;
export function handleOptions(rules) {
  const min = rules.shortNamesOpen === false ? 5 : 3;
  return `${tr`Level ${0}`}+ · ${testHandleFormat(rules)}. ${tr`Level ${rules.minLevel}`}+ (REP + TDH) · ${min}–15 (a–z, 0–9, _).`;
}

// keccak256, for EIP-55 below: a browser has none built in, and the page
// fetches nothing. 64-bit lanes as BigInt; an address is one block.
const RC = [0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n, 0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x80000001n, 0x8000000080008008n];
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const M64 = (1n << 64n) - 1n;
const rotl = (x, n) => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64);
function keccakF(A) {
  for (let r = 0; r < 24; r++) {
    const C = [0, 1, 2, 3, 4].map((x) => A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20]);
    for (let x = 0; x < 5; x++) { const d = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1); for (let y = 0; y < 25; y += 5) A[y + x] ^= d; }
    const B = new Array(25);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(A[x + 5 * y], ROT[x + 5 * y]);
    for (let i = 0; i < 25; i++) A[i] = B[i] ^ (~B[(i % 5 + 1) % 5 + 5 * Math.floor(i / 5)] & M64 & B[(i % 5 + 2) % 5 + 5 * Math.floor(i / 5)]);
    A[0] ^= RC[r];
  }
}
export function keccak256(bytes) {
  const rate = 136, A = new Array(25).fill(0n);
  const msg = [...bytes, 0x01];
  while (msg.length % rate) msg.push(0);
  msg[msg.length - 1] |= 0x80;
  for (let off = 0; off < msg.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) { let v = 0n; for (let b = 7; b >= 0; b--) v = (v << 8n) | BigInt(msg[off + i * 8 + b]); A[i] ^= v; }
    keccakF(A);
  }
  let out = "";
  for (let i = 0; i < 4; i++) for (let b = 0; b < 8; b++) out += Number((A[i] >> BigInt(8 * b)) & 0xffn).toString(16).padStart(2, "0");
  return out;
}
// The EIP-55 form of an address: a letter is upper case where the hash of
// the lower-case address has a nibble of 8 or more.
export function checksummed(a) {
  const lower = a.slice(2).toLowerCase();
  const hash = keccak256([...lower].map((c) => c.charCodeAt(0)));
  return "0x" + [...lower].map((c, i) => (/[a-f]/.test(c) && parseInt(hash[i], 16) >= 8 ? c.toUpperCase() : c)).join("");
}
// An address in one case carries no checksum; one in mixed case must match it.
export const checksumOk = (a) => isAddress(a) && (a.slice(2) === a.slice(2).toLowerCase() || a.slice(2) === a.slice(2).toUpperCase() || checksummed(a) === a);

// ---------------------------------------------------------------- EIP-712
// The digest a wallet signs for typed data (EIP-712; P28 7.2's txId for a
// transaction). Covers the types the chain's drafts use: structs, arrays,
// string, bytes, bytesN, uintN, intN, address and bool. Throws on anything else
// or on a value that doesn't fit its type.
const hexBytes = (x) => {
  const s = String(x);
  if (!/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Error("not hex");
  const out = [];
  for (let i = 2; i < s.length; i += 2) out.push(parseInt(s.slice(i, i + 2), 16));
  return out;
};
const hashBytes = (b) => hexBytes("0x" + keccak256(b));
const word = (v) => { const out = new Array(32).fill(0); for (let i = 31; i >= 0 && v > 0n; i--) { out[i] = Number(v & 0xffn); v >>= 8n; } return out; };
function encodeTypeOf(primary, types) {
  const deps = new Set();
  const walk = (t) => { for (const f of types[t]) { const base = f.type.replace(/\[\]$/, ""); if (types[base] && base !== primary && !deps.has(base)) { deps.add(base); walk(base); } } };
  walk(primary);
  const one = (t) => `${t}(${types[t].map((f) => `${f.type} ${f.name}`).join(",")})`;
  return one(primary) + [...deps].sort().map(one).join("");
}
function encodeValue(type, v, types) {
  if (types[type]) return hashStruct(type, v, types);
  if (type.endsWith("[]")) {
    if (!Array.isArray(v)) throw new Error("not an array");
    return hashBytes(v.flatMap((x) => encodeValue(type.slice(0, -2), x, types)));
  }
  if (type === "string") return hashBytes([...new TextEncoder().encode(String(v))]);
  if (type === "bytes") return hashBytes(hexBytes(v));
  if (type === "bool") return word(v === true || v === "true" ? 1n : 0n);
  const bn = /^bytes(\d+)$/.exec(type);
  if (bn) { const b = hexBytes(v); if (b.length !== Number(bn[1])) throw new Error("wrong length"); return [...b, ...new Array(32 - b.length).fill(0)]; }
  if (type === "address") { if (!isAddress(String(v))) throw new Error("not an address"); return word(BigInt(String(v))); }
  const un = /^uint(\d+)$/.exec(type);
  if (un) { const n = BigInt(String(v)); if (n < 0n || n >= 1n << BigInt(un[1])) throw new Error("out of range"); return word(n); }
  // a signed integer (RATING_SET's value): two's complement over the whole word
  const sn = /^int(\d+)$/.exec(type);
  if (sn) { const n = BigInt(String(v)), lim = 1n << BigInt(Number(sn[1]) - 1); if (n < -lim || n >= lim) throw new Error("out of range"); return word(n < 0n ? (1n << 256n) + n : n); }
  throw new Error(`type ${type}`);
}
function hashStruct(type, data, types) {
  if (!data || typeof data !== "object") throw new Error("not a struct");
  const enc = hashBytes([...new TextEncoder().encode(encodeTypeOf(type, types))]);
  for (const f of types[type]) enc.push(...encodeValue(f.type, data[f.name], types));
  return hashBytes(enc);
}
// EIP-712's hashStruct of `data` as struct `type`, `structs` its types as
// [[name, type]] lists (as TX_TYPES gives them): what a proposal's
// actionHash is of its action (P61 N3.9). "0x" and 64 hex digits, or null
// when the data can't be hashed.
export function structHashOf(type, data, structs) {
  try {
    const types = Object.fromEntries(Object.entries(structs).map(([k, v]) => [k, v.map(([name, t]) => ({ name, type: t }))]));
    return "0x" + hashStruct(type, data, types).map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch (_) { return null; }
}
// Returns "0x" and 64 hex digits, or null when the data can't be hashed.
export function eip712Digest(typed) {
  try {
    const types = typed.types;
    const dom = hashStruct("EIP712Domain", typed.domain, types), msg = hashStruct(typed.primaryType, typed.message, types);
    return "0x" + keccak256([0x19, 0x01, ...dom, ...msg]);
  } catch (_) { return null; }
}
const ZERO_ADDRESS = "0x" + "0".repeat(40);
// An address as a 32-byte word: 12 zero bytes, then the address, as
// BALANCE_TRANSFER's recipient and the header's keyId carry it (P61 1.3).
export const addressWord = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
// ObjectId = H("6529.ObjectId.v1", bytes32 txId, uint32 sub, uint16 kind):
// an object a transaction creates. A 6529 NFT receipt (rule version 12) is
// ObjectId(txId, k, 0x1713), the k-th its transaction opens, from 1 in its
// body's order.
const OBJECT_TAG = hashBytes([..."6529.ObjectId.v1"].map((ch) => ch.charCodeAt(0)));
export const objectId = (txId, sub, kind) => "0x" + keccak256([...OBJECT_TAG, ...hexBytes(txId), ...word(BigInt(sub)), ...word(BigInt(kind))]);
export const receiptId = (txId, k) => objectId(txId, k, 0x1713);
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const isZero32 = (x) => same(x, ZERO32);
// A field above 32 bits arrives as a decimal string, as wallets take them
// (the node's API): a JSON number there could have lost digits on the way.
const big = (x) => { try { return units(x); } catch (_) { return null; } };
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => list[i] && list[i].name === n && list[i].type === t);
// A message part with a key its type doesn't name: a wallet may show it, or
// a later reader may trust it, so the page refuses it.
const strayFields = (obj, want) => !!obj && typeof obj === "object" && Object.keys(obj).some((k) => !want.some(([n]) => n === k));

// ---------------------------------------------------------------- the transfer's draft
// The EIP-712 types of BALANCE_TRANSFER at opVersion 1 (P40 10.1, P28 7.1),
// in the order the chain hashes them.
// The least work a transfer may claim under rule version 1 (P61 1.3 at
// the draft, after the read re-price): it covers a fresh recipient and the
// sender's first transaction. The node says the current value in /chain's
// fees.transfer_max_work, since a later rule version can change it; this
// one is used only when it doesn't.
export const MAX_TRANSFER_WORK = 185_300n;
// The chain's longest validity window, row 6's maxValidityMs: a day. The
// node's draft never starts more than that before its end.
export const MAX_WINDOW_MS = 86_400_000n;
// The main network's values, so a misconfigured node can't pass its own
// check there. NETWORK_ID is the live chain's, 6529-chain-1's: the
// networkId line of crates/chain-node/genesis/genesis.hashes, chain-tx's
// NETWORK_ID_CHAIN_1. 6529-validator-2's ID is the daily network's, never
// the chain's. The registryDomain is the main family's, chain-tx's
// consensus::registry_domain(), which a node's genesis check requires of
// the chain (P53 3.1). tools/chain16.test.mjs reads both from those files.
export const MAINNET_NETWORK_ID = "0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf";
export const MAINNET_REGISTRY_DOMAIN = "0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0";
export const TX_HEADER = [["ruleVersion", "uint32"], ["principal", "bytes32"], ["keyType", "uint8"], ["keyId", "bytes32"], ["authRef", "bytes32"], ["nonceLane", "uint32"], ["nonce", "uint64"], ["notBefore", "uint64"], ["expiresAt", "uint64"], ["ethRefNumber", "uint64"], ["ethRefHash", "bytes32"], ["feeMode", "uint8"], ["sponsorRef", "bytes32"], ["maxFee", "uint128"], ["maxWork", "uint64"], ["tipPerRU", "uint128"]];
export const TRANSFER_BODY = [["assetId", "bytes32"], ["amount", "uint128"], ["recipientKind", "uint8"], ["recipient", "bytes32"], ["memo", "bytes32"]];
// The domain every draft of the chain names: chain-tx's EIP712Domain.
export const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];

// ---------------------------------------------------------------- the chain's transaction types
// Every operation chain-tx's schema table writes a transaction type for,
// with its EIP-712 types (crates/chain-tx/src/schema.rs; P40 3.2, P61
// 1.9-1.17, rule version 9's wallet rules, rule version 10's rows and rule
// version 11's claims, fee sponsors and escrow):
// each one's code, primary type, body fields in order, the structs the
// body reaches, and the body fields that are optional (absent is zero
// there, so a draft request may give null). One table for every page that
// checks a draft before anything signs it (wallet-api.js rebuildDraft, the
// one whole draft check): the Wallet tab, Sign a request, the Identity
// page and every family screen. It is the chain's types, not a list of
// what the app offers: GET ops and each family's entries decide that.
// tools/txtypes312.test.mjs holds it to schema.rs in both directions; a
// branch that adds an operation to schema.rs adds its row here in the
// same commit.
// tools/walletdraft311.test.mjs reads the money screens' rows against
// schema.rs too. escrow.js's checkEscrowDraft checks escrow, sponsor and
// held-transfer drafts; they don't go through the whole draft check.
export const POLICY_STRUCTS = { PolicyMember: [["kind", "uint8"], ["id", "bytes32"]], PolicyNode: [["class", "uint8"], ["op", "uint8"], ["inputs", "uint8[]"], ["arg", "bytes"]] };
const POLICY_FIELDS = [["version", "uint8"], ["members", "PolicyMember[]"], ["nodes", "PolicyNode[]"]];
// Policy version 2's (rule version 9): Policy's three, then the daily
// limit, the recovery delay and the solo stop.
const POLICY2_FIELDS = [...POLICY_FIELDS, ["dailyLimit", "uint128"], ["recoveryDelayDays", "uint16"], ["soloStop", "uint8"]];
// The structs bodies name, as schema.rs's registry writes them.
const GROUP_REF = { GroupRef: [["groupId", "bytes32"], ["version", "uint32"]] };
const SCOPE_STRUCT = { Scope: [["objectKind", "uint16"], ["objectId", "bytes32"]] };
const BUDGET_STRUCT = { BudgetLimit: [["kind", "uint8"], ["assetId", "bytes32"], ["limit", "uint128"]] };
const GROUP_STRUCTS = { Clause: [["metric", "uint8"], ["category", "bytes32"], ["rater", "bytes32"], ["min", "int64"], ["max", "int64"]], Member: [["kind", "uint8"], ["value", "bytes32"]] };
const DECISION_CONFIG = {
  DecisionConfig: [["kind", "uint8"], ["creditSource", "uint8"], ["creditParam", "bytes32"], ["creditor", "bytes32"], ["creditScope", "uint8"], ["creditMode", "uint8"],
    ["minVote", "int64"], ["maxVote", "int64"], ["perEntryCap", "uint64"], ["participationStart", "uint64"], ["participationEnd", "uint64"], ["votingStart", "uint64"],
    ["votingEnd", "uint64"], ["firstResult", "uint64"], ["gaps", "uint64[]"], ["rolling", "bool"], ["scheduleEnd", "uint64"], ["timeLock", "uint64"],
    ["winnersPerResult", "uint8"], ["maxEntriesPerAuthor", "uint8"], ["outcomeTemplateHash", "bytes32"], ["ballots", "uint8"], ["threshold", "int64"], ["holdMs", "uint64"], ["maxWinners", "uint32"]],
};
// The optional fields inside structs (schema.rs `opt`), by struct: absent
// is zero there too.
export const STRUCT_OPTIONAL = { DecisionConfig: ["creditor"], BalanceTransferBody: ["memo"] };
// A delegation record's key, and a rating's seven fields (RATING_SET's
// body, PTDH_RATE's first seven).
const DELEGATION_KEY = [["scope", "uint8"], ["holder", "bytes32"], ["collection", "address"], ["delegate", "address"], ["useCase", "uint16"], ["allTokens", "uint8"], ["tokenId", "bytes32"]];
const RATING_FIELDS = [["matter", "uint8"], ["targetKind", "uint8"], ["target", "bytes32"], ["category", "bytes32"], ["categoryName", "string"], ["value", "int64"], ["priorVersion", "uint64"]];
const HUB_GROUPS = [["readGroup", "GroupRef"], ["postGroup", "GroupRef"], ["adminGroup", "GroupRef"]];
const DECISION_GROUPS = [["submitGroup", "GroupRef"], ["voteGroup", "GroupRef"]];
const LISTING = [["offers", "uint8"], ["classes", "uint8"], ["docCid", "bytes"], ["docHash", "bytes32"]];
const SERVING_GRANT_FIELDS = [["account", "address"], ["authVersion", "uint64"], ["keys", "bytes32[]"], ["keyProofs", "bytes[]"], ["keyCount", "uint8"], ["postBefore", "uint64"]];
// The 6529 NFT's structs WORK_CREATE's body names (schema.rs, catalogue NF1).
const NFT_RIGHTS = [["basis", "uint8"], ["licensor", "bytes32"], ["fromMs", "uint64"], ["toMs", "uint64"], ["instrument", "bytes32"], ["grants", "uint32"], ["widenMask", "uint16"]];
const NFT_POWER_TERM = [["power", "uint8"], ["holder", "uint8"], ["rule", "uint8"]];
const NFT_SHARE = [["recipientKind", "uint8"], ["recipient", "bytes32"], ["bps", "uint16"]];
// The market's fee, a maker's or a taker's (schema.rs Fee).
const MARKET_FEE = [["recipient", "bytes32"], ["bps", "uint16"], ["flat", "uint128"]];
export const TX_TYPES = {
  IDENTITY_CREATE: { op: 0x0101, primary: "IdentityCreate", body: [["legacyId", "bytes16"], ["handle", "string"], ["profileDocCid", "bytes"]], optional: ["legacyId"] },
  HANDLE_CLAIM: { op: 0x0103, primary: "HandleClaim", body: [["handle", "string"], ["expectedCurrent", "string"]] },
  POLICY_SET: { op: 0x0105, primary: "PolicySet", body: POLICY_FIELDS, structs: POLICY_STRUCTS },
  RECOVERY_START: { op: 0x0106, primary: "RecoveryStart", body: POLICY_FIELDS, structs: POLICY_STRUCTS },
  SHARED_CREATE: { op: 0x010a, primary: "SharedCreate", body: POLICY_FIELDS, structs: POLICY_STRUCTS },
  POLICY_CANCEL: { op: 0x010b, primary: "PolicyCancel", body: [["kind", "uint8"], ["proposalId", "bytes32"]] },
  IDENTITY_JOIN: { op: 0x010f, primary: "IdentityJoin", body: [["wallet", "address"]] },
  IDENTITY_REMOVE: { op: 0x0110, primary: "IdentityRemove", body: [["wallet", "address"]] },
  DELEGATION_SET: { op: 0x0120, primary: "DelegationSet", body: [["collection", "address"], ["delegate", "address"], ["useCase", "uint16"], ["allTokens", "uint8"], ["tokenId", "bytes32"], ["expiry", "uint64"]] },
  DELEGATION_REVOKE: { op: 0x0121, primary: "DelegationRevoke", body: [["scope", "uint8"], ["holder", "bytes32"], ["collection", "address"], ["delegate", "address"], ["useCase", "uint16"], ["allTokens", "uint8"], ["tokenId", "bytes32"]] },
  WALLET_LOCK: { op: 0x0140, primary: "WalletLock", body: [["action", "uint8"]] },
  CAPABILITY_REVOKE: { op: 0x0303, primary: "CapabilityRevoke", body: [["grantId", "bytes32"], ["expectedVersion", "uint32"], ["p2pSeqCutoff", "uint64"]], optional: ["p2pSeqCutoff"] },
  RATING_SET: { op: 0x0701, primary: "RatingSet", body: RATING_FIELDS },
  BALANCE_TRANSFER: { op: 0x0901, primary: "BalanceTransfer", body: TRANSFER_BODY, optional: ["memo"] },
  // Rule version 10's proposals (proposals.js), signed through rules.js's
  // signFirst on a proposal's own pages, never on Sign a request
  // (SIGN_FIRST_ONLY below).
  PROPOSAL_CREATE: { op: 0x0108, primary: "ProposalCreate", body: [["account", "bytes32"], ["expiresAt", "uint64"], ["opType", "uint16"], ["action", "BalanceTransferBody"]], structs: { BalanceTransferBody: TRANSFER_BODY } },
  PROPOSAL_APPROVE: { op: 0x0109, primary: "ProposalApprove", body: [["proposalId", "bytes32"], ["approvals", "bytes[]"]] },
  // Rule version 10's details and merges (identity.js), schema.rs's rows.
  PROFILE_STATEMENT_SET: { op: 0x0131, primary: "ProfileStatementSet", body: [["slot", "uint8"], ["expectedVersion", "uint32"], ["type", "uint16"], ["contentHash", "bytes32"]] },
  PROFILE_STATEMENT_REMOVE: { op: 0x0132, primary: "ProfileStatementRemove", body: [["slot", "uint8"], ["expectedVersion", "uint32"]] },
  IDENTITY_MERGE: { op: 0x0113, primary: "IdentityMerge", body: [["from", "bytes32"], ["keepHandle", "uint8"], ["maxUnits", "uint16"]] },
  IDENTITY_MERGE_STEP: { op: 0x0114, primary: "IdentityMergeStep", body: [["into", "bytes32"], ["maxUnits", "uint16"]] },
  PROPOSAL_EXECUTE: { op: 0x010c, primary: "ProposalExecute", body: [["proposalId", "bytes32"], ["repReads", "RepRead[]"]], structs: { RepRead: [["node", "uint8"], ["approver", "uint32"]] } },
  // The rest of schema.rs's rows (3 Dec): every operation it writes a type
  // for, so every family screen checks its drafts against this one table.
  PROFILE_REPLACE: { op: 0x0102, primary: "ProfileReplace", body: [["expectedVersion", "uint32"], ["docCid", "bytes"]] },
  IDENTITY_EXIT: { op: 0x0112, primary: "IdentityExit", body: [["from", "bytes32"]] },
  DELEGATION_MANAGER_SET: { op: 0x0122, primary: "DelegationManagerSet", body: [...DELEGATION_KEY, ["expiry", "uint64"]] },
  DELEGATION_MANAGER_REVOKE: { op: 0x0123, primary: "DelegationManagerRevoke", body: DELEGATION_KEY },
  DELEGATION_RENOUNCE: { op: 0x0124, primary: "DelegationRenounce", body: DELEGATION_KEY },
  HANDLE_RELEASE: { op: 0x0130, primary: "HandleRelease", body: [["expectedCurrent", "string"]] },
  NONCE_SKIP: { op: 0x0201, primary: "NonceSkip", body: [["keyId", "bytes32"], ["lane", "uint32"], ["newNext", "uint64"]] },
  CAPABILITY_GRANT: {
    op: 0x0301, primary: "CapabilityGrant", structs: { ...SCOPE_STRUCT, ...BUDGET_STRUCT },
    body: [["granteeKind", "uint8"], ["grantee", "bytes32"], ["granteeKeyType", "uint8"], ["granteePublicKey", "bytes"], ["ops", "uint16[]"], ["flags", "uint16"], ["scopes", "Scope[]"], ["budgets", "BudgetLimit[]"], ["notBefore", "uint64"], ["expiresAt", "uint64"], ["acceptMode", "uint8"]],
  },
  GROUP_CREATE: {
    op: 0x0401, primary: "GroupCreate", structs: GROUP_STRUCTS, optional: ["controller", "defHash"],
    body: [["controller", "bytes32"], ["visibility", "uint8"], ["defHash", "bytes32"], ["predicateMode", "uint8"], ["clauses", "Clause[]"], ["includes", "Member[]"], ["excludes", "Member[]"]],
  },
  GROUP_REPLACE: {
    op: 0x0402, primary: "GroupReplace", structs: GROUP_STRUCTS, optional: ["newController", "defHash"],
    body: [["groupId", "bytes32"], ["expectedVersion", "uint32"], ["newController", "bytes32"], ["defHash", "bytes32"], ["predicateMode", "uint8"], ["clauses", "Clause[]"], ["includes", "Member[]"], ["excludes", "Member[]"]],
  },
  ROLE_GRANT: { op: 0x0403, primary: "RoleGrant", body: [["scopeId", "bytes32"], ["role", "uint8"], ["member", "bytes32"], ["expiresAt", "uint64"], ["expectedVersion", "uint32"]] },
  ROLE_REVOKE: { op: 0x0404, primary: "RoleRevoke", body: [["scopeId", "bytes32"], ["role", "uint8"], ["member", "bytes32"], ["expectedVersion", "uint32"]] },
  WAVE_CREATE: { op: 0x0501, primary: "WaveCreate", structs: GROUP_REF, optional: ["controller"], body: [["waveType", "uint8"], ["controller", "bytes32"], ...HUB_GROUPS, ["metadataCid", "bytes"]] },
  WAVE_POLICY_REPLACE: {
    op: 0x0502, primary: "WavePolicyReplace", structs: { ...GROUP_REF, ...DECISION_CONFIG }, optional: ["decisionId", "newController", "decision"],
    body: [["waveId", "bytes32"], ["expectedVersion", "uint32"], ["decisionId", "bytes32"], ["expectedConfigVersion", "uint32"], ["newController", "bytes32"], ...HUB_GROUPS, ...DECISION_GROUPS, ["metadataCid", "bytes"], ["decision", "DecisionConfig"]],
  },
  WAVE_CLOSE: { op: 0x0503, primary: "WaveClose", body: [["waveId", "bytes32"], ["expectedVersion", "uint32"], ["disposition", "uint8"]] },
  MODERATION_DECIDE: {
    op: 0x0504, primary: "ModerationDecide", structs: { SubjectRef: [["subjectId", "bytes32"], ["version", "uint32"]] },
    body: [["waveId", "bytes32"], ["policyVersion", "uint32"], ["action", "uint8"], ["subjects", "SubjectRef[]"], ["reasonHash", "bytes32"], ["until", "uint64"]],
  },
  // P61 "Curation" (proposed): a wave's curations and their entries.
  CURATION_CREATE: {
    op: 0x0505, primary: "CurationCreate", structs: GROUP_REF,
    body: [["waveId", "bytes32"], ["expectedVersion", "uint32"], ["curators", "GroupRef"], ["metadataCid", "bytes"], ["orderKey", "bytes16"]],
  },
  CURATION_REPLACE: {
    op: 0x0506, primary: "CurationReplace", structs: GROUP_REF,
    body: [["curationId", "bytes32"], ["expectedVersion", "uint32"], ["curators", "GroupRef"], ["metadataCid", "bytes"], ["orderKey", "bytes16"]],
  },
  CURATION_CLOSE: { op: 0x0507, primary: "CurationClose", body: [["curationId", "bytes32"], ["expectedVersion", "uint32"]] },
  CURATION_ENTRY_SET: {
    op: 0x0508, primary: "CurationEntrySet",
    body: [["curationId", "bytes32"], ["expectedCurationVersion", "uint32"], ["itemId", "bytes32"], ["act", "uint8"], ["expectedVersion", "uint32"], ["orderKey", "bytes16"]],
  },
  WAVE_PAUSE_SET: { op: 0x0601, primary: "WavePauseSet", body: [["decisionId", "bytes32"], ["expectedConfigVersion", "uint32"], ["pauseId", "uint32"], ["expectedPauseVersion", "uint32"], ["start", "uint64"], ["end", "uint64"], ["reason", "uint16"]] },
  WAVE_PAUSE_REMOVE: { op: 0x0602, primary: "WavePauseRemove", body: [["decisionId", "bytes32"], ["pauseId", "uint32"], ["expectedPauseVersion", "uint32"]] },
  DECISION_OPEN: { op: 0x0603, primary: "DecisionOpen", body: [["decisionId", "bytes32"], ["expectedConfigVersion", "uint32"], ["workCreditAU", "uint128"], ["workFundTokens", "uint128"]] },
  SUBMISSION_CREATE: { op: 0x0604, primary: "SubmissionCreate", body: [["decisionId", "bytes32"], ["expectedConfigVersion", "uint32"], ["manifestHash", "bytes32"], ["contentCid", "bytes"]] },
  SUBMISSION_WITHDRAW: { op: 0x0605, primary: "SubmissionWithdraw", body: [["entryId", "bytes32"], ["expectedVersion", "uint32"]] },
  VOTE_SET: { op: 0x0606, primary: "VoteSet", body: [["decisionId", "bytes32"], ["expectedConfigVersion", "uint32"], ["entryId", "bytes32"], ["amount", "int64"], ["priorVoteVersion", "uint64"], ["budgetScope", "uint8"]] },
  POLL_CREATE: {
    op: 0x0607, primary: "PollCreate",
    body: [["waveId", "bytes32"], ["optionsHash", "bytes32"], ["optionCount", "uint8"], ["maxChoices", "uint8"], ["closeTime", "uint64"], ["minTdh", "uint64"], ["onlyPosters", "bool"], ["snapshotDay", "uint32"]],
  },
  POLL_BALLOT_SET: { op: 0x0608, primary: "PollBallotSet", body: [["pollId", "bytes32"], ["selection", "uint32"], ["priorVersion", "uint32"], ["wallet", "address"]] },
  SETTLEMENT_REQUEST: { op: 0x0609, primary: "SettlementRequest", body: [["decisionId", "bytes32"], ["occurrence", "uint32"], ["maxEntries", "uint16"]] },
  VOTE_RELEASE: { op: 0x060a, primary: "VoteRelease", body: [["decisionId", "bytes32"], ["voter", "bytes32"]] },
  SUBMISSION_EDIT: { op: 0x060c, primary: "SubmissionEdit", body: [["entryId", "bytes32"], ["expectedVersion", "uint32"], ["manifestHash", "bytes32"], ["contentCid", "bytes"]] },
  DECISION_CREATE: {
    op: 0x0610, primary: "DecisionCreate", structs: { ...GROUP_REF, ...DECISION_CONFIG },
    body: [["waveId", "bytes32"], ["expectedVersion", "uint32"], ...DECISION_GROUPS, ["metadataCid", "bytes"], ["decision", "DecisionConfig"]],
  },
  DECISION_ARCHIVE: { op: 0x0611, primary: "DecisionArchive", body: [["decisionId", "bytes32"], ["expectedConfigVersion", "uint32"], ["disposition", "uint8"]] },
  // the decision export (rule version 18, P61 1.28): where a decision's
  // results go on Ethereum. A bound wallet of the wave's controller signs
  // it. No page here builds
  // it yet, and Sign a request doesn't take it (cosign.js REQUEST_OPS).
  DECISION_EXPORT_SET: {
    op: 0x060b, primary: "DecisionExportSet",
    body: [["waveId", "bytes32"], ["decisionId", "bytes32"], ["expectedExportVersion", "uint32"], ["exportLine", "address"], ["exportNoticeSec", "uint32"], ["exportWindowSec", "uint32"]],
  },
  PTDH_GRANT: {
    op: 0x0801, primary: "PtdhGrant",
    structs: { GrantScope: [["flags", "uint8"], ["categories", "bytes32[]"], ["repWaves", "bytes32[]"], ["waves", "bytes32[]"], ["decisions", "bytes32[]"]], PtdhGrantee: [["kind", "uint8"], ["id", "bytes32"]] },
    body: [["scope", "GrantScope"], ["endDay", "uint32"], ["grantees", "PtdhGrantee[]"], ["amounts", "uint64[]"]],
  },
  PTDH_REVOKE: { op: 0x0802, primary: "PtdhRevoke", body: [["grantIds", "bytes32[]"]] },
  PTDH_END_SET: { op: 0x0803, primary: "PtdhEndSet", body: [["grantId", "bytes32"], ["endDay", "uint32"]] },
  PTDH_RATE: { op: 0x0804, primary: "PtdhRate", body: [...RATING_FIELDS, ["grantId", "bytes32"]] },
  // Taking in money sent to a wallet before it ever signed (rule version
  // 11, P61 "Held transfers from addresses"): a set of 1 to 16 IDs,
  // ascending.
  PENDING_CLAIM: { op: 0x0903, primary: "PendingClaim", body: [["pendingIds", "bytes32[]"]] },
  AWARD_DELIVERY_SET: { op: 0x0904, primary: "AwardDeliverySet", body: [["mode", "uint8"]] },
  AWARD_CLAIM: { op: 0x0905, primary: "AwardClaim", body: [["amount", "uint128"], ["maxCredits", "uint16"]] },
  // Paying up to 32 addresses in one transaction (rule version 18, P61
  // "Batch payments"; batch.js keeps its screen)
  BATCH_TRANSFER: { op: 0x0909, primary: "BatchTransfer", structs: { BatchOutput: [["to", "address"], ["amount", "uint128"]] }, body: [["assetId", "bytes32"], ["outputs", "BatchOutput[]"]] },
  // P61 "Fee sponsors: rule version 11" as schema.rs writes them now
  FEE_SPONSOR_SET: {
    op: 0x0a01, primary: "FeeSponsorSet", structs: { Member: GROUP_STRUCTS.Member },
    body: [["beneficiaries", "Member[]"], ["ops", "uint16[]"], ["perActionCap", "uint128"], ["perBeneficiaryCap", "uint128"], ["totalCap", "uint128"],
      ["perBeneficiaryDayCap", "uint128"], ["perBeneficiaryDayFailCap", "uint128"], ["flags", "uint8"], ["expiresAt", "uint64"]],
  },
  FEE_SPONSOR_REVOKE: { op: 0x0a02, primary: "FeeSponsorRevoke", body: [["allowanceId", "bytes32"]] },
  // P61 "Escrow: rule version 11": P24's five operations (escrow.js keeps
  // their screens)
  ESCROW_CREATE: {
    op: 0x0b01, primary: "EscrowCreate", structs: { EscrowPayout: [["rank", "uint8"], ["payee", "address"], ["amount", "uint128"]] },
    body: [["template", "uint16"], ["assetId", "bytes32"], ["target", "uint128"], ["initialAmount", "uint128"], ["controllerKind", "uint8"], ["controller", "bytes32"],
      ["decisionId", "bytes32"], ["resultTime", "uint64"], ["deadline", "uint64"], ["refundTo", "address"], ["payouts", "EscrowPayout[]"]],
  },
  ESCROW_FUND: { op: 0x0b02, primary: "EscrowFund", body: [["escrowId", "bytes32"], ["amount", "uint128"]] },
  ESCROW_RELEASE: { op: 0x0b03, primary: "EscrowRelease", body: [["escrowId", "bytes32"]] },
  ESCROW_REFUND: { op: 0x0b04, primary: "EscrowRefund", body: [["escrowId", "bytes32"]] },
  ESCROW_CANCEL: { op: 0x0b05, primary: "EscrowCancel", body: [["escrowId", "bytes32"]] },
  // the decision export and the delivery jobs (rule version 18, P61 1.31):
  // a decision's result queued for Ethereum, and the rewards for carrying
  // an item there. A wallet signs each. No page here builds them yet, and Sign a request
  // doesn't take them (cosign.js REQUEST_OPS).
  DECISION_EXPORT: { op: 0x0d09, primary: "DecisionExport", body: [["decisionId", "bytes32"], ["D", "uint64"]] },
  DELIVERY_JOB_FUND: { op: 0x0d0a, primary: "DeliveryJobFund", body: [["index", "uint64"], ["startAmount", "uint128"], ["maxAmount", "uint128"], ["riseSec", "uint32"]] },
  DELIVERY_FEE_CLAIM: { op: 0x0d0b, primary: "DeliveryFeeClaim", body: [["jobId", "bytes32"]] },
  DELIVERY_JOB_SETTLE: { op: 0x0d0c, primary: "DeliveryJobSettle", body: [["jobId", "bytes32"]] },
  // 6529 AI's part A, the model list (rule version 12), schema.rs's rows
  // (models.js keeps their screens). A listing names AuditRef, the struct
  // of its auditRef list (schema.rs: at most MAX_AUDIT_REFS, 1).
  MODEL_REGISTER: {
    op: 0x1001, primary: "ModelRegister",
    structs: { AuditRef: [["intFilesRoot", "bytes32"], ["intSpecSha256", "bytes32"], ["intrefBuild", "bytes32"], ["commitScheme", "uint16"], ["proverConfigRoot", "bytes32"], ["maxContext", "uint32"], ["decodeModes", "uint8"], ["proofKinds", "uint16[]"]] },
    body: [["kind", "uint8"], ["inputs", "uint8"], ["outputs", "uint16"], ["filesCid", "bytes"], ["cidProfile", "uint8"], ["filesRoot", "bytes32"], ["totalBytes", "uint64"], ["licenseId", "uint16"], ["licenseClass", "uint8"], ["conditions", "uint32"],
      ["engines", "uint16"], ["manifestCid", "bytes"], ["manifestSha256", "bytes32"], ["baseModelId", "bytes32"], ["relation", "uint8"], ["auditRef", "AuditRef[]"]],
  },
  MODEL_WITHDRAW: { op: 0x1002, primary: "ModelWithdraw", body: [["modelId", "bytes32"]] },
  // 6529 AI's paid channels (rule version 15), schema.rs's rows: each
  // signature at most 65 bytes (schema.rs, ai_channels::SIG_MAX)
  CHANNEL_OPEN: {
    op: 0x1010, primary: "ChannelOpen",
    body: [["provider", "bytes32"], ["amount", "uint128"], ["expiresAt", "uint64"], ["keyType", "uint8"], ["key", "bytes32"]],
  },
  CHANNEL_CLAIM: {
    op: 0x1012, primary: "ChannelClaim",
    body: [["channelId", "bytes32"], ["cumulative", "uint128"], ["increase", "uint128"], ["seq", "uint64"], ["lastReceipt", "bytes32"], ["issuedAt", "uint64"], ["signature", "bytes"]],
  },
  CHANNEL_CLOSE_COOP: {
    op: 0x1013, primary: "ChannelCloseCoop",
    body: [["channelId", "bytes32"], ["finalPaid", "uint128"], ["payerSig", "bytes"], ["providerSig", "bytes"], ["validUntil", "uint64"]],
  },
  // founder-run champions (rule version 17), schema.rs's rows: the consent
  // at most 65 bytes, a store root's CID at most 64 (chain-tx champions.rs)
  CHAMPION_CREATE: {
    op: 0x1101, primary: "ChampionCreate",
    body: [["champion", "bytes32"], ["charterHash", "bytes32"], ["dailyOutCap", "uint128"], ["consent", "bytes"]],
  },
  STORE_ROOT_SET: {
    op: 0x1134, primary: "StoreRootSet",
    body: [["store", "uint8"], ["flags", "uint8"], ["version", "uint32"], ["cid", "bytes"], ["sizeBytes", "uint64"]],
  },
  CHAMPION_UPDATE: {
    op: 0x1135, primary: "ChampionUpdate",
    body: [["champion", "bytes32"], ["fields", "uint8"], ["charterHash", "bytes32"], ["dailyOutCap", "uint128"], ["paused", "uint8"]],
  },
  // rule version 18's champion key creation: its first operation, the
  // founder's release of its champion; the founder signs it, as CHAMPION_UPDATE
  CHAMPION_RELEASE: {
    op: 0x1137, primary: "ChampionRelease",
    body: [["champion", "bytes32"]],
  },
  PROVIDER_REGISTER: { op: 0x1004, primary: "ProviderRegister", body: [...LISTING, ["contact", "bytes[]"]] },
  PROVIDER_UPDATE: { op: 0x1005, primary: "ProviderUpdate", body: [["expectedVersion", "uint32"], ...LISTING, ["pause", "uint8"], ["contact", "bytes[]"]] },
  // A variant body (schema.rs SERVING_GRANT_CASES): each case is its own
  // primary type, case 1 the row's; a draft request names its case
  // (`variantCase`, 1 when none).
  SERVING_GRANT: {
    op: 0x1009, primary: "ServingGrantPost", body: [...SERVING_GRANT_FIELDS, ["anchorEpoch", "uint64"], ["anchorMix", "bytes32"], ["signature", "bytes"]],
    cases: { 2: { primary: "ServingGrantOwn", body: [...SERVING_GRANT_FIELDS, ["postBeforeSeconds", "uint64"]] } },
  },
  // Rule version 12's created assets (P61 1.18) and the 6529 NFT's basic
  // types and held sends (1.22), schema.rs's rows: assets.js and nft.js
  // sign them through the one draft check.
  ASSET_CREATE: {
    op: 0x1401, primary: "AssetCreate",
    body: [["symbol", "string"], ["decimals", "uint8"], ["cap", "uint128"], ["supplyMode", "uint8"], ["initialSupply", "uint128"], ["metadataCid", "bytes"]],
  },
  ASSET_MINT: { op: 0x1402, primary: "AssetMint", body: [["assetId", "bytes32"], ["amount", "uint128"], ["recipientKind", "uint8"], ["recipient", "bytes32"]] },
  ASSET_BURN: { op: 0x1403, primary: "AssetBurn", body: [["assetId", "bytes32"], ["amount", "uint128"]] },
  COLLECTION_CREATE: { op: 0x1405, primary: "CollectionCreate", body: [["conservationTier", "uint8"], ["delayDays", "uint8"], ["bans", "uint8[]"], ["metadataCid", "bytes"]] },
  WORK_CREATE: {
    op: 0x1407, primary: "WorkCreate", structs: { Rights: NFT_RIGHTS, PowerTerm: NFT_POWER_TERM, Share: NFT_SHARE },
    body: [["collectionId", "bytes32"], ["hasController", "uint8"], ["creators", "bytes32[]"], ["contentRoot", "bytes32"], ["manifestHash", "bytes32"], ["contentCid", "bytes"],
      ["storageGrade", "uint8"], ["mutability", "uint8"], ["conservationTier", "uint8"], ["floor", "uint16"], ["rights", "Rights"], ["powers", "PowerTerm[]"],
      ["delayDays", "uint8"], ["primarySplit", "Share[]"], ["resaleSplit", "Share[]"], ["noExport", "uint8"], ["reEditionOf", "bytes32"]],
  },
  NFT_MINT: {
    op: 0x1408, primary: "NftMint", structs: { MintEntry: [["recipientKind", "uint8"], ["recipient", "bytes32"], ["quantity", "uint64"]] },
    body: [["workId", "bytes32"], ["classIndex", "uint8"], ["mints", "MintEntry[]"], ["pay", "uint128"], ["resultTime", "uint64"], ["awardIndex", "uint32"]],
  },
  NFT_TRANSFER: {
    op: 0x1409, primary: "NftTransfer",
    body: [["workId", "bytes32"], ["classIndex", "uint8"], ["serial", "uint64"], ["quantity", "uint64"], ["recipientKind", "uint8"], ["recipient", "bytes32"], ["asReceipt", "uint8"], ["fee", "uint128"]],
  },
  NFT_BURN: { op: 0x140a, primary: "NftBurn", body: [["workId", "bytes32"], ["classIndex", "uint8"], ["serial", "uint64"], ["quantity", "uint64"]] },
  CREATOR_ACCEPT: { op: 0x1410, primary: "CreatorAccept", body: [["workId", "bytes32"], ["manifestHash", "bytes32"], ["classCount", "uint8"], ["floor", "uint16"], ["accept", "uint8"]] },
  CLASS_ADD: {
    op: 0x1411, primary: "ClassAdd",
    structs: { ResaleTerms: [["base", "uint8"], ["rateBps", "uint16"], ["priceRateBps", "uint16"], ["minPerSale", "uint128"], ["maxPerSale", "uint128"], ["termEndMs", "uint64"]] },
    body: [["workId", "bytes32"], ["role", "uint8"], ["variation", "uint8"], ["supplyRule", "uint8"], ["cap", "uint64"], ["startMs", "uint64"], ["endMs", "uint64"], ["decisionId", "bytes32"],
      ["unitsPerAward", "uint64"], ["numbering", "uint8"], ["binding", "uint8"], ["saleHandler", "uint8"], ["price", "uint128"], ["giftRule", "uint8"], ["giftFee", "uint128"],
      ["saleFloor", "uint128"], ["resale", "ResaleTerms"], ["perMintMax", "uint32"]],
  },
  RECEIPT_ACCEPT: { op: 0x1413, primary: "ReceiptAccept", body: [["receiptId", "bytes32"], ["fee", "uint128"]] },
  // Rule version 18's content changes (P61 "6529 NFT content changes: rule
  // version 18"), schema.rs's rows, so the whole draft check knows them.
  POWER_RENOUNCE: { op: 0x1406, primary: "PowerRenounce", body: [["objectKind", "uint8"], ["objectId", "bytes32"], ["power", "uint8"], ["creator", "uint8"]] },
  CONTENT_SET: { op: 0x140b, primary: "ContentSet", body: [["workId", "bytes32"], ["act", "uint8"], ["manifestHash", "bytes32"], ["contentRoot", "bytes32"], ["contentCid", "bytes"], ["noteHash", "bytes32"]] },
  POWER_CANCEL: { op: 0x1415, primary: "PowerCancel", body: [["objectKind", "uint8"], ["objectId", "bytes32"], ["slot", "uint8"], ["index", "uint8"], ["creator", "uint8"]] },
  CONTENT_ACCEPT: { op: 0x1430, primary: "ContentAccept", body: [["workId", "bytes32"], ["classIndex", "uint8"], ["serial", "uint64"], ["version", "uint32"]] },
  // Rule version 14's 6529 NFT market (P61 1.23), schema.rs's rows:
  // market.js signs them through the one draft check.
  ORDER_CREATE: {
    op: 0x140c, primary: "OrderCreate", structs: { Fee: MARKET_FEE },
    body: [["side", "uint8"], ["workId", "bytes32"], ["classIndex", "uint8"], ["serial", "uint64"], ["quantity", "uint64"], ["unitPrice", "uint128"], ["endUnitPrice", "uint128"],
      ["payAsset", "bytes32"], ["startMs", "uint64"], ["expiresMs", "uint64"], ["taker", "bytes32"], ["makerFee", "Fee"], ["bind", "bytes32"], ["minKeep", "uint128"]],
  },
  ORDER_CANCEL: {
    op: 0x140d, primary: "OrderCancel", structs: { OrderCancelEntry: [["form", "uint8"], ["ref", "bytes32"], ["startMs", "uint64"], ["expiresMs", "uint64"]] },
    body: [["orders", "OrderCancelEntry[]"]],
  },
  ORDER_FILL: {
    op: 0x140e, primary: "OrderFill", structs: { Fee: MARKET_FEE },
    body: [["orderRef", "bytes32"], ["quantity", "uint64"], ["serial", "uint64"], ["limit", "uint128"], ["takerFee", "Fee"], ["signed", "bytes"], ["coSigs", "bytes[]"]],
    optional: ["signed"],
  },
};
// A proposal's steps (rule version 10) are signed on their proposal's own
// pages (proposals.js, through rules.js's signFirst), which show what they
// pay from the signed bytes. Sign a request (cosign.js) shows none of that,
// so it signs none of them, and neither does wallet-api.js's checkDescribed.
export const SIGN_FIRST_ONLY = Object.freeze(["PROPOSAL_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"]);
// opVersion 2 (rule version 9's wallet rules): `<Name>2`, whose body is
// `<Name>2Body`. RECOVERY_START's adds the signed `starters`. schema.rs's
// IdentityCreate2 is registered for its type hash only, never enabled, so
// it has no row.
// The wallet can relay a committee decision but never sign for a session.
// Keep each version separate, including a ballot and a paid count step.
const champFields = (s) => s.split(" ").map((f) => f.split("/"));
const champId = "championId/bytes32";
const verdict = champFields("champion/bytes32 version/uint32 wake/uint64 index/uint16 kind/uint16 recipient/bytes32 amount/uint128 leaf/bytes32 runner/bytes32 auditor/bytes32 expires/uint64 mandate/uint32 runnerKey/uint16 auditorKey/uint16 runnerSig/bytes auditorSig/bytes");
const actTerms = champFields("asset/bytes32 maxFee/uint128 maxWork/uint64 expiresAt/uint64 tipPerRu/uint128 maxBytes/uint32");
const openFields = [
  ...champFields("phase/uint8 source/bytes32 action/bytes32 policy/bytes32 plan/bytes32 vote/bytes32 cut/bytes32 winner/bytes32 session/bytes32 assignment/bytes32"),
  ...champFields("sessionOrdinal/uint64 sessionStart/uint64 sessionEnd/uint64 opens/uint64 closes/uint64 expires/uint64 issuedAt/uint64 deadline/uint64 mode/uint8 quorumBps/uint16 term/uint32 revision/uint32"),
  ...champFields("committeeSource/bytes32 rosterRoot/bytes32 authorityHeight/uint64 authorityItem/uint32 serviceVerdicts/ChampionActVerdict[] terms/ChampionNetworkFeeTerms bitmap/bytes aggregate/bytes group/bytes32 groupVersion/uint32 excludeShared/bool excludeChampions/bool bound/uint64"),
];
export const CHAMPION_FORMS = [
  { name: "MANDATE_SET", op: 0x110d, version: 2, primary: "MandateSet2", body: [["action", "bytes"]] },
  { name: "KEY_COMMITTEE_RESHARE", op: 0x1112, version: 3, primary: "KeyCommitteeReshare3",
    body: champFields(champId + " term/uint32 revision/uint32 rosterDay/uint32 keyId/bytes32 commitmentsRoot/bytes32 source/bytes32 approval/bytes") },
  { name: "CHAMPION_VOTE", op: 0x1113, version: 1, primary: "ChampionVote", body: champFields("actDigest/bytes32 choice/uint8") },
  { name: "CHAMPION_VOTE", op: 0x1113, version: 2, primary: "ChampionVote2", body: champFields("actDigest/bytes32 cut/bytes32 index/uint64 prior/bytes32") },
  { name: "CHAMPION_FINDING", op: 0x1114, version: 1, primary: "ChampionFinding",
    body: champFields(champId + " action/uint8 source/uint8 actDigest/bytes32 requestId/bytes32 sampleBps/uint16 quantity/uint8 maxCost/uint128 expiresAt/uint64 evidence/bytes") },
  { name: "CHAMPION_ACT", op: 0x1103, version: 4, primary: "ChampionAct4", body: openFields,
    structs: { ChampionActVerdict: verdict, ChampionNetworkFeeTerms: actTerms } },
];

// Decode only the two signed mandate layouts. Keep amounts as integers in
// the asset's smallest units, even when they exceed JavaScript's safe range.
function mandateReview(h, b) {
  const a = b.action.toLowerCase();
  const hex = (i, n = 32) => "0x" + a.slice(2 + i * 2, 2 + (i + n) * 2);
  const num = (i, n) => BigInt(hex(i, n));
  const hire = hex(0, 2) === "0x0101";
  if ((!hire && hex(0, 2) !== "0x0102") || a.length !== 2 + 2 * (hire ? 334 : 174)
      || hex(2) !== MAINNET_NETWORK_ID || hex(34) !== h.principal.toLowerCase()
      || !champNonzero(hex(66)) || !champNonzero(hex(106)) || hex(66) === hex(34)
      || !num(138, 4) || (num(138, 4) === 1n) === champNonzero(hex(142))
      || (!hire && num(138, 4) === 1n)) return null;
  const lines = [
    "Shared wallet " + hex(34) + " under its current money rule. Champion " + hex(66) + ".",
    "Policy " + num(98, 8) + " (" + hex(106) + "). Mandate " + num(138, 4) + ", previous " + hex(142) + ".",
  ];
  if (hire) {
    if (!champNonzero(hex(214)) || !champNonzero(hex(246)) || !num(278, 16) || !num(294, 16)
        || !num(178, 4) || num(178, 4) > num(174, 4) || !champNonzero(hex(182))
        || hex(246) === hex(66) || num(278, 16) > num(294, 16)
        || num(326, 8) <= BigInt(h.notBefore)) return null;
    lines.push(
      "Allow payments only to " + hex(246) + " in asset " + hex(214) + ". No general treasury access.",
      "Including charges, at most " + num(278, 16) + " per payment and " + num(294, 16) + " per UTC day, in smallest units.",
      (num(310, 16) ? "Separate fee limit " + num(310, 16) : "No separate fee limit") + ". Ends before Unix millisecond " + num(326, 8) + ".",
      "Version " + num(174, 4) + ", protected version " + num(178, 4) + ", charter " + hex(182) + ".",
    );
  }
  lines.push(hire ? tr("This replaces the prior mandate without sending money now.") : tr("Future authority ends. Past records remain."));
  return { title: hire ? tr("Grant or renew a limited payment mandate") : tr("Dismiss this Champion’s payment mandate"), lines };
}

function findingReview(b) {
  const action = Number(b.action), source = Number(b.source), bytes = b.evidence.toLowerCase();
  const n = (bytes.length - 2) / 2;
  const hex = (start, end) => "0x" + bytes.slice(2 + 2 * start, 2 + 2 * end);
  const titles = ["", tr("Volunteer to review payments"), tr("Stop volunteering"), tr("Request one optional review"),
    tr("Pay for one more reviewer page"), tr("Cancel this review request"), tr("File a review result")];
  if (!titles[action] || !champNonzero(b.championId)) return null;
  const lines = ["Champion " + b.championId + ". Each action needs a separate signature and normal fee. No automatic charges, rewards, penalties or reversals."];
  if (action < 3) {
    if (source || champNonzero(b.actDigest) || champNonzero(b.requestId) || n !== (action === 1 ? 2 : 0)) return null;
    if (action === 1) lines.push("Volunteer with key number " + BigInt(bytes) + " for this Champion only.");
  } else {
    const kind = ["", "Sample one completed payment", "Recheck a prior approval with two independent reviewers", "Test a planted invalid payment that cannot execute"][source];
    if (!kind || !champNonzero(b.actDigest) || (action === 3) === champNonzero(b.requestId)) return null;
    lines.push(kind + ". Payment " + b.actDigest + ".");
    if (action !== 3) lines.push("Request " + b.requestId + ".");
  }
  if (action === 3) {
    if (Number(b.quantity) !== 1 || Number(b.sampleBps) < 1 || Number(b.sampleBps) > 10000
        || !BigInt(b.maxCost) || !BigInt(b.expiresAt) || n < 174 || n > 814 || (n - 174) % 32
        || !champNonzero(hex(46, 78)) || !BigInt(hex(78, 94)) || !champNonzero(hex(94, 126))
        || !/^0x0{24}/.test(hex(138, 170)) || !champNonzero(hex(138, 170))
        || !BigInt(hex(32, 36)) || BigInt(hex(170, 174)) >= 1048576n) return null;
    lines.push("Recipient " + hex(46, 78) + ". Amount " + BigInt(hex(78, 94)) + " smallest units of " + hex(0, 32) + ".",
      "Sample " + b.sampleBps + " in 10,000. Total limit " + b.maxCost + " smallest units. Expires at Unix millisecond " + b.expiresAt + ".");
  } else if ([b.sampleBps, b.quantity, b.maxCost, b.expiresAt].some((x) => BigInt(x) !== 0n)) return null;
  if (action === 4) lines.push(tr("The same requester pays for up to eight more people on this page only."));
  if (action === 5) lines.push(tr("The original requester cancels, even if the limit is exhausted."));
  if ((action === 4 || action === 5) && n) return null;
  if (action === 6) {
    if (n !== (source === 2 ? 161 : 97)) return null;
    const result = ["", "Approve", "Reject", source === 1 && "Report a breach"][Number(hex(0, 1))];
    if (!result || !champNonzero(hex(1, 33)) || !BigInt(hex(33, 97))
        || (source === 2 && (!BigInt(hex(97, 161)) || hex(33, 97) === hex(97, 161)))) return null;
    lines.push(result + ". Reasons " + hex(1, 33) + ". A separate filer pays their own fee.");
  }
  if ([3, 4, 6].includes(action)) lines.push(tr("The fee limits for requesting, paging and filing your own result count against the review limit."));
  return { title: titles[action], lines };
}

const champNonzero = (s) => /^0x[0-9a-f]{64}$/i.test(s) && !/^0x0{64}$/i.test(s);
const champMoney = (n) => typeof n === "string" && /^[1-9][0-9]{0,38}$/.test(n) && BigInt(n) < 1n << 128n;
const checkValue = (type, v, structs) => {
  if (type.endsWith("[]")) return Array.isArray(v) && v.length > 0 && v.length <= 8 && v.every((x) => checkValue(type.slice(0, -2), x, structs));
  if (structs[type]) return v && typeof v === "object" && Object.keys(v).length === structs[type].length
    && structs[type].every(([k, t]) => Object.prototype.hasOwnProperty.call(v, k) && checkValue(t, v[k], structs));
  if (type === "bool") return typeof v === "boolean";
  if (type === "bytes32") return typeof v === "string" && /^0x[0-9a-f]{64}$/i.test(v);
  if (type === "bytes") return typeof v === "string" && /^0x(?:[0-9a-f]{2}){0,1111}$/i.test(v);
  return type.startsWith("uint") && (typeof v === "string" || Number.isSafeInteger(v))
    && /^(0|[1-9][0-9]{0,38})$/.test(v) && BigInt(v) < 1n << BigInt(type.slice(4));
};

// The selected node verifies the signed draw. Rebuild its compact vote
// here, counting every seat but each distinct holder only once per mask.
function committeeSeats(b, relay, proof, txId) {
  const roles = relay ? (Number(b.term) ? [1, 2] : [1]) : [3];
  if (!proof || !champNonzero(txId) || proof.candidate !== txId || !champNonzero(proof.parent)
      || !champNonzero(proof.source) || proof.source !== b.source
      || !champNonzero(proof.champion) || proof.champion !== (relay ? b.championId : b.serviceVerdicts[0]?.champion)
      || typeof proof.slot !== "string" || !/^[1-9][0-9]{0,19}$/.test(proof.slot) || BigInt(proof.slot) >= 1n << 64n
      || !Array.isArray(proof.roles) || proof.roles.length !== roles.length) return null;
  let tail = relay ? b.approval.slice(1824).toLowerCase() : "";
  const lines = [];
  for (const [index, role] of roles.entries()) {
    const r = proof.roles[index];
    if (!r || r.role !== role || ![r.term, r.attempt, r.day].every((n) => Number.isInteger(n) && n >= 0 && n <= 0xffffffff)
        || r.term !== Number(b.term) - index || (role === 1 && r.day !== Number(b.rosterDay))
        || ![r.digest, r.authority, r.table].every(champNonzero)
        || !Number.isInteger(r.holders) || r.holders < 1 || r.holders > 32
        || !Array.isArray(r.seats) || r.seats.length !== 32 || new Set(r.seats).size !== r.holders
        || !r.seats.every((i) => Number.isInteger(i) && i >= 0 && i < r.holders)
        || typeof r.mask !== "string" || !/^0x(?:[a-f0-9]{2}){1,4}$/.test(r.mask)) return null;
    const mask = new Uint8Array(Math.ceil(r.holders / 8));
    const selected = new Set();
    let weight = 0;
    for (const i of r.seats) {
      const byte = i >> 3, start = 2 + 2 * byte, bit = 1 << (i % 8);
      if (Number.parseInt(r.mask.slice(start, start + 2), 16) & bit) {
        selected.add(i);
        mask[byte] |= bit;
        weight++;
      }
    }
    const hex = Array.from(mask, (v) => v.toString(16).padStart(2, "0")).join("");
    if (r.mask !== "0x" + hex || weight < 22 || r.weight !== weight || r.signers !== selected.size) return null;
    if (relay) {
      if (!tail.startsWith(hex) || tail.length < hex.length + 192 || /^0{192}/.test(tail.slice(hex.length))) return null;
      tail = tail.slice(hex.length + 192);
    } else if (r.digest !== b.source || b.bitmap.toLowerCase() !== r.mask.padEnd(34, "0")) return null;
    lines.push((role === 2 ? "Previous" : "Current") + " committee approved with " + weight + " seats from " + selected.size + " distinct holders.");
  }
  return tail ? null : lines.join(" ") + " Each vote needs 22 of 32 seats. Your signature does not supply committee approval.";
}

export function championReview(typed, spec, funding, committee, txId) {
  if (!CHAMPION_FORMS.includes(spec) || typed?.primaryType !== spec.primary || typeof typed.domain?.salt !== "string"
      || typed.domain.salt.toLowerCase() !== MAINNET_NETWORK_ID) return null;
  const h = typed.message?.header, b = typed.message?.body;
  const types = { body: spec.body, header: TX_HEADER, ...spec.structs };
  if (!checkValue("body", b, types) || !checkValue("header", h, types)
      || !(Number(h.ruleVersion) >= 19) || !champNonzero(h.principal)
      || !/^0x0{24}/i.test(h.keyId) || !champNonzero(h.keyId)
      || !(spec.op === 0x110d ? [1, 5, 6] : [1]).includes(Number(h.keyType))
      || champNonzero(h.authRef) || Number(h.feeMode) !== 3 || champNonzero(h.sponsorRef)
      || BigInt(h.tipPerRU) || !BigInt(h.maxFee) || !BigInt(h.maxWork)) return null;
  if (spec.op === 0x110d) return mandateReview(h, b);
  if (spec.op === 0x1114) return findingReview(b);
  if (spec.op === 0x1113) {
    if (!champNonzero(b.actDigest)) return null;
    if (spec.version === 1) {
      if (Number(b.choice) < 1 || Number(b.choice) > 8) return null;
      return { title: "Vote for choice " + b.choice, lines: ["Vote " + b.actDigest + ". Only recorded choices count. The ballot must arrive before closing. This does not send a payment."] };
    }
    if (!champNonzero(b.cut) || !champNonzero(b.prior)) return null;
    return { title: tr("Pay for one step of the vote count"), lines: ["Vote " + b.actDigest + ". Position " + b.index + ", cutoff " + b.cut + ", prior count " + b.prior + ". This is neither a ballot nor permission to pay."] };
  }
  const seats = committeeSeats(b, spec.op === 0x1112, committee, txId);
  if (!seats) return null;
  if (spec.op === 0x1112) {
    const renewal = BigInt(b.term) !== 0n, count = renewal ? 2 : 1;
    const len = (b.approval.length - 2) / 2;
    if (![b.championId, b.keyId, b.commitmentsRoot, b.source].every(champNonzero) || !Number(b.revision)
        || !b.approval.startsWith("0x03") || len < 911 + count * 97 || len > 911 + count * 100) return null;
    return { title: renewal ? tr("Relay a committee key renewal") : tr("Relay committee key setup"),
      lines: ["Champion " + b.championId + ". Term " + b.term + ", revision " + b.revision + ", roster day " + b.rosterDay + ".",
        "Key " + b.keyId + ". Commitments " + b.commitmentsRoot + ". Source " + b.source + ".", seats] };
  }
  const q = funding, t = b.terms;
  if (spec.op !== 0x1103 || Number(b.phase) !== 1 || !champNonzero(b.plan) || !q || q.plan !== b.plan
      || !champMoney(q.prepaid) || !champMoney(q.liquidity)
      || String(t.maxFee) !== String(h.maxFee) || String(t.maxWork) !== String(h.maxWork)
      || String(t.expiresAt) !== String(h.expiresAt) || BigInt(t.tipPerRu) || !BigInt(t.maxBytes)
      || !/^0x[0-9a-f]{8}0{24}$/i.test(b.bitmap) || !BigInt(b.bitmap)
      || b.aggregate.length !== 194 || !BigInt(b.aggregate)
      || [b.vote, b.cut, b.winner].some(champNonzero) || ![1, 2, 3].includes(Number(b.mode))
      || (Number(b.mode) !== 3 && b.serviceVerdicts.length !== 1)
      || !Number(b.quorumBps) || Number(b.quorumBps) > 10000
      || BigInt(b.opens) >= BigInt(b.closes) || BigInt(b.closes) >= BigInt(b.deadline)
      || BigInt(b.deadline) > BigInt(b.expires)) return null;
  const first = b.serviceVerdicts[0];
  const options = new Set();
  for (const v of b.serviceVerdicts) {
    if (!champNonzero(v.recipient) || !champNonzero(v.runner) || v.recipient === v.runner || v.recipient === v.champion
        || !champNonzero(v.champion) || v.champion === h.principal || !BigInt(v.amount) || Number(v.kind) !== 1
        || Number(v.mandate) || champNonzero(v.auditor) || Number(v.auditorKey)
        || !/^0x0{128}$/i.test(v.auditorSig) || v.runnerSig.length !== 130 || !BigInt(v.runnerSig)
        || BigInt(v.expires) < BigInt(b.expires)
        || ["champion", "version", "wake", "index", "leaf", "runner", "expires"].some((k) => v[k] !== first[k])) return null;
    options.add(v.recipient.toLowerCase() + "/" + v.amount);
  }
  if (options.size !== b.serviceVerdicts.length) return null;
  const mode = [
    "",
    "Veto. The payment can proceed unless no outweighs yes and reaches quorum.",
    "Approval. Yes must outweigh no and reach quorum.",
    "Weighted choices. Turnout must reach quorum. Ties favor the earlier choice.",
  ][Number(b.mode)];
  return { title: tr("Open and fund a Champion payment vote"), lines: [
    mode,
    "In addition to this fee, set aside " + q.prepaid + " smallest units to count votes. Keep another " + q.liquidity + " available for the first step. Unspent count funds return at completion.",
    "Plan " + b.plan + ". Asset " + t.asset + ". Opening does not pay a recipient or request an audit.",
    "Unix milliseconds from " + b.opens + " to " + b.closes + ". Payment deadline " + b.deadline + ". Quorum " + b.quorumBps + " in 10,000.",
    "Group " + b.group + " version " + b.groupVersion + ". Exclude shared wallets " + b.excludeShared + ". Exclude Champions " + b.excludeChampions + ".",
    ...b.serviceVerdicts.map((v, i) => (Number(b.mode) === 3 ? "Choice " + (i + 1) : "Proposed payment")
      + " for Champion " + v.champion + ". Pay " + v.amount + " smallest units to " + v.recipient + "."),
    seats,
  ] };
}

export const TX_TYPES_V2 = {
  POLICY_SET: { op: 0x0105, version: 2, primary: "PolicySet2", body: POLICY2_FIELDS, structs: POLICY_STRUCTS },
  RECOVERY_START: { op: 0x0106, version: 2, primary: "RecoveryStart2", body: [...POLICY2_FIELDS, ["starters", "uint16"]], structs: POLICY_STRUCTS },
};
// The operations schema.rs writes a type for that no page here signs, each
// with why: not in the table, so the one draft check refuses them ("this
// app doesn't sign that kind of change") whatever a screen asks.
// tools/txtypes312.test.mjs holds every schema.rs operation to exactly one
// of TX_TYPES and this list.
export const NEVER_SIGNED = {
  MAIN_STAGE_SET: "only a network proposal can change the Main Stage",
  CURATION_POST_SET: "this app can read public post curations but cannot sign changes to them",
  ACCOUNT_CONTROL_CHANGE: "withdrawn",
  IDENTITY_KEEP: "withdrawn",
  IDENTITY_LEAVE: "withdrawn",
  CAPABILITY_ACCEPT: "withdrawn",
  PAYOUT_SET: "in no rule version: awards go to the wallet that earns them",
  MISBEHAVIOR_SUBMIT: "the validator's engine posts evidence, never a holder's wallet",
  PROTOCOL_UPGRADE_SCHEDULE: "the network's upgrades, never a holder's",
  PROTOCOL_UPGRADE_CANCEL: "the network's upgrades, never a holder's",
  VALIDATOR_SEAT_SET: "an identity's choice of its validator seat's wallet: no page here signs it yet",
  EXTERNAL_CHECKPOINT_SUBMIT: "reading Ethereum by proof (rule version 13): the node's prove route drafts it; no page here signs it yet",
  EXTERNAL_INPUT_SUBMIT: "reading Ethereum by proof (rule version 13): the node's prove route drafts it; no page here signs it yet",
  PAYMENT_HOLD: "a large payment delayed to send later, or a delayed one cancelled (rule version 17): no page here signs it yet",
  CHAMPION_LIST: "a list of a champion's key creation (rule version 18): a roster member's node sends it in its turn, never a page",
  MLS_DEVICE_SET: "a messaging device's record (rule version 18): its screens are elsewhere; no page here signs it",
  MLS_DEVICE_REMOVE: "a messaging device's record (rule version 18): its screens are elsewhere; no page here signs it",
  PRIVATE_GROUP_CREATE: "a private group's operation (rule version 18): its screens are elsewhere; no page here signs it",
  KEY_EPOCH_COMMIT: "a private group's operation (rule version 18): its screens are elsewhere; no page here signs it",
  KEY_EPOCH_PROPOSAL: "a private group's operation (rule version 18): its screens are elsewhere; no page here signs it",
  KEY_EPOCH_REPAIR: "a private group's operation (rule version 18): its screens are elsewhere; no page here signs it",
  PRIVATE_GROUP_RESTART: "a private group's operation (rule version 18): its screens are elsewhere; no page here signs it",
  PRIVATE_GROUP_PAYER_SET: "a private group's operation (rule version 18): its screens are elsewhere; no page here signs it",
  // the bridge: refused until rule version 18 runs it, and signed by the
  // wallet itself, as the chain spec's table of operations and the
  // bridge's signers say. No page here sends one yet.
  BRIDGE_LOCK: "sending the currency to Ethereum (rule version 18): no page here signs it yet",
  BRIDGE_BURN: "withdrawing an asset to Ethereum (rule version 18): no page here signs it yet",
  BRIDGE_REFUND: "returning an unfinished Ethereum transfer to its sender (rule version 18): no page here signs it yet",
  WALLET_DELEGATE_SET: "choosing or clearing a signing wallet for a contract wallet: no page here signs it yet",
  WALLET_DELEGATE_RENOUNCE: "giving up the right to sign for a contract wallet: no page here signs it yet",
  APPROVAL_PROVE: "a contract wallet's approval, proven from Ethereum (rule version 18): no page here signs it yet",
  // the pools (rule version 19): each signed by the wallet whose balance
  // moves. No page here sends one yet.
  POOL_CREATE: "opening a pool (rule version 19): no page here signs it yet",
  POOL_ADD_LIQUIDITY: "adding to a pool (rule version 19): no page here signs it yet",
  POOL_REMOVE_LIQUIDITY: "withdrawing from a pool (rule version 19): no page here signs it yet",
  POOL_SWAP: "placing a swap in a pool (rule version 19): no page here signs it yet",
};
// An operation's code from its code, its 0x hex or its chain name (as the
// node's draft route takes them); null for anything else.
export function opCodeOf(opType) {
  if (typeof opType === "number") return Number.isInteger(opType) && opType >= 0 && opType < 0x10000 ? opType : null;
  if (typeof opType !== "string") return null;
  if (/^0x[0-9a-fA-F]{1,4}$/.test(opType)) return parseInt(opType, 16);
  if (Object.prototype.hasOwnProperty.call(TX_TYPES, opType)) return TX_TYPES[opType].op;
  return CHAMPION_FORMS.find((form) => form.name === opType)?.op ?? null;
}
// Rule version 15's proposals of a shared wallet (P61 N3.9, amended, and
// "Shared account rule changes by proposal, and member approvals";
// chain-tx proposal_actions.rs `PAIRS`, `names`, `body_struct` and
// `structs`). A proposal's action is named by its pair (opType,
// opVersion), and the chain lists four: a payment (BALANCE_TRANSFER 1),
// a change of the shared wallet's rules (POLICY_SET 1), its recovery
// (RECOVERY_START 1) and a stop of a change or a recovery that waits
// (POLICY_CANCEL 1). The action is that operation's body, whole: its
// struct and the structs it names, below by kind.
export const PAYMENT_PAIR = Object.freeze([0x0901, 1]);
export const POLICY_SET_PAIR = Object.freeze([0x0105, 1]);
export const RECOVERY_START_PAIR = Object.freeze([0x0106, 1]);
export const POLICY_CANCEL_PAIR = Object.freeze([0x010b, 1]);
const PAYMENT_STRUCTS = { BalanceTransferBody: TRANSFER_BODY };
const POLICY_SET_STRUCTS = { PolicySetBody: POLICY_FIELDS, ...POLICY_STRUCTS };
const RECOVERY_STRUCTS = { RecoveryStartBody: POLICY_FIELDS, ...POLICY_STRUCTS };
const CANCEL_STRUCTS = { PolicyCancelBody: TX_TYPES.POLICY_CANCEL.body };
// PROPOSAL_CREATE at opVersion 2: the pair in its fields 3 and 4 picks its
// type, ProposalCreate2<X>, whose body carries the action whole and
// creatorIndices, which the chain takes only empty (proposal_actions.rs
// ProposalCreate2::check, field 6). `action` names the action's struct.
// Signed on a proposal's own screens through rules.js's signFirst, never
// on Sign a request.
const create2Body = (action) => [["account", "bytes32"], ["expiresAt", "uint64"], ["opType", "uint16"], ["opVersion", "uint16"], ["action", action], ["creatorIndices", "uint32[]"]];
export const CREATE2 = {
  payment: { op: 0x0108, version: 2, pair: PAYMENT_PAIR, primary: "ProposalCreate2Transfer", body: create2Body("BalanceTransferBody"), structs: PAYMENT_STRUCTS, action: "BalanceTransferBody" },
  policySet: { op: 0x0108, version: 2, pair: POLICY_SET_PAIR, primary: "ProposalCreate2PolicySet", body: create2Body("PolicySetBody"), structs: POLICY_SET_STRUCTS, action: "PolicySetBody" },
  recovery: { op: 0x0108, version: 2, pair: RECOVERY_START_PAIR, primary: "ProposalCreate2RecoveryStart", body: create2Body("RecoveryStartBody"), structs: RECOVERY_STRUCTS, action: "RecoveryStartBody" },
  stopChange: { op: 0x0108, version: 2, pair: POLICY_CANCEL_PAIR, primary: "ProposalCreate2PolicyCancel", body: create2Body("PolicyCancelBody"), structs: CANCEL_STRUCTS, action: "PolicyCancelBody" },
};
// The forms of another opVersion than 1 by their operation's chain name,
// as Sign a request looks a request's form up (cosign.js
// checkRequestTyped): PROPOSAL_CREATE's payment. It holds chain names
// only, so a name the chain doesn't have finds no form there.
export const TX_TYPES_PAIRS = { PROPOSAL_CREATE: CREATE2.payment };
// Rule version 15's member approval, PROPOSAL_APPROVE at opVersion 3
// (P61 N3.9, as amended; proposal_actions.rs `structs`): a member's own
// signature, under its own wallet's rules, over the proposal's terms and
// its action in full, so the passkey and the page show exactly what is
// approved. The pair in fields 3 and 4 picks the type; `act` approves (1),
// withdraws (2) or closes (3). Here each of the four pairs; `action` names
// the action's struct. Signed on the proposal's page by the Wallet tab's
// own signers (memberapprove.js), never on Sign a request.
const approve3Body = (action) => [["proposalId", "bytes32"], ["account", "bytes32"], ["opType", "uint16"], ["opVersion", "uint16"], ["action", action], ["expiresAt", "uint64"], ["act", "uint8"]];
export const APPROVE3 = {
  payment: { op: 0x0109, version: 3, pair: PAYMENT_PAIR, primary: "ProposalApprove3Transfer", body: approve3Body("BalanceTransferBody"), structs: PAYMENT_STRUCTS, action: "BalanceTransferBody" },
  stopChange: { op: 0x0109, version: 3, pair: POLICY_CANCEL_PAIR, primary: "ProposalApprove3PolicyCancel", body: approve3Body("PolicyCancelBody"), structs: CANCEL_STRUCTS, action: "PolicyCancelBody" },
  recovery: { op: 0x0109, version: 3, pair: RECOVERY_START_PAIR, primary: "ProposalApprove3RecoveryStart", body: approve3Body("RecoveryStartBody"), structs: RECOVERY_STRUCTS, action: "RecoveryStartBody" },
  policySet: { op: 0x0109, version: 3, pair: POLICY_SET_PAIR, primary: "ProposalApprove3PolicySet", body: approve3Body("PolicySetBody"), structs: POLICY_SET_STRUCTS, action: "PolicySetBody" },
};
// `act`, proposal_actions.rs ACT_APPROVE, ACT_WITHDRAW and ACT_CLOSE.
export const ACT = Object.freeze({ APPROVE: 1, WITHDRAW: 2, CLOSE: 3 });
// Rule version 15's PROPOSAL_EXECUTE at opVersion 3 (proposal_actions.rs
// ProposalExecute3): carries out a proposal, named by its id and its pair.
// Any wallet sends it. The chain takes only a pair it lists (`pairs`, the
// four above) and refuses any other at step 6 (0x2215, field 2), so the
// page's table takes exactly those. As every proposal step, never signed
// on Sign a request (SIGN_FIRST_ONLY).
export const EXECUTE3 = {
  op: 0x010c, version: 3, primary: "ProposalExecute3", body: [["proposalId", "bytes32"], ["opType", "uint16"], ["opVersion", "uint16"]],
  pairs: Object.freeze([PAYMENT_PAIR, POLICY_SET_PAIR, RECOVERY_START_PAIR, POLICY_CANCEL_PAIR]),
};
// Rule version 15's bearer approval of a rule change (N3.9, "What an
// approver signs"; proposal_actions.rs `names` and `bearer_digest`): the
// EIP-712 message a plain wallet, one with no rules of its own, signs to
// approve a change of a shared wallet's rules, its recovery or a stop, and
// that PROPOSAL_APPROVE at opVersion 1 carries. Approve<X> holds the
// proposal's terms and its action whole, in the 6529 Network domain. It
// is no transaction's type, so it has no header. A payment's is 1.12's
// ApproveProposal (proposals.js APPROVE_TYPES).
const bearerFields = (action) => [["proposalId", "bytes32"], ["account", "bytes32"], ["opType", "uint16"], ["opVersion", "uint16"], ["action", action], ["expiresAt", "uint64"]];
export const BEARER = {
  policySet: { pair: POLICY_SET_PAIR, primary: "ApprovePolicySet", fields: bearerFields("PolicySetBody"), structs: POLICY_SET_STRUCTS, action: "PolicySetBody" },
  recovery: { pair: RECOVERY_START_PAIR, primary: "ApproveRecoveryStart", fields: bearerFields("RecoveryStartBody"), structs: RECOVERY_STRUCTS, action: "RecoveryStartBody" },
  stopChange: { pair: POLICY_CANCEL_PAIR, primary: "ApprovePolicyCancel", fields: bearerFields("PolicyCancelBody"), structs: CANCEL_STRUCTS, action: "PolicyCancelBody" },
};
// A value of `type` as the node's typed data writes it: integers of 32
// bits or less as numbers and wider ones as decimal strings, bytes in
// lower case, a struct (`structs`, [[name, type]] lists) field by field
// and nothing else. Throws on a value its type can't hold.
function typedValue(type, v, structs) {
  if (type.endsWith("[]")) {
    if (!Array.isArray(v)) throw new Error("not an array");
    return v.map((x) => typedValue(type.slice(0, -2), x, structs));
  }
  // a struct's fields, each of them refusing a value that isn't there
  if (Object.prototype.hasOwnProperty.call(structs, type)) return Object.fromEntries(structs[type].map(([n, t]) => [n, typedValue(t, v[n], structs)]));
  const un = /^uint(\d+)$/.exec(type);
  if (un) {
    const whole = typeof v === "bigint" || (typeof v === "number" && Number.isSafeInteger(v)) || (typeof v === "string" && /^\d+$/.test(v));
    if (!whole) throw new Error("not a whole number");
    const n = BigInt(v);
    if (n < 0n || n >= 1n << BigInt(un[1])) throw new Error("out of range");
    return Number(un[1]) <= 32 ? Number(n) : n.toString();
  }
  const bn = /^bytes(\d*)$/.exec(type);
  if (bn) {
    const s = String(v);
    if (typeof v !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(s) || (bn[1] && s.length !== 2 + 2 * Number(bn[1]))) throw new Error("not its bytes");
    return s.toLowerCase();
  }
  throw new Error(`type ${type}`);
}
// The typed data of a bearer approval of `kind` (a BEARER key): `o` the
// proposal's { networkId, proposalId, account, action, expiresAt }; its
// pair is the kind's. Null for another kind or a value that doesn't fit.
export function bearerTyped(kind, o) {
  const x = Object.prototype.hasOwnProperty.call(BEARER, kind) ? BEARER[kind] : null;
  if (!x) return null;
  const types = { EIP712Domain: DOMAIN_TYPE, [x.primary]: x.fields, ...x.structs };
  try {
    const message = typedValue(x.primary, { ...o, opType: x.pair[0], opVersion: x.pair[1] }, types);
    const domain = { name: "6529 Network", version: "1", salt: typedValue("bytes32", o.networkId, {}) };
    return { domain, primaryType: x.primary, types: Object.fromEntries(Object.entries(types).map(([k, f]) => [k, f.map(([name, type]) => ({ name, type }))])), message };
  } catch (_) { return null; }
}
// The digest a plain wallet signs to approve: the one chain-api's GET
// proposal gives as `approve.digest`. "0x" and 64 hex digits, or null.
export const bearerDigest = (kind, o) => { const t = bearerTyped(kind, o); return t ? eip712Digest(t) : null; };
// The PROPOSAL_CREATE form the chain runs, from GET ops: 2 once it lists
// PROPOSAL_CREATE at opVersion 2 (rule version 15 retires opVersion 1),
// else 1.
export const createVersion = (ops) => ((ops && Array.isArray(ops.ops) ? ops.ops : []).some((o) => o && o.name === "PROPOSAL_CREATE" && Number(o.opVersion) === 2) ? 2 : 1);
// The types of (opType, opVersion, variantCase), or null for one the table
// doesn't hold. `opType` is a code or a chain name; a variant body's case
// is 1 unless named, and only a variant body takes one. A form its body's
// pair picks (PROPOSAL_CREATE at opVersion 2, PROPOSAL_APPROVE at
// opVersion 3) has its types only by a pair CREATE2 or APPROVE3 lists for
// that operation and opVersion, and PROPOSAL_EXECUTE at opVersion 3 only
// for a pair EXECUTE3 lists; none of them takes a variant case other than
// 1. `body`, the body asked for. Any other pair is null.
export function txTypeOf(opType, opVersion = 1, variantCase, body = null) {
  const v = Number(opVersion);
  const code = opCodeOf(opType);
  const noCase = variantCase === undefined || variantCase === null || Number(variantCase) === 1;
  const pair = body && typeof body === "object" ? [Number(body.opType), Number(body.opVersion)] : null;
  const champion = CHAMPION_FORMS.find((x) => x.op === code && x.version === v);
  if (champion) return noCase ? champion : null;
  const samePair = (p) => !!pair && p[0] === pair[0] && p[1] === pair[1];
  const paired = (forms) => (noCase && Object.values(forms).find((x) => x.op === code && x.version === v && samePair(x.pair))) || null;
  if (v === EXECUTE3.version && code === EXECUTE3.op) return noCase && EXECUTE3.pairs.some(samePair) ? EXECUTE3 : null;
  if (v === 3) return paired(APPROVE3);
  if (v === 2 && Object.values(CREATE2).some((x) => x.op === code)) return paired(CREATE2);
  const list = v === 1 ? TX_TYPES : v === 2 ? TX_TYPES_V2 : {};
  const x = Object.values(list).find((y) => y.op === code) || null;
  if (!x || variantCase === undefined || variantCase === null || Number(variantCase) === 1) return x;
  const c = x.cases && Object.prototype.hasOwnProperty.call(x.cases, String(Number(variantCase))) ? x.cases[String(Number(variantCase))] : null;
  return c ? { op: x.op, variantCase: Number(variantCase), ...c } : null;
}

// Checks the node's draft of a transfer against what the holder asked for,
// before any wallet sees it, as grant.js's checkTypedData does for grants.
// `o`: { networkId, assetId, from, to, amount (base units), mostFee (base
// units, the most the page showed, never the draft's own answer), now (ms),
// ruleVersion (1 unless the node says otherwise), minRuleVersion (in its
// place, the least version taken: 2 after the switch when the node doesn't
// say), maxWork (/chain's fees.transfer_max_work), txId (the node's
// tx_id, checked as the draft's digest when given), mainnet, fee (the fee
// mode and sponsorRef the page shows, { mode, ref }; this wallet's own,
// mode 3, when not given) }. Returns the
// problems; empty means it is exactly that transfer, from that wallet,
// with nothing else in it.
export function checkTransferDraft(typed, o) {
  const p = [];
  if (!typed || typeof typed !== "object") return ["it isn't EIP-712 typed data"];
  // BALANCE_TRANSFER's types, from the one table
  const ty = txTypeOf(0x0901), bodyName = `${ty.primary}Body`;
  const d = typed.domain || {};
  if (Object.keys(d).sort().join(",") !== "name,salt,version") p.push("its domain isn't name, version and salt");
  if (d.name !== "6529 Network" || d.version !== "1") p.push("its domain isn't the 6529 Network's");
  if (!o.networkId || !same(d.salt, o.networkId)) p.push("its domain is for another network");
  if (o.mainnet && !same(o.networkId, MAINNET_NETWORK_ID)) p.push("this validator names another network than the main one");
  if (typed.primaryType !== ty.primary) p.push(`its primaryType is ${JSON.stringify(typed.primaryType)}, not ${ty.primary}`);
  const t = typed.types || {};
  if (!sameFields(t.EIP712Domain, DOMAIN_TYPE)) p.push("its EIP712Domain type isn't the chain's");
  if (!sameFields(t[ty.primary], [["header", "TxHeader"], ["body", bodyName]])) p.push(tr`its ${ty.primary} type isn't the chain's`);
  if (!sameFields(t.TxHeader, TX_HEADER)) p.push("its TxHeader type isn't the chain's");
  if (!sameFields(t[bodyName], ty.body)) p.push(tr`its ${bodyName} type isn't the chain's`);
  const extra = Object.keys(t).filter((k) => !["EIP712Domain", ty.primary, "TxHeader", bodyName].includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {}, h = m.header || {}, b = m.body || {};
  // nothing in the message that its types don't name
  if (strayFields(m, [["header"], ["body"]]) || strayFields(h, TX_HEADER) || strayFields(b, ty.body)) p.push("it carries fields its types don't name");
  // the money: what, how much, to whom
  if (!same(b.assetId, o.assetId)) p.push("it moves another asset");
  if (big(b.amount) === null || big(b.amount) !== units(o.amount)) p.push("its amount isn't the one you entered");
  if (Number(b.recipientKind) !== 2) p.push("its recipient isn't an address");
  if (!isAddress(o.to) || !same(b.recipient, addressWord(o.to))) p.push("its recipient isn't the address you entered");
  if (isAddress(o.to) && (same(o.to, o.from) || same(o.to, ZERO_ADDRESS))) p.push("its recipient is the sending wallet itself or the zero address");
  if (!isZero32(b.memo)) p.push("it carries a memo");
  // who signs and pays: the wallet itself, from its own address (rule version 1)
  if (!isZero32(h.principal)) p.push("it is for an identity, not this wallet's address");
  if (Number(h.keyType) !== 1 || !isAddress(o.from) || !same(h.keyId, addressWord(o.from))) p.push("its signer isn't the connected wallet");
  if (!isZero32(h.authRef)) p.push("it names a grant");
  if (Number(h.nonceLane) !== 0) p.push("it isn't on the lane for money");
  // the fee: this wallet's (mode 3), or the sponsorship the page shows
  // (`o.fee`, { mode: 1, ref: its allowance }; sponsorfee.js coverFee)
  const fee = o.fee || { mode: 3, ref: ZERO32 };
  if (Number(h.feeMode) !== fee.mode || !same(h.sponsorRef, fee.ref)) p.push(fee.mode === 3 ? "its fee isn't paid by this wallet" : "its fee isn't paid by the sponsorship shown");
  if (big(h.ethRefNumber) !== 0n || !isZero32(h.ethRefHash)) p.push("it reads Ethereum");
  if (big(h.tipPerRU) !== 0n) p.push("it adds a tip");
  if (big(h.maxFee) === null || big(h.maxFee) > units(o.mostFee)) p.push("its fee limit is higher than the page shows");
  const rv = Number(h.ruleVersion);
  if (o.minRuleVersion != null ? !(Number.isInteger(rv) && rv >= o.minRuleVersion && rv < 2 ** 32) : rv !== Number(o.ruleVersion || 1)) p.push("it is for other rules than the chain's");
  const workCap = o.maxWork == null ? MAX_TRANSFER_WORK : big(String(o.maxWork));
  if (workCap === null || big(h.maxWork) === null || big(h.maxWork) > workCap) p.push("it allows more work than a transfer needs");
  if (big(h.nonce) === null) p.push("its number isn't a whole number");
  // It ends an hour after the node's time. It starts a minute before that
  // time, or at the head block's slot start while the node's head is
  // further behind, so the start can be hours back: a draft made more than
  // ten minutes ago is told by its end.
  const nb = big(h.notBefore), ex = big(h.expiresAt), now = BigInt(Math.floor(o.now));
  if (nb === null || ex === null || ex <= nb || ex > now + 3_660_000n) p.push("it stays valid for more than an hour");
  else if (ex < now + 3_000_000n) p.push("it was made more than ten minutes ago");
  else if (nb > now + 60_000n) p.push("its start time isn't now");
  else if (ex - nb > MAX_WINDOW_MS) p.push("its window is longer than the chain allows");
  // the ID the page follows it by is the digest the wallet signs (P28 7.2)
  if ("txId" in o && !p.length) {
    const dg = eip712Digest(typed);
    if (!dg || typeof o.txId !== "string" || !same(dg, o.txId)) p.push("its ID isn't the digest your wallet signs");
  }
  return p;
}

// ---------------------------------------------------------------- the chain authorization's draft
// The sentence the wallet shows, P61 8.1's rule version 1 text, word for
// word (112 ASCII bytes; keccak256 f493e4c8…4a790acf).
// The page quotes this constant and nothing else, so it never shows a
// sentence the wallet won't.
export const AUTH_PURPOSE = "These keys may sign blocks and block votes for this account on the 6529 Network. They cannot move NFTs or funds.";
// Rule version 12's named seat (chain-exec validator_seat.rs, consensus
// roster.rs cid_verdict and default_eligible): under signing rules only the
// wallet they name, with VALIDATOR_SEAT_SET, a POLICY change, stands for
// the identity; with none named a wallet alone in its identity counts by
// itself, and with two or more wallets none counts. Without rules any
// wallet's validator can take the place, as VALIDATOR_COVER says. In force
// from GET /chain's rule_version 12; said where an identity's rules show
// and where they are set (rules.js).
export const SEAT_RULE_VERSION = 12;
export const seatRuleNow = (c) => ruleKnown(c) && Number(c.rule_version) >= SEAT_RULE_VERSION;
// Rule version 11's identity control rule (chain-exec control.rs:1-27;
// chain-tx versions.rs:835-858, row 11's control::open): with no signing
// rules in force, a join, another wallet's removal and the first rules
// need the identity's long-standing (senior) wallets. Only row 11 opens
// it (versions.rs:856); rule set L's with_control is test-only (chain-tx
// rules.rs:1741). A screen that reads GET identities/{p}/control goes by
// its controlRule (rules.js controlDecides) and holds Sign until it is
// in; this picks only words while that read is missing, and on screens
// without it.
export const CONTROL_RULE_VERSION = 11;
export const controlRuleNow = (c) => ruleKnown(c) && Number(c.rule_version) >= CONTROL_RULE_VERSION;
export const SEAT_COVER = "With signing rules, your rules choose which wallet's validator stands for your identity. Until you choose, the validator of an identity with one wallet counts, and with two or more wallets none counts.";
// A stolen wallet, the one ending of every note on what signing rules do
// for the validator. With rules a member removes it on Identity: Remove a
// wallet, signed by the wallets the rules require (chain-exec
// handlers/membership.rs:44-49). Removed, it is unbound at once; the TDH
// day's list keeps it in the identity's cluster, where it seats for no
// identity, and the next TDH day's list makes its leaf its own (chain-exec
// consensus/roster.rs:974-982, the test at :4657-4697; a leave has the same
// effects, membership.rs:210-219). Without rules this page can't remove
// another wallet, so the note's last words (STOLEN_GUIDE) are the link to
// How keys work's answer where the note stands alone (coverWith). In that
// answer itself, and in docs/keys.md, the steps after it say how to remove
// the wallet, so the note keeps only the timing (STOLEN_WHEN,
// VALIDATOR_COVER_IN_GUIDE).
export const STOLEN_GUIDE = "see what to do if someone gets a wallet in your identity";
const STOLEN_WITH = "With signing rules, remove a stolen wallet on Identity: Remove a wallet. It stops counting for your identity from the next TDH day.";
const STOLEN_WHEN = "A wallet removed from your identity stops counting for it from the next TDH day.";
export const STOLEN_COVER = `${STOLEN_WITH} Without them, ${STOLEN_GUIDE}.`;
// A note's words around its link: [before, the link's words, after].
export const coverSplit = (t) => { const i = String(t).lastIndexOf(STOLEN_GUIDE); return i < 0 ? [String(t), null, ""] : [t.slice(0, i), STOLEN_GUIDE, t.slice(i + STOLEN_GUIDE.length)]; };
// The same, drawn with the page's `h` (lib.js): the link to How keys work.
export const coverWith = (h, t) => { const [a, l, z] = coverSplit(t); return l ? [a, h("a", { href: "/keys/how", "data-nav": "" }, l), z] : a; };
// What an identity's signing rules do for its validator, in its two cases
// (0.31.1, the safety auditor's point, and rule version 12's named seat
// above): without rules any wallet's validator can take the place; with
// them the rules choose it. The note ends with STOLEN_COVER. Said on
// the validator's page (chainauth.js), where a wallet authorizes keys
// (grant.js) and in How keys work (pages.js KEY_FAQ, docs/keys.md), word
// for word, with no read of the identity's rules.
export const VALIDATOR_COVER = `Without signing rules, any wallet in your identity can start a validator and take your validator's place and awards from the next day. ${SEAT_COVER} ${STOLEN_COVER}`;
export const VALIDATOR_COVER_IN_GUIDE = `Without signing rules, any wallet in your identity can start a validator and take your validator's place and awards from the next day. ${SEAT_COVER} ${STOLEN_WHEN}`;
// The auditor's words of 0.31.1, which hold before rule version 12, ending
// with STOLEN_COVER: said where the page knows the rule version, on the
// screen that sets or changes an identity's rules (rules.js coverNote,
// rulesCoverWords).
export const COVER_BEFORE_SEAT = `Signing rules don't cover your validator. Any wallet in your identity can start a validator and take your validator's place and awards from the next day. ${STOLEN_COVER}`;
// The cover line where the page knows the chain (the validator's page,
// chainauth.js; where a wallet authorizes keys, grant.js): the two-case
// words from rule version 12, the auditor's before it, as the rules
// screens switch (rules.js coverNote). How keys work and docs/keys.md say
// the two-case words with no read of the chain.
export const validatorCover = (c) => (seatRuleNow(c) ? VALIDATOR_COVER : COVER_BEFORE_SEAT);
export const AUTH_TYPE = [["purpose", "string"], ["wallet", "address"], ["authVersion", "uint64"], ["refBlockNumber", "uint64"], ["refBlockHash", "bytes32"], ["keys", "ValidatorKey[]"], ["networkId", "bytes32"], ["principal", "bytes32"], ["machineGroup", "bytes32"], ["limitedKey", "CapabilityGrantBody[]"]];
const KEY_TYPE = [["pubkey", "bytes"], ["share", "uint16"]];
// P40 6.6's grant body and its parts, as the vectors hash them.
export const GRANT_BODY = [["granteeKind", "uint8"], ["grantee", "bytes32"], ["granteeKeyType", "uint8"], ["granteePublicKey", "bytes"], ["ops", "uint16[]"], ["flags", "uint16"], ["scopes", "Scope[]"], ["budgets", "BudgetLimit[]"], ["notBefore", "uint64"], ["expiresAt", "uint64"], ["acceptMode", "uint8"]];
export const BUDGET_LIMIT = [["kind", "uint8"], ["assetId", "bytes32"], ["limit", "uint128"]];
export const SCOPE = [["objectKind", "uint16"], ["objectId", "bytes32"]];

// Checks the node's draft of the chain authorization. `o`: { salt (the
// "6529 Validator" domain's registryDomain), networkId, wallet, mine (this
// computer's public keys, hex), named (the keys the chain names for the
// wallet now: { code, share, pubkey? }), lastVersion, now, mainnet }. The message
// must name exactly the chain's keys, their shares kept, and this
// computer's, so no key is dropped and none is slipped in. The limited key
// belongs to identities, which rule version 1 has none of, so it is empty.
export function checkAuthDraft(typed, o) {
  const p = [];
  if (!typed || typeof typed !== "object") return ["it isn't EIP-712 typed data"];
  const d = typed.domain || {};
  if (Object.keys(d).sort().join(",") !== "name,salt,version") p.push("its domain isn't name, version and salt");
  if (d.name !== "6529 Validator" || d.version !== "1") p.push("its domain isn't the validator's");
  if (!o.salt || !same(d.salt, o.salt)) p.push("its domain is for another network");
  if (o.mainnet && (!same(o.salt, MAINNET_REGISTRY_DOMAIN) || !same(o.networkId, MAINNET_NETWORK_ID))) p.push("this validator names another network than the main one");
  if (typed.primaryType !== "ValidatorAuthorization") p.push(`its primaryType is ${JSON.stringify(typed.primaryType)}, not ValidatorAuthorization`);
  const t = typed.types || {};
  if (!sameFields(t.EIP712Domain, DOMAIN_TYPE)) p.push("its EIP712Domain type isn't the validator's");
  if (!sameFields(t.ValidatorAuthorization, AUTH_TYPE)) p.push("its ValidatorAuthorization type isn't the chain's");
  if (!sameFields(t.ValidatorKey, KEY_TYPE)) p.push("its ValidatorKey type isn't the chain's");
  if (!sameFields(t.CapabilityGrantBody, GRANT_BODY) || !sameFields(t.BudgetLimit, BUDGET_LIMIT) || !sameFields(t.Scope, SCOPE)) p.push("its grant types aren't the chain's");
  const allowed = ["EIP712Domain", "ValidatorAuthorization", "ValidatorKey", "CapabilityGrantBody", "BudgetLimit", "Scope"];
  const extra = Object.keys(t).filter((k) => !allowed.includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {};
  if (strayFields(m, AUTH_TYPE) || (Array.isArray(m.keys) && m.keys.some((k) => strayFields(k, KEY_TYPE)))) p.push("it carries fields its types don't name");
  if (m.purpose !== AUTH_PURPOSE) p.push("its purpose isn't the chain's sentence, word for word");
  if (!isAddress(o.wallet) || !same(m.wallet, o.wallet)) p.push("it is for another wallet");
  if (!o.networkId || !same(m.networkId, o.networkId)) p.push("it is for another network");
  if (!isZero32(m.principal)) p.push("it is for an identity, not this wallet");
  if (!isZero32(m.machineGroup)) p.push("it names a machine group");
  if (!Array.isArray(m.limitedKey) || m.limitedKey.length) p.push("it enrolls a limited key");
  // authVersion is the signing time in ms (P61 8.1), so the wallet's other
  // computers count up together; a draft far from now is someone else's.
  const v = big(m.authVersion);
  if (v === null || v <= BigInt(o.lastVersion || 0)) p.push("its version isn't above the wallet's last one");
  else if (o.now != null && (v > BigInt(Math.floor(o.now)) + 600_000n || v < BigInt(Math.floor(o.now)) - 86_400_000n)) p.push("its version isn't the signing time");
  if (!Array.isArray(m.keys) || !m.keys.length) p.push("it lists no keys");
  else {
    const seen = new Set();
    for (const k of m.keys) {
      if (!/^0x[0-9a-fA-F]{96}$/.test(String(k.pubkey || ""))) p.push("a key in it isn't a 48-byte public key");
      const sh = Number(k.share);
      if (!Number.isInteger(sh) || sh < 1 || sh > 10000) p.push("a key's share isn't between 1 and 10,000");
      const key = String(k.pubkey || "").toLowerCase();
      if (seen.has(key)) p.push("it lists a key twice");
      seen.add(key);
    }
    for (const mine of o.mine || []) if (!seen.has(String(mine).toLowerCase())) p.push("it leaves out this computer's key");
    // Exactly the chain's named keys, shares kept, and this computer's. A
    // named key is matched by its full public key when the node gives it,
    // and only then by its code; two keys with one code are refused, since
    // the wallet's holder checks codes.
    const full = (x) => String(x || "").toLowerCase();
    const code = (k) => full(k.pubkey).slice(-8);
    const codes = m.keys.map(code);
    if (new Set(codes).size !== codes.length) p.push("two of its keys end in the same characters");
    const mineKeys = new Set((o.mine || []).map(full));
    const named = (o.named || []).filter((k) => !k.status || k.status === "named");
    const isIt = (n, k) => (n.pubkey ? full(n.pubkey) === full(k.pubkey) : full(n.code) === code(k));
    for (const n of named) {
      const k = m.keys.find((x) => isIt(n, x));
      if (!k) p.push(tr`it drops key ${n.code}, which the chain names for this wallet`);
      else if (Number(k.share) !== Number(n.share)) p.push(tr`it changes key ${n.code}'s share`);
    }
    for (const k of m.keys) if (!mineKeys.has(full(k.pubkey)) && !named.some((n) => isIt(n, k))) p.push(tr`it adds key ${code(k)}, which isn't this computer's or the chain's`);
  }
  return p;
}

// The headline counts the keys the message names: "your key" for one,
// "your 2 keys" for more (the wallet's own sentence says "These keys"
// whatever the number, since its words are fixed).
export const keysWord = (n) => (n === 1 ? "your key" : `your ${n} keys`);

// ---------------------------------------------------------------- the ledger's sums
// Awards' ledger draws two equations:
//   earned − still vesting − forfeited = released, and
//   released + fees earned + received − sent − fees paid = balance.
// They hold in base units. Shown, each line rounded down to the cent on its
// own, a sum can miss by a cent or two. `exact` says the node's totals add
// up; `shown` says the lines, each rounded down on its own, add up too.
const CENT = 10n ** 16n;
export function ledgerSums(t) {
  const v = {};
  for (const k of ["earned", "vesting", "forfeited", "released", "fees_earned", "received", "sent", "fees_paid", "spendable"]) v[k] = units(t[k] == null ? "0" : t[k]);
  const holds = (x) => x.earned - x.vesting - x.forfeited === x.released && x.released + x.fees_earned + x.received - x.sent - x.fees_paid === x.spendable;
  const c = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, x / CENT]));
  return { exact: holds(v), shown: holds(c) };
}

// The ledger card's lines in cents, chosen so both equations add up exactly
// as shown (11 Nov). In each equation two sides are shown
// rounded down on their own and the third is their difference:
//   - still vesting and the balance are the page's own figures (the lede, the
//     newest day's row and the headline), rounded down; so are forfeited,
//     fees earned, received, sent and fees paid, which stay put from day to
//     day while nothing new comes in;
//   - released, the line both equations share, is the balance less the others;
//   - earned is released plus still vesting and forfeited.
// Released and earned are the running totals, which change from one day to
// the next anyway, and each sits within a few cents of its own value (the
// tests bound it). Null when the node's totals don't add up, or when a
// derived line would read below zero: the card then shows each line on its
// own, without the signs.
export function ledgerLines(t) {
  if (!ledgerSums(t).exact) return null;
  const c = {};
  for (const k of ["vesting", "forfeited", "fees_earned", "received", "sent", "fees_paid", "spendable"]) c[k] = units(t[k] == null ? "0" : t[k]) / CENT;
  c.released = c.spendable - c.fees_earned - c.received + c.sent + c.fees_paid;
  c.earned = c.released + c.vesting + c.forfeited;
  return c.released < 0n ? null : c;
}
// Account's lines in cents, by direction A's rule (awards-v3/A,
// 14 Nov 2026): earned, released and forfeited are
// the node's totals rounded down to the cent, so the headline is exact,
// and still vesting is earned less released and forfeited. That figure can
// read a cent above the node's own vesting rounded down (two fractions
// dropped past a cent); the page shows it everywhere, the headline, the
// timeline, the table's newest row and the ledger, so it agrees with
// itself and the ledger's first sum holds as shown. The balance, sent,
// received and fees paid are the node's, rounded down, and fees earned is
// what makes the second sum hold as shown: up to a few cents from the
// node's, since each of the sum's five lines drops its own fraction.
// So every sum keeps its signs. Null when the node's totals don't add up,
// or a derived line would read below zero: the card then shows each line
// on its own, without the signs.
export function accountLines(t) {
  if (!ledgerSums(t).exact) return null;
  const c = {};
  for (const k of ["earned", "released", "forfeited", "received", "sent", "fees_paid", "spendable"]) c[k] = units(t[k] == null ? "0" : t[k]) / CENT;
  c.vesting = c.earned - c.released - c.forfeited;
  c.fees_earned = c.spendable - c.released - c.received + c.sent + c.fees_paid;
  if (c.vesting < 0n || c.fees_earned < 0n) return null;
  c.first = c.second = true;
  return c;
}
// Still vesting after a day by the same rule: what was earned through it
// less what was released and forfeited through it, each rounded down.
export const vestingCents = (earned, released, forfeited) => units(earned) / CENT - units(released) / CENT - units(forfeited) / CENT;
// Cents as the page writes an amount: "18,199.04".
export const centsText = (c) => `${group((c / 100n).toString())}.${(c % 100n).toString().padStart(2, "0")}`;

// POLL_BALLOT_SET's selection: the options chosen, one bit each, the first
// option bit 0 (records.js, txdetails.js and settle.js's records read it).
export function pollChoices(selection) {
  const s = Number(selection);
  if (!Number.isInteger(s) || s <= 0 || s > 0xffffffff) return [];
  return Array.from({ length: 32 }, (_, i) => i + 1).filter((n) => Math.floor(s / 2 ** (n - 1)) % 2 === 1);
}
