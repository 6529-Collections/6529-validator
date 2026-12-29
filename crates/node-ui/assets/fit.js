import { tr } from "./language.js";
// Whether a shared wallet's rules can be met in one transaction (P61 1.9,
// 5.4; CHAIN-SPEC 1.1, 1.5): the guard on the create and change-rules
// screens. The rule for changing the members and rules, and a recovery
// rule, are each met by one transaction carrying every signature they
// need: entry 0 and its co-signers. If the worst set of members such a
// rule may take needs more signatures than one transaction carries,
// makes it larger than the chain takes, or costs more work to check than
// one may, the rule could lock the wallet, so the page refuses it.
//
// The figures are chain-tx's (work.rs `admission_bound`, header.rs's
// signature list, envelope.rs's `unsigned_bytes`), pinned here and read
// from this validator's own node (`GET /v1/ops`, `fit`); the page takes
// the stricter of the two for every value, so a node can make the guard
// refuse more, never pass a rule it shouldn't. tools/fit312.test.mjs and
// chain-api's fit test hold both to the same vectors.
//
// A member's cost is the signatures its approval needs: one secp256k1
// signature for a wallet that signs with one Ethereum key, or, for a
// wallet with signing rules of its own (which can't be a member yet), the
// most keys its own rules take, each priced as a passkey unless its key
// type is known. The page refuses such a member today; the guard covers
// them for when they can approve. Which members have rules of their own
// rests on this validator's answer (GET /wallets/{W}): a node that hides
// a member's rules gets it priced as one key, the same end as a member
// adding rules later, which the LATER_RULES note covers.
//
// The work is step 9's for a later change that sets a policy of the same
// size as this one, the most it can be for that: chain-tx's
// `admission_bound`, then every member's wallet record read
// (chain-exec signer.rs `member_wallets_read`: the absent read for a
// member with none, the record's read up to its bound for one with rules).

import { POLICY_STRUCTS, TX_HEADER } from "./chain.js";

// chain-tx's figures for the rule sets that run shared wallets (the W1
// price table): header.rs MAX_SIGNATURES, multisig.rs MAX_COSIGNERS,
// rules.rs maxTxBytes and maxTxWork, stateRuPerByte, work.rs's sigWork
// by key type, the co-signer's reads, POLICY_READ_MAX, the envelope's
// state, an AccountPolicy record's bound bytes (34 + 4,022 + 64), the
// shared accounts row's opWork: the base of POLICY_SET and RECOVERY_START,
// each member's reads and POLICY_SET's subset charge; and step 9's read of
// each member's wallet record: the absent read, or a wallet record's read
// at its bound (wallet_rules.rs WALLET_POLICY_READ_MAX).
export const PINS = {
  maxSignatures: 16,
  maxCosigners: 15,
  maxTxBytes: 4_096,
  maxTxWork: 6_000_000,
  stateRuPerByte: 50,
  sigWork: { 1: 90_000, 5: 135_000, 6: 135_000 },
  cosigner: 7_400,
  policyReadMax: 48_264,
  envelopeStateBytes: 236,
  policyRecordBytes: 4_120,
  newMember: 3_700,
  boundMember: 3_700,
  subset: 14,
  base: { POLICY_SET: 32_700, RECOVERY_START: 32_700 },
  absent: 2_400,
  memberRecordReadMax: 48_240,
};
// Row 18 raises the work limit. Keep the earlier limit until the node
// reports the exact new value. An unknown higher value grants no extra work.
const RULE_18_WORK = 6_150_000;
const LIMITS = ["maxSignatures", "maxCosigners", "maxTxBytes", "maxTxWork"];
const nat = (v) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);

// The figures the guard uses: for each, the stricter of the page's and the
// node's (`fit` in GET /v1/ops), a limit the lower and a cost the higher.
// A figure the node doesn't give, or gives malformed, is the page's.
export function figures(node) {
  const n = node && typeof node === "object" ? node : {};
  const pick = (k) => {
    const v = nat(n[k]);
    if (v === null) return PINS[k];
    if (k === "maxTxWork" && v === RULE_18_WORK) return v;
    return LIMITS.includes(k) ? Math.min(PINS[k], v) : Math.max(PINS[k], v);
  };
  const out = {};
  for (const k of Object.keys(PINS)) {
    if (k === "sigWork" || k === "base") continue;
    out[k] = pick(k);
  }
  const sw = n.sigWork && typeof n.sigWork === "object" ? n.sigWork : {};
  out.sigWork = {};
  for (const t of Object.keys(PINS.sigWork)) {
    const v = nat(sw[t]);
    out.sigWork[t] = v === null ? PINS.sigWork[t] : Math.max(PINS.sigWork[t], v);
  }
  const b = n.base && typeof n.base === "object" ? n.base : {};
  out.base = {};
  for (const op of Object.keys(PINS.base)) {
    const v = nat(b[op]);
    out.base[op] = v === null ? PINS.base[op] : Math.max(PINS.base[op], v);
  }
  return out;
}

// ---------------------------------------------------------------- bytes
// CE's sizes (P28): fixed integers and words, a list a uint32 count, bytes
// and strings a uint32 length.
const FIXED = /^(?:uint|int)(\d+)$/;
function ceSize(type, v, structs) {
  if (type.endsWith("[]")) {
    const t = type.slice(0, -2);
    return 4 + (v || []).reduce((s, x) => s + ceSize(t, x, structs), 0);
  }
  if (structs[type]) return structs[type].reduce((s, [name, t]) => s + ceSize(t, v[name], structs), 0);
  const m = FIXED.exec(type);
  if (m) return Number(m[1]) / 8;
  if (type === "address") return 20;
  const w = /^bytes(\d+)$/.exec(type);
  if (w) return Number(w[1]);
  if (type === "bytes") return 4 + (String(v || "0x").length - 2) / 2;
  if (type === "string") return 4 + new TextEncoder().encode(String(v || "")).length;
  throw new Error(`no CE size for ${type}`);
}
const POLICY_BODY = [["version", "uint8"], ["members", "PolicyMember[]"], ["nodes", "PolicyNode[]"]];
// The header's bytes (header.rs `TxHeader::encode`), as the page's drafts
// carry it: its fixed fields, and a flag byte each for the session key's
// authRef, the Ethereum reference and the sponsor, which none of them
// sets (each would add its 32, 40 or 32 bytes).
const OPTIONAL = new Set(["authRef", "ethRefNumber", "ethRefHash", "sponsorRef"]);
export const HEADER_BYTES = TX_HEADER.filter(([n]) => !OPTIONAL.has(n)).reduce((s, [, t]) => s + ceSize(t, 0, {}), 0) + 3;
// The unsigned transaction (envelope.rs `unsigned_bytes`): the schema and
// its version (2 bytes each), the network, the header, the operation's
// type and version (2 each), and the body: POLICY_SET's and
// RECOVERY_START's are a Policy.
export function unsignedBytes(body) {
  return 2 + 2 + 32 + HEADER_BYTES + 2 + 2 + ceSize("Policy", body, { ...POLICY_STRUCTS, Policy: POLICY_BODY });
}
// One signature entry (header.rs `encode_signatures`): role and key type,
// then `sig` and `proof`, each with a uint32 length. A secp256k1
// signature is 65 bytes with no proof; a raw P-256 key's 64 with its
// 33-byte key; a passkey's 64 with its WebAuthnProof at the largest one
// signature takes without a batch: keyDesc6 at 99 bytes, the fixed 8, and
// a 160-byte tail, with their lengths and the empty batch's count (279).
export const ENTRY_BYTES = { 1: 75, 5: 74 + 33, 6: 74 + 279 };

// ---------------------------------------------------------------- a rule
// The rules that must always be met for the wallet not to lock: changing
// the members and rules, and a recovery.
const CLASSES = { policy: 2, recovery: 3 };
const OPS = { 1: "member", 2: "all", 3: "any", 4: "atLeast" };
const argByte = (hex) => parseInt(String(hex || "0x").slice(2, 4) || "0", 16);
// A class's nodes in the body, in order (inputs index them).
const runOf = (body, cls) => (body.nodes || []).filter((n) => Number(n.class) === cls);
// Whether a rule holds only MEMBER, ALL, ANY and AT_LEAST (it signs
// directly, and POLICY_SET's subset charge counts it).
const plain = (run) => run.length > 0 && run.every((n) => OPS[Number(n.op)]);

// The worst a rule may need, dimension by dimension: for each of the
// signatures, their bytes, their sigWork and the records read for members
// with rules of their own, the most any set of members that meets the
// rule needs. ALL adds its inputs, ANY takes the worst, AT_LEAST k the k
// worst. Each dimension is its own worst, so the whole is an upper bound.
function worst(run, i, costs, dim) {
  const n = run[i];
  const kids = () => (n.inputs || []).map((j) => worst(run, Number(j), costs, dim));
  switch (OPS[Number(n.op)]) {
    case "member": return dim(costs[argByte(n.arg)]);
    case "all": return kids().reduce((s, x) => s + x, 0);
    case "any": return Math.max(0, ...kids());
    case "atLeast": {
      const k = argByte(n.arg);
      return kids().sort((a, b) => b - a).slice(0, k).reduce((s, x) => s + x, 0);
    }
    default: return Infinity;
  }
}

// A member's cost: `keys`, one key type per signature its approval needs
// (null for a type the page doesn't know, priced as the costliest), and
// `ruled`, whether its approval reads a record of rules of its own.
export const PLAIN = { keys: [1], ruled: false };
const costOf = (c) => (c && Array.isArray(c.keys) && c.keys.length ? c : PLAIN);

// What one transaction under rule `cls` of `body` needs at worst, and
// whether it fits: `op` is the operation that rule signs, POLICY_SET for
// the rules and RECOVERY_START for a recovery. `costs[i]` is member i's.
// Returns { signatures, bytes, step9, members, work, over: [the limits it
// passes], node: [those a node's figure lowered below the page's] }.
export function ruleFit(body, cls, costs, F, op) {
  const run = runOf(body, cls);
  if (!run.length || !plain(run)) return null;
  const root = run.length - 1;
  const all = (body.members || []).map((_, i) => costOf(costs[i]));
  const at = (dim) => worst(run, root, all, dim);
  const signatures = at((c) => c.keys.length);
  const sigBytes = at((c) => c.keys.reduce((s, t) => s + (ENTRY_BYTES[t] || ENTRY_BYTES[6]), 0));
  const sigWork = at((c) => c.keys.reduce((s, t) => s + (F.sigWork[t] || F.sigWork[6]), 0));
  const n = (body.members || []).length;
  const rules = [1, 2, 3].filter((k) => plain(runOf(body, k))).length;
  const subsets = op === "POLICY_SET" ? F.subset * 2 ** Math.min(n, 59) * rules : 0;
  const opWork = F.base[op] + n * (F.newMember + F.boundMember) + subsets;
  // step 9's bound (work.rs `admission_bound`): opWork, the co-signers'
  // reads, sigWork, the envelope's and the record's state, and the
  // account's AccountPolicy read; then the members' own records
  const step9 = opWork + F.cosigner * Math.max(0, signatures - 1) + sigWork
    + (F.envelopeStateBytes + F.policyRecordBytes) * F.stateRuPerByte + F.policyReadMax;
  // and every member's wallet record, read as step 9 reads it
  const members = all.reduce((s, c) => s + (c.ruled ? F.memberRecordReadMax : F.absent), 0);
  const work = step9 + members;
  const bytes = unsignedBytes(body) + 4 + sigBytes;
  const over = [];
  if (signatures > Math.min(F.maxSignatures, 1 + F.maxCosigners)) over.push("signatures");
  if (bytes > F.maxTxBytes) over.push("bytes");
  if (work > F.maxTxWork) over.push("work");
  // a limit the node's figure lowered: the page's own would let it pass
  const pin = Math.min(PINS.maxSignatures, 1 + PINS.maxCosigners);
  const node = over.filter((k) => (k === "signatures" ? signatures <= pin : k === "bytes" ? bytes <= PINS.maxTxBytes : work <= PINS.maxTxWork));
  return { signatures, bytes, step9, members, work, over, node };
}

const RULE_NAME = { 2: "Changing the members and rules", 3: "A recovery" };
// The words for a rule that doesn't fit, by the first limit it passes; a
// limit only this validator's figure sets is named as its own.
const NODE_FIGURE = " That limit is this validator's own figure, stricter than this app's.";
export function refusalWords(cls, fit, F) {
  const name = RULE_NAME[cls];
  const most = Math.min(F.maxSignatures, 1 + F.maxCosigners);
  const own = (k) => ((fit.node || []).includes(k) ? NODE_FIGURE : "");
  if (fit.over.includes("signatures")) return tr`${name} can need ${fit.signatures} signatures, and one transaction carries at most ${most}. Choose fewer required members.${own("signatures")}`;
  if (fit.over.includes("bytes")) return tr`${name} can need more signatures than fit in one transaction. Choose fewer required members, or members whose wallets sign with one Ethereum key.${own("bytes")}`;
  return tr`${name} can need more checking than one transaction may take. Choose fewer members, or fewer required members.${own("work")}`;
}

// The rule for the members and rules, and a recovery rule, of `body`,
// each checked with the operation that carries it. Returns { ok,
// refusals: [words], close }: `close` when one is within a quarter of a
// limit (half the signatures), where a member's own rules added later
// could take it over.
export function policyFit(body, costs, node) {
  const F = figures(node);
  const most = Math.min(F.maxSignatures, 1 + F.maxCosigners);
  const refusals = [];
  let close = false;
  for (const [name, cls] of Object.entries(CLASSES)) {
    const op = name === "recovery" ? "RECOVERY_START" : "POLICY_SET";
    const fit = ruleFit(body, cls, costs, F, op);
    if (!fit) continue;
    if (fit.over.length) refusals.push(refusalWords(cls, fit, F));
    close = close || fit.signatures * 2 >= most || fit.bytes * 4 >= F.maxTxBytes * 3 || fit.work * 4 >= F.maxTxWork * 3;
  }
  return { ok: refusals.length === 0, refusals, close };
}

export const LATER_RULES = "If a member later adds signing rules to its own wallet, that member needs more signatures to approve. Changing these rules could then need more signatures than one transaction carries.";
