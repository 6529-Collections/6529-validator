import { tr } from "./language.js";
// The 6529 NFT (rule version 12): collections, works and their kinds of
// units on the 6529 chain, and what their holders do with them. Each of its
// eight transactions gets its own screen here, as identity.js's changes
// and assets.js's do: make a collection, propose a work, add a kind of
// unit, accept or refuse a work, issue units, send, burn, and claim units
// sent to a wallet that had never signed. The node drafts each one (POST
// /api/v1/chain/id/draft); this page checks the draft field by field,
// nested lists and structs included (checkNftDraft), against what was
// asked before any wallet sees it, shows what will happen and the fee,
// and only then lets the wallet sign. It reads the chain from the node
// (GET /api/v1/chain/id/works, collections, holdings, units and receipts)
// and nothing from anywhere else.
//
// Units sit at wallets, never in an identity. An identity makes
// collections and works, adds kinds of units, accepts and issues: a wallet
// in it signs. Sending, burning and claiming are the holding wallet's own.
// Units sent or issued to a wallet that has never signed on the chain wait
// there in a receipt until it claims them, and come back to the sender
// after 30 days (the chain's receiptExpiryMs). The screens say so before
// anyone signs.

import { h, icon, btn, postJson, appTalks, lostAnswer, whenHere, short, opsOpen } from "./lib.js";
import { discover, foundWallets, sessionLink, linkButton } from "./grant.js";
import { levelHandles, matchesHandle, lookupHandle, displayHandle, amount, feeAmount, isAddress, checksumOk, eip712Digest, addressWord, keccak256, TX_HEADER, MAINNET_NETWORK_ID, MAX_WINDOW_MS } from "./chain.js";
import { ID_API, normalizeSig, payerFrom, reserveOf, leftoverOf, dayWords } from "./identity.js";
import { layout, nodeNow } from "./send.js";
import { myWallet } from "./chainauth.js";
// records.js may import families (through txfamilies.js): its helper is called inside functions only.
import { exactAt } from "./records.js";

// ---------------------------------------------------------------- the routes
export const NFT_PATH = "/nft";
export const COLLECTION_NEW = "/nft/collection/new";
export const WORK_NEW = "/nft/work/new";
export const CLASS_PATH = "/nft/class";
export const ACCEPT_PATH = "/nft/accept";
export const MINT_PATH = "/nft/mint";
export const SEND_PATH = "/nft/send";
export const BURN_PATH = "/nft/burn";
export const CLAIM_PATH = "/nft/claim";
const SCREENS = [COLLECTION_NEW, WORK_NEW, CLASS_PATH, ACCEPT_PATH, MINT_PATH, SEND_PATH, BURN_PATH, CLAIM_PATH];
// A work's page and each action on it, a collection's page, one receipt's claim.
const WORK_ONE = /^\/nft\/work\/(0x[0-9a-fA-F]{64})(?:\/(class|accept|mint|send|burn))?$/;
const COLLECTION_ONE = /^\/nft\/collection\/(0x[0-9a-fA-F]{64})$/;
const CLAIM_ONE = /^\/nft\/claim\/(0x[0-9a-fA-F]{64})$/;
export const WORK_ACTIONS = ["class", "accept", "mint", "send", "burn"];
const PATH_OF = { class: CLASS_PATH, accept: ACCEPT_PATH, mint: MINT_PATH, send: SEND_PATH, burn: BURN_PATH };
export const workPath = (id) => `/nft/work/${lc(id)}`;
export const collectionPath = (id) => `/nft/collection/${lc(id)}`;
export function nftRoute(p) {
  const s = String(p || "");
  if (s === NFT_PATH || SCREENS.includes(s)) return { page: s };
  let m;
  if ((m = WORK_ONE.exec(s))) return { work: lc(m[1]), action: m[2] || null };
  if ((m = COLLECTION_ONE.exec(s))) return { collection: lc(m[1]) };
  if ((m = CLAIM_ONE.exec(s))) return { page: CLAIM_PATH, receipt: lc(m[1]) };
  return null;
}
export const isNftPath = (p) => !!nftRoute(p);
// The Transactions page's entries, each opening its screen.
export const hasNftScreen = (p) => SCREENS.includes(p);
const DRAFT = `${ID_API}/draft`;
const SUBMIT = `${ID_API}/submit`;
const HEAD = "?at=head";

// ---------------------------------------------------------------- values
const ZERO32 = "0x" + "0".repeat(64);
const lc = (a) => String(a == null ? "" : a).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const isId = (x) => /^0x[0-9a-f]{64}$/.test(lc(x));
const mono = (a) => h("span.mono", short(a));
const group = (t) => String(t).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
const count = (n, one, many) => (BigInt(n) === 1n ? `1 ${one}` : `${group(String(n))} ${many}`);
// The most units of a class and of any quantity (2^63 - 1).
export const MAX_QUANTITY = (1n << 63n) - 1n;
// The most numbered units one issue makes (a fixed handler bound; the
// chain's maxMintUnits may be lower).
export const MAX_MINT_UNITS = 16;
// rule version 12's row, where the node doesn't say (GET ops' nft).
export const RECEIPT_DAYS_DEFAULT = 30;
const RECIPIENT_ADDRESS = 2;
// Enumerations, as chain-tx's nft_ops names them.
export const ROLE = { ORIGINAL: 1, AP: 2, PP: 3, HC: 4, BAT: 5, TRIAL: 6, EDITION: 7, OPEN: 8 };
export const NUMBERING = { POOLED: 1, NUMBERED: 2 };
export const RESALE = { NONE: 0, PRICE: 1, GAIN: 2 };
const POWER = { MINT: 1, ADD_CLASS: 2 };
const HOLDER_CREATOR = 1, RULE_PRIMARY = 1;
const TIER_WAIVED = 3, TIER_IN_COLLECTION = 0;
const STORED = 1, EXTERNAL = 2, FROZEN = 1;
const FIXED = 1, IDENTICAL = 1, FREE = 1;

// ---------------------------------------------------------------- plain words
// What each kind of unit is called on the page.
export const ROLE_WORDS = {
  [ROLE.ORIGINAL]: "The original", [ROLE.AP]: "Artist proofs", [ROLE.PP]: "Printer proofs", [ROLE.HC]: "Copies not for sale",
  [ROLE.BAT]: "Approval proofs", [ROLE.TRIAL]: "Trial proofs", [ROLE.EDITION]: "Edition", [ROLE.OPEN]: "Open edition",
};
const ROLE_OF_READ = { ORIGINAL: ROLE.ORIGINAL, EDITION: ROLE.EDITION, OPEN: ROLE.OPEN };
// A class as the work read gives it, in a few words: "The original",
// "Edition of 100", "Artist proofs (5)".
export function classLabel(c) {
  if (!c) return "";
  const r = typeof c.role === "number" ? c.role : ROLE_OF_READ[c.role] || 0;
  if (r === ROLE.ORIGINAL) return tr("The original");
  const cap = digits(String(c.cap)) ? group(String(c.cap)) : "?";
  if (r === ROLE.EDITION) return tr`Edition of ${cap}`;
  return `${ROLE_WORDS[r] || "Units"} (${cap})`;
}
// The rights statements this page offers, each as the body writes it:
// `line` the form's note, `words` what the description file commits for
// good, in the third person. CC0's grants set all sixteen slots, AI
// training included, to granted.
export const RIGHTS = {
  cc0: { label: "Free for anyone to use (CC0)", basis: 4, grants: 0x55555555, line: "Anyone may copy, show, change, sell, sample or train AI on it, with no permission needed.", words: "Anyone may copy, show, change, sell, sample or train AI on it, with no permission needed." },
  copyright: { label: "You keep the copyright", basis: 1, grants: 0, line: "Your identity keeps the copyright. Holders own their units, not the right to copy the work.", words: "The creators keep the copyright. Holders own their units, not the right to copy the work." },
  unstated: { label: "Not stated", basis: 6, grants: 0, line: "The chain records that no rights were stated.", words: "No rights were stated." },
};
// A work's rights as the work read gives them, in words.
export function rightsWords(r) {
  if (!r) return tr("Not stated");
  const all = Number(r.grants) === 0x55555555;
  if (r.basis === "PUBLIC_DOMAIN" && all) return tr`Free for anyone to use. ${RIGHTS.cc0.words}`;
  if (r.basis === "COPYRIGHT") return tr`The creators keep the copyright.${all ? " " + RIGHTS.cc0.words : " Holders own their units, not the right to copy the work."}`;
  return BASIS_WORDS[r.basis] || tr("Stated");
}
const BASIS_WORDS = { COPYRIGHT: "The creator keeps the copyright", LICENSE: "Under a license", STATUTE: "Set by law", PUBLIC_DOMAIN: "Free for anyone to use", CONTRACT: "Under a contract", UNSPECIFIED: "Not stated" };

// The plain words for each value rule version 12 doesn't open yet, by the
// transaction and the body field the chain names in its refusal (0x010A).
// The screens offer none of these values; a refusal that names one still
// gets these words, never a code.
export const TIER_WORDS = "Museum conservation tiers open when the chain can check storage receipts. For now conservation is waived.";
export const OPEN_REASONS = {
  tier: TIER_WORDS,
  storageWaiver: "Waiving storage receipts opens with the museum tiers.",
  edit: "Editing a work after it is made opens in a later release. A work is fixed for good for now.",
  state: "Works that change state open in a later release.",
  taking: "Powers that let someone take back, freeze or recover a holder's units are not offered.",
  bindRelease: "Releasing bound units opens with bound units, in a later release.",
  attestSet: "Attestor sets open in a later release.",
  notPower: "This is not a power.",
  holder: "For now a power is held by the first creator or by the work's controller.",
  rule: "Powers that need several creators to agree open in a later release. For now the first creator decides.",
  onChain: "Keeping the work itself on the chain opens in a later release. Choose stored or kept elsewhere.",
  mutable: "Works that can change after they are made open in a later release. A work is fixed for good for now.",
  splitIdentity: "A split pays a wallet. Choose one of the identity's wallets.",
  splitPot: "Paying a class's own pot opens in a later release.",
  role: "This kind of unit opens with its own kind of supply, in a later release.",
  openEdition: "An open edition is sold in a timed sale, which opens in a later release.",
  variation: "Units that differ from one another open in a later release. Every unit of a kind is the same for now.",
  window: "Timed sales open in a later release.",
  market: "Auctions open with the market.",
  decision: "Prizes from a wave's decision open in a later release.",
  supply: "This kind of supply opens in a later release.",
  sale: "Selling straight from the class opens with timed sales, in a later release.",
  numbering: "This numbering opens in a later release. Choose numbered or counted units.",
  binding: "Units bound to their holder open in a later release. Every unit can be sent for now.",
  giftFee: "A fee on gifts opens in a later release. Gifts are free for now.",
  noGifts: "Kinds of units that can be sold but not given open with the market.",
  newHigh: "A royalty on each new high price opens with the market. Choose a royalty on the price or on the gain.",
  toIdentity: "Units go to a wallet. Choose one of the identity's wallets.",
  asReceipt: "Units sent to a wallet that has never signed wait for it to claim them, by themselves. There's no other way to send them.",
  basis: "A rights statement is copyright, a license, a law, the public domain, a contract, or not stated.",
  notTier: "This is not a conservation tier.",
  other: "This choice isn't available.",
};
// The words for a refused value: `op` the transaction's name, `field` the
// body field (1-based) and `item` the list entry (1-based, 0 for none)
// the chain names, `body` what was asked.
export function openReason(op, field, item = 0, body = {}) {
  const R = OPEN_REASONS, b = body || {};
  const at = (list) => (Array.isArray(list) && item > 0 ? list[item - 1] : null);
  const powerWords = (p) => (p === 4 ? R.edit : p === 6 ? R.state : p >= 9 && p <= 11 ? R.taking : p === 12 ? R.bindRelease : p === 13 ? R.attestSet : R.notPower);
  if (op === "COLLECTION_CREATE") return field === 1 ? (Number(b.conservationTier) > 3 ? R.notTier : R.tier) : field === 3 ? R.notPower : R.other;
  if (op === "WORK_CREATE") {
    if (field === 7) return R.onChain;
    if (field === 8) return R.mutable;
    if (field === 9) return Number(b.conservationTier) > 3 ? R.notTier : R.tier;
    if (field === 10) return R.storageWaiver;
    if (field === 11) return R.basis;
    if (field === 12) {
      const t = at(b.powers) || {};
      const p = Number(t.power);
      if (!(p >= 1 && p <= 13) || ![1, 2, 5, 7, 8].includes(p)) return powerWords(p);
      if (![1, 2].includes(Number(t.holder))) return R.holder;
      return R.rule;
    }
    if (field === 14 || field === 15) {
      const s = at(field === 14 ? b.primarySplit : b.resaleSplit) || {};
      return Number(s.recipientKind) === 1 ? R.splitIdentity : Number(s.recipientKind) === 3 ? R.splitPot : R.other;
    }
    return R.other;
  }
  if (op === "CLASS_ADD") {
    if (field === 2) return Number(b.role) === ROLE.OPEN ? R.openEdition : R.role;
    if (field === 3) return R.variation;
    if (field === 4) { const s = Number(b.supplyRule); return s === 2 ? R.window : s === 3 ? R.market : s === 4 ? R.decision : R.supply; }
    if (field === 10) return R.numbering;
    if (field === 11) return R.binding;
    if (field === 12) return Number(b.saleHandler) === 5 ? R.market : R.sale;
    if (field === 14) return Number(b.giftRule) === 2 ? R.giftFee : Number(b.giftRule) === 3 ? R.noGifts : R.other;
    if (field === 17) return R.newHigh;
    return R.other;
  }
  if (op === "NFT_MINT" && field === 3) return R.toIdentity;
  if (op === "NFT_TRANSFER") return field === 5 ? R.toIdentity : field === 7 ? R.asReceipt : R.other;
  return R.other;
}

// The chain's refusals of these transactions, in the page's words. `o`:
// { op, body, terms }. A refusal no word is kept for: the chain refused
// it, never its code.
const WORDS = {
  INSUFFICIENT_BALANCE: (o) => (["COLLECTION_CREATE", "WORK_CREATE"].includes(o.op) ? tr("This wallet can't pay the fee and the cost of making it.") : tr("This wallet can't pay the fee.")),
  NOT_AUTHORIZED_FOR_OBJECT: (o) => ({
    WORK_CREATE: "Only the identity that controls the collection can make works in it, and your identity must be the work's first creator.",
    CLASS_ADD: "Only the identity that proposed this draft can add kinds of units to it.",
    CREATOR_ACCEPT: "Only the work's creators can accept it.",
    RECEIPT_ACCEPT: "Only the wallet these units wait for can claim them.",
  })[o.op] || tr("Your identity can't do that with this work."),
  POWER_NOT_HELD: () => tr("Your identity doesn't hold that power over this work."),
  WORK_NOT_OPEN: (o) => (o.op === "CREATOR_ACCEPT" ? tr("This work is open already, so there's nothing to accept.") : tr("This work isn't open yet. Each creator accepts it first.")),
  WORK_RETIRED: (o) => (o.op === "RECEIPT_ACCEPT" ? CLAIM_RETIRED : "This work was made while the network ran on $fake6529, so its units can only be burned now."),
  SUPPLY_CAP: () => tr("That's more than this kind of unit has left to issue."),
  LIMIT: (o) => (o.op === "CLASS_ADD" ? tr("This work has as many kinds of units as a work can have.") : tr`At most ${MAX_MINT_UNITS} numbered units in one go. Issue the rest in another.`),
  RECEIPT_LIMIT: () => tr("Too many sends are waiting to be claimed, by that wallet or from this one. Wait until some are claimed or come back."),
  RECEIPT_EXPIRED: () => tr("The time to claim these ran out. They go back to the wallet that sent them."),
  DRAFT_EXPIRED: () => tr("This draft's time to be accepted ran out. Propose the work again."),
  SPLIT_UNSIGNED: () => tr("A wallet in the payment split hasn't signed on the 6529 chain. Use wallets that have."),
  ORIGINAL_USED: () => tr("This file is already the original of another work."),
  CLASS_RULE: () => tr("A work has one original at most."),
  STALE_VERSION: () => tr("The draft changed since this page read it. Read it again, then accept."),
  NO_CHANGE: () => tr("Your identity accepted this work already."),
  TARGET_INACTIVE: () => tr("One of the creators isn't an active identity."),
  NOT_FOUND: (o) => (o.op === "RECEIPT_ACCEPT" ? tr("Nothing waits under that claim any more: it was claimed or went back.") : tr("That isn't on the chain.")),
  INSUFFICIENT_HOLDING: () => tr("This wallet doesn't hold that many."),
  UNIT_STATE: () => tr("That unit isn't free to move: it may be listed for sale, waiting to be claimed, or held by another wallet."),
  NFT_SELF_TRANSFER: () => tr("That's the wallet sending it. Enter another."),
  COLLECTION_LOCKED: () => tr("This collection takes no more works."),
  COVENANT_BANNED: () => tr("The collection bans one of the powers this work lists."),
  FLOOR_UNMET: () => tr("The conservation items this tier needs aren't all declared."),
  BAD_CID: () => tr("That link isn't an IPFS link the chain takes."),
  PRICE_MISMATCH: () => tr("This kind of unit is free to issue and to send. Nothing is paid for it."),
  CLASS_CLOSED: () => tr("This kind of unit is closed. No more can be issued."),
};
export function nftRefusal(e, o = {}) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  if (err && err.code === "not_admitted") return tr("The chain's rules don't run this change yet, so nothing was changed.");
  const msg = err ? String(err.message || "") : "";
  const m = /^0x([0-9a-fA-F]{4}) ([A-Z0-9_]+)(?:, detail (\d+))?/.exec(msg);
  if (m && m[2] === "BAD_ENUM" && m[3]) {
    const d = Number(m[3]);
    return tr`${openReason(o.op, d >>> 16, d & 0xffff, o.body)} Nothing was changed.`;
  }
  if (m && WORDS[m[2]]) return tr`${WORDS[m[2]](o)} Nothing was changed.`;
  if (e && (e.status === 503 || e.status === 504)) return tr("This validator didn't answer in time. Nothing was changed. Try again in a minute.");
  if (m) return tr("The chain refused it. Nothing was changed.");
  return tr("This validator couldn't prepare the change. Nothing was changed. Try again in a moment.");
}

// ---------------------------------------------------------------- the bodies' types
// Each operation's EIP-712 primary type, its body fields and the structs
// they name, as chain-tx's schema table defines them (P61 "6529 NFT
// basics: rule version 12").
const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];
export const STRUCTS = {
  PowerTerm: [["power", "uint8"], ["holder", "uint8"], ["rule", "uint8"]],
  Share: [["recipientKind", "uint8"], ["recipient", "bytes32"], ["bps", "uint16"]],
  Rights: [["basis", "uint8"], ["licensor", "bytes32"], ["fromMs", "uint64"], ["toMs", "uint64"], ["instrument", "bytes32"], ["grants", "uint32"], ["widenMask", "uint16"]],
  ResaleTerms: [["base", "uint8"], ["rateBps", "uint16"], ["priceRateBps", "uint16"], ["minPerSale", "uint128"], ["maxPerSale", "uint128"], ["termEndMs", "uint64"]],
  MintEntry: [["recipientKind", "uint8"], ["recipient", "bytes32"], ["quantity", "uint64"]],
};
export const OPS = {
  COLLECTION_CREATE: { primary: "CollectionCreate", body: [["conservationTier", "uint8"], ["delayDays", "uint8"], ["bans", "uint8[]"], ["metadataCid", "bytes"]] },
  WORK_CREATE: { primary: "WorkCreate", body: [["collectionId", "bytes32"], ["hasController", "uint8"], ["creators", "bytes32[]"], ["contentRoot", "bytes32"], ["manifestHash", "bytes32"], ["contentCid", "bytes"], ["storageGrade", "uint8"], ["mutability", "uint8"], ["conservationTier", "uint8"], ["floor", "uint16"], ["rights", "Rights"], ["powers", "PowerTerm[]"], ["delayDays", "uint8"], ["primarySplit", "Share[]"], ["resaleSplit", "Share[]"], ["noExport", "uint8"], ["reEditionOf", "bytes32"]] },
  CLASS_ADD: { primary: "ClassAdd", body: [["workId", "bytes32"], ["role", "uint8"], ["variation", "uint8"], ["supplyRule", "uint8"], ["cap", "uint64"], ["startMs", "uint64"], ["endMs", "uint64"], ["decisionId", "bytes32"], ["unitsPerAward", "uint64"], ["numbering", "uint8"], ["binding", "uint8"], ["saleHandler", "uint8"], ["price", "uint128"], ["giftRule", "uint8"], ["giftFee", "uint128"], ["saleFloor", "uint128"], ["resale", "ResaleTerms"], ["perMintMax", "uint32"]] },
  CREATOR_ACCEPT: { primary: "CreatorAccept", body: [["workId", "bytes32"], ["manifestHash", "bytes32"], ["classCount", "uint8"], ["floor", "uint16"], ["accept", "uint8"]] },
  NFT_MINT: { primary: "NftMint", body: [["workId", "bytes32"], ["classIndex", "uint8"], ["mints", "MintEntry[]"], ["pay", "uint128"], ["resultTime", "uint64"], ["awardIndex", "uint32"]] },
  NFT_TRANSFER: { primary: "NftTransfer", body: [["workId", "bytes32"], ["classIndex", "uint8"], ["serial", "uint64"], ["quantity", "uint64"], ["recipientKind", "uint8"], ["recipient", "bytes32"], ["asReceipt", "uint8"], ["fee", "uint128"]] },
  NFT_BURN: { primary: "NftBurn", body: [["workId", "bytes32"], ["classIndex", "uint8"], ["serial", "uint64"], ["quantity", "uint64"]] },
  RECEIPT_ACCEPT: { primary: "ReceiptAccept", body: [["receiptId", "bytes32"], ["fee", "uint128"]] },
};
export const VALID_MS = 3_600_000;
// The structs a body's fields name, through lists.
function structsOf(fields, out = new Set()) {
  for (const [, t] of fields) {
    const base = t.replace(/\[\]$/, "");
    if (STRUCTS[base] && !out.has(base)) { out.add(base); structsOf(STRUCTS[base], out); }
  }
  return out;
}

// ---------------------------------------------------------------- the draft, checked
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => list[i] && list[i].name === n && list[i].type === t);
const strayFields = (obj, want) => !obj || typeof obj !== "object" || Array.isArray(obj) || Object.keys(obj).some((k) => !want.some(([n]) => n === k));
// A leaf value in one form to compare: numbers as decimal strings, a
// string exactly as it is, hex in lower case; null when it isn't one.
function canon(type, v) {
  if (v === null || v === undefined) return null;
  if (/^u?int\d+$/.test(type)) {
    const t = typeof v === "number" && Number.isSafeInteger(v) ? String(v) : typeof v === "string" ? v : null;
    if (t === null || !/^\d+$/.test(t)) return null;
    return BigInt(t).toString();
  }
  if (type === "string") return typeof v === "string" ? v : null;
  return typeof v === "string" && /^0x([0-9a-fA-F]{2})*$/.test(v) ? lc(v) : null;
}
// Whether `got` (the draft's) is exactly `want` (what was asked) as `type`:
// a list entry by entry, a struct field by field with no other field.
export function sameValue(type, got, want) {
  if (type.endsWith("[]")) {
    const inner = type.slice(0, -2);
    return Array.isArray(got) && Array.isArray(want) && got.length === want.length && got.every((g, i) => sameValue(inner, g, want[i]));
  }
  const st = STRUCTS[type];
  if (st) {
    if (strayFields(got, st) || !want || typeof want !== "object") return false;
    return st.every(([n, t]) => sameValue(t, got[n], want[n]));
  }
  const g = canon(type, got);
  return g !== null && g === canon(type, want);
}
// The draft the node sent, checked against what was asked before any
// wallet sees it. `o`: { op, body, principal, signer, networkId, txId,
// shownFee (the most the page showed, never the draft's own answer),
// draftFee (the draft's fee.maxFee), now, validMs, mainnet }. Returns the
// problems; empty means it is exactly that change, from that wallet, with
// nothing else in it.
export function checkNftDraft(typed, o) {
  const spec = OPS[o.op];
  if (!spec) return ["this page doesn't sign that kind of change"];
  if (!typed || typeof typed !== "object") return ["it isn't EIP-712 typed data"];
  const p = [];
  const d = typed.domain || {};
  if (Object.keys(d).sort().join(",") !== "name,salt,version") p.push("its domain isn't name, version and salt");
  if (d.name !== "6529 Network" || d.version !== "1") p.push("its domain isn't the 6529 Network's");
  if (!o.networkId || !same(d.salt, o.networkId)) p.push("its domain is for another network");
  if (o.mainnet && !same(o.networkId, MAINNET_NETWORK_ID)) p.push("this validator names another network than the main one");
  if (typed.primaryType !== spec.primary) p.push(tr`it is a ${JSON.stringify(typed.primaryType)}, not a ${spec.primary}`);
  const t = typed.types || {};
  const bodyName = `${spec.primary}Body`;
  const used = [...structsOf(spec.body)];
  if (!sameFields(t.EIP712Domain, DOMAIN_TYPE)) p.push("its EIP712Domain type isn't the chain's");
  if (!sameFields(t[spec.primary], [["header", "TxHeader"], ["body", bodyName]])) p.push(tr`its ${spec.primary} type isn't the chain's`);
  if (!sameFields(t.TxHeader, TX_HEADER)) p.push("its TxHeader type isn't the chain's");
  if (!sameFields(t[bodyName], spec.body)) p.push(tr`its ${bodyName} type isn't the chain's`);
  for (const s of used) if (!sameFields(t[s], STRUCTS[s])) p.push(tr`its ${s} type isn't the chain's`);
  const extra = Object.keys(t).filter((k) => !["EIP712Domain", spec.primary, "TxHeader", bodyName, ...used].includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {}, hd = m.header || {}, b = m.body || {};
  if (strayFields(m, [["header"], ["body"]]) || strayFields(hd, TX_HEADER) || strayFields(b, spec.body)) p.push("it carries fields its types don't name");
  const want = o.body || {};
  for (const [n, ty] of spec.body) {
    if (!sameValue(ty, b[n], want[n])) { p.push(tr`its ${n} isn't the one you chose`); break; }
  }
  if (!same(hd.principal, o.principal || ZERO32)) p.push(o.principal ? "it is for another identity" : "it is for an identity, not this wallet");
  if (Number(hd.keyType) !== 1 || !isAddress(o.signer) || !same(hd.keyId, addressWord(o.signer))) p.push("its signer isn't the connected wallet");
  if (!same(hd.authRef, ZERO32)) p.push("it names a grant");
  if (Number(hd.feeMode) !== 3 || !same(hd.sponsorRef, ZERO32)) p.push("its fee is paid by someone else");
  if (big(hd.ethRefNumber) !== 0n || !same(hd.ethRefHash, ZERO32)) p.push("it reads Ethereum");
  if (big(hd.tipPerRU) !== 0n) p.push("it adds a tip");
  // the fee limit the wallet signs: the draft's own, and never above what
  // the page showed
  const mf = big(hd.maxFee), shown = o.shownFee == null ? null : big(o.shownFee), drafted = o.draftFee == null ? null : big(o.draftFee);
  if (mf === null || drafted === null || mf !== drafted) p.push("its fee limit isn't the one it gave");
  else if (shown === null || mf > shown) p.push("its fee limit is above the one shown");
  if (big(hd.nonce) === null) p.push("its number isn't a whole number");
  const nb = big(hd.notBefore), ex = big(hd.expiresAt), now = BigInt(Math.floor(o.now));
  const asked = BigInt(o.validMs || VALID_MS);
  if (nb === null || ex === null || ex <= nb || ex > now + asked + 120_000n) p.push("it stays valid longer than asked");
  else if (ex < now + asked - 600_000n) p.push("it was made more than ten minutes ago");
  else if (nb > now + 60_000n) p.push("its start time isn't now");
  else if (ex - nb > MAX_WINDOW_MS) p.push("its window is longer than the chain allows");
  if ("txId" in o && !p.length) {
    const dg = eip712Digest(typed);
    if (!dg || typeof o.txId !== "string" || !same(dg, o.txId)) p.push("its ID isn't the digest your wallet signs");
  }
  return p;
}

// ---------------------------------------------------------------- hashes, links and the description file
// keccak-256 of a file's bytes, fast enough for a large picture or film:
// 32-bit halves of each lane (chain.js's keccak256 works in BigInts, for
// addresses and drafts). The same function; the tests compare them.
const RC64 = [0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n, 0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x80000001n, 0x8000000080008008n];
const RC_LO = RC64.map((x) => Number(x & 0xffffffffn)), RC_HI = RC64.map((x) => Number(x >> 32n));
const ROTS = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
function permute(s) {
  const C = new Uint32Array(10), B = new Uint32Array(50);
  for (let r = 0; r < 24; r++) {
    for (let x = 0; x < 5; x++) {
      C[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
      C[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
    }
    for (let x = 0; x < 5; x++) {
      const p = (x + 4) % 5, n = (x + 1) % 5;
      const lo = C[2 * p] ^ ((C[2 * n] << 1) | (C[2 * n + 1] >>> 31));
      const hi = C[2 * p + 1] ^ ((C[2 * n + 1] << 1) | (C[2 * n] >>> 31));
      for (let y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= lo; s[2 * (x + y) + 1] ^= hi; }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y, k = ROTS[i], to = 2 * (y + 5 * ((2 * x + 3 * y) % 5));
        const lo = s[2 * i], hi = s[2 * i + 1];
        if (k === 0) { B[to] = lo; B[to + 1] = hi; }
        else if (k < 32) { B[to] = (lo << k) | (hi >>> (32 - k)); B[to + 1] = (hi << k) | (lo >>> (32 - k)); }
        else if (k === 32) { B[to] = hi; B[to + 1] = lo; }
        else { const j = k - 32; B[to] = (hi << j) | (lo >>> (32 - j)); B[to + 1] = (lo << j) | (hi >>> (32 - j)); }
      }
    }
    for (let i = 0; i < 25; i++) {
      const row = 5 * Math.floor(i / 5), a = row + ((i % 5) + 1) % 5, c = row + ((i % 5) + 2) % 5;
      s[2 * i] = B[2 * i] ^ (~B[2 * a] & B[2 * c]);
      s[2 * i + 1] = B[2 * i + 1] ^ (~B[2 * a + 1] & B[2 * c + 1]);
    }
    s[0] ^= RC_LO[r];
    s[1] ^= RC_HI[r];
  }
}
// A keccak-256 over chunks given in turn: update(bytes) as often as
// needed, then digest(), "0x" and 64 hex digits.
export function keccakStream() {
  const rate = 136, s = new Uint32Array(50), block = new Uint8Array(rate);
  let fill = 0;
  const absorb = () => {
    for (let i = 0; i < 34; i++) s[i] ^= block[4 * i] | (block[4 * i + 1] << 8) | (block[4 * i + 2] << 16) | (block[4 * i + 3] << 24);
    permute(s);
  };
  return {
    update(bytes) {
      for (let i = 0; i < bytes.length;) {
        const take = Math.min(rate - fill, bytes.length - i);
        for (let k = 0; k < take; k++) block[fill + k] = bytes[i + k];
        fill += take; i += take;
        if (fill === rate) { absorb(); fill = 0; }
      }
    },
    digest() {
      block.fill(0, fill);
      block[fill] ^= 0x01;
      block[rate - 1] ^= 0x80;
      absorb();
      let out = "0x";
      for (let i = 0; i < 8; i++) { const w = s[i]; for (let b = 0; b < 4; b++) out += ((w >>> (8 * b)) & 0xff).toString(16).padStart(2, "0"); }
      return out;
    },
  };
}
export function keccakBytes(bytes) {
  const k = keccakStream();
  k.update(bytes);
  return k.digest();
}
// A file's keccak-256, read 4 MiB at a time so a large film doesn't fill
// the tab's memory; `progress(done, size)` after each piece.
export const CHUNK = 4 << 20;
export async function hashFile(file, progress = () => {}) {
  const k = keccakStream();
  for (let off = 0; off < file.size; off += CHUNK) {
    const piece = new Uint8Array(await file.slice(off, Math.min(file.size, off + CHUNK)).arrayBuffer());
    k.update(piece);
    progress(Math.min(file.size, off + CHUNK), file.size);
  }
  return k.digest();
}
const hexBytes = (x) => { const s = String(x).slice(2), out = []; for (let i = 0; i < s.length; i += 2) out.push(parseInt(s.slice(i, i + 2), 16)); return out; };
const utf8 = (t) => [...new TextEncoder().encode(String(t))];
const word32 = (n) => { const out = new Array(32).fill(0); let v = BigInt(n); for (let i = 31; i >= 0 && v > 0n; i--) { out[i] = Number(v & 0xffn); v >>= 8n; } return out; };
// A commitment over an off-chain document (P40 5.2): H("6529.OffchainDoc.v1",
// uint8 docClass, bytes32 nonce, bytes32 keccak256(docBytes)), where H is
// keccak256 of the name's tag and the fields' ABI words.
export const DOC_WORK_MANIFEST = 12;
export function docCommitment(docClass, nonce, doc) {
  const tag = hexBytes("0x" + keccak256(utf8("6529.OffchainDoc.v1")));
  const bytes = typeof doc === "string" ? new TextEncoder().encode(doc) : doc;
  const docHash = hexBytes(keccakBytes(bytes));
  return "0x" + keccak256([...tag, ...word32(docClass), ...hexBytes(nonce), ...docHash]);
}
// JSON in canonical form (RFC 8785, JCS) for the page's own documents:
// keys sorted, no spaces; their values are strings, whole numbers, lists
// and objects with no number-like keys.
export function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`;
  return JSON.stringify(v === undefined ? null : v);
}
// The work's description file (its manifest, P68 3.1): what it is called,
// its original file's fingerprint and link, who made it and its rights,
// with the nonce its commitment carries. Its fingerprint goes on the
// chain as the work's manifestHash; the file stays with its maker.
export const MANIFEST_SCHEMA = "6529.WorkManifest.v0";
export function workManifest(o) {
  return {
    schema: MANIFEST_SCHEMA,
    canonicalization: "JCS",
    nonce: o.nonce,
    display: { title: o.title, description: o.description || "" },
    renditions: [{ original: true, name: o.fileName || "", mediaType: o.mediaType || "", bytes: Number(o.size) || 0, hash: { algorithm: "keccak256", value: o.contentRoot }, cid: o.cidText || null }],
    creators: o.creators,
    license: { basis: o.rightsKey, words: (RIGHTS[o.rightsKey] || {}).words || "" },
  };
}
// A description file a person picks, checked against a work as the chain
// holds it (`w`: manifestHash, contentRoot, creators, rights): the
// commitment over the file's exact bytes with the nonce it carries; then
// its one fixed form (JCS), and that it says what the work says: its
// schema, the original file's fingerprint, the creators in order, and the
// rights. { ok, title, description, rights }; { named, problem } when it is
// the file the work names but says something else; { problem } otherwise.
const RIGHTS_OF_BASIS = { PUBLIC_DOMAIN: "cc0", COPYRIGHT: "copyright", UNSPECIFIED: "unstated" };
const RIGHTS_SAY = { cc0: "anyone may copy the work", copyright: "the creators keep the copyright", unstated: "no rights were stated" };
export function checkManifest(input, w) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const MISS = "Doesn't match: this isn't the description file this work names. A copy opened and saved again in an editor may no longer match; use the file as it was first saved.";
  let text = null, m = null;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); m = JSON.parse(text); } catch (_) { m = null; }
  if (!m || typeof m !== "object" || typeof m.nonce !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(m.nonce)) return { problem: MISS };
  if (!same(docCommitment(DOC_WORK_MANIFEST, m.nonce, bytes), w.manifestHash)) return { problem: MISS };
  // the file the work names: does it say what the work says?
  const differs = [];
  if (canonicalJson(m) !== text) differs.push("it isn't written in the one fixed form, so another app could show it differently");
  if (m.schema !== MANIFEST_SCHEMA) differs.push("it is of another kind than this page reads");
  const r = Array.isArray(m.renditions) ? m.renditions.find((x) => x && x.original) : null;
  if (!r || !r.hash || r.hash.algorithm !== "keccak256" || !same(r.hash.value, w.contentRoot)) differs.push("it names another original file");
  const want = (w.creators || []).map(lc), got = Array.isArray(m.creators) ? m.creators.map(lc) : [];
  if (want.length !== got.length || want.some((c, i) => c !== got[i])) differs.push("it names other creators");
  const l = m.license && typeof m.license === "object" ? m.license : {};
  const chain = RIGHTS_OF_BASIS[(w.rights || {}).basis] || null;
  if (l.basis !== chain) differs.push(`it says ${RIGHTS_SAY[l.basis] || "other rights"}; the work on the chain says ${chain ? RIGHTS_SAY[chain] : "other rights"}`);
  if (differs.length) return { named: true, problem: tr`This is the description file the work names, but it says something else than the work: ${differs.join("; ")}. Ask the maker before you accept.` };
  const d = m.display && typeof m.display === "object" ? m.display : {};
  // the rights in the page's own words for that basis; a file in other words says so
  const std = (RIGHTS[l.basis] || {}).words || "";
  return { ok: true, title: String(d.title || ""), description: String(d.description || ""), rights: std, rightsDiffer: String(l.words || "") !== std };
}
// IPFS links: a CID as the chain takes it, binary CIDv1 (0x01, a codec
// varint of one or two bytes, then the sha2-256 multihash 0x12 0x20 and its
// 32 bytes), from a link a person pastes: ipfs://, /ipfs/, a CIDv1 in
// base32 (b…) or a CIDv0 (Qm…). Returns { hex, text } or { problem }.
const B32 = "abcdefghijklmnopqrstuvwxyz234567";
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base32Bytes(t) {
  let bits = 0, v = 0;
  const out = [];
  for (const ch of t) {
    const i = B32.indexOf(ch);
    if (i < 0) return null;
    v = (v << 5) | i; bits += 5;
    if (bits >= 8) { out.push((v >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return out;
}
export function base32Text(bytes) {
  let bits = 0, v = 0, out = "";
  for (const b of bytes) { v = ((v << 8) | b) & 0xffff; bits += 8; while (bits >= 5) { out += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(v << (5 - bits)) & 31];
  return out;
}
function base58Bytes(t) {
  let n = 0n;
  for (const ch of t) { const i = B58.indexOf(ch); if (i < 0) return null; n = n * 58n + BigInt(i); }
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const ch of t) { if (ch !== "1") break; out.unshift(0); }
  return out;
}
const isChainCid = (b) => {
  if (!b || b[0] !== 0x01) return false;
  const two = (b[1] & 0x80) !== 0;
  if (two && (b[2] === 0x00 || (b[2] & 0x80) !== 0)) return false;
  const at = two ? 3 : 2;
  return b.length === at + 34 && b[at] === 0x12 && b[at + 1] === 0x20;
};
export function parseCid(raw) {
  let t = String(raw || "").trim();
  if (!t) return { problem: tr("Enter its IPFS link.") };
  t = t.replace(/^ipfs:\/\//i, "").replace(/^\/?ipfs\//i, "").replace(/\/.*$/, "");
  let b = null;
  if (/^Qm[1-9A-HJ-NP-Za-km-z]{44}$/.test(t)) {
    const mh = base58Bytes(t);
    b = mh && mh.length === 34 && mh[0] === 0x12 && mh[1] === 0x20 ? [0x01, 0x70, ...mh] : null;
  } else if (/^b[a-z2-7]+$/.test(t)) b = base32Bytes(t.slice(1));
  if (!b) return { problem: tr("That isn't an IPFS link. It starts with bafy, bafk or Qm.") };
  if (!isChainCid(b)) return { problem: tr("The chain takes IPFS links made with sha2-256, as most are. This one isn't.") };
  return { hex: "0x" + b.map((x) => x.toString(16).padStart(2, "0")).join(""), text: "b" + base32Text(b) };
}
// A CID the chain holds, as a link a person reads: b and base32.
export const cidText = (hex) => (typeof hex === "string" && /^0x([0-9a-f]{2})+$/i.test(hex) ? "b" + base32Text(hexBytes(hex)) : null);
// 32 random bytes as "0x" and hex: a document's nonce.
function nonce32() {
  const b = new Uint8Array(32);
  (globalThis.crypto || window.crypto).getRandomValues(b);
  return "0x" + [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// ---------------------------------------------------------------- percentages
// A share typed as a percent, with at most two places, to basis points.
export function parseShare(text) {
  const t = String(text == null ? "" : text).trim().replace(/%$/, "").trim();
  if (!/^\d{1,3}(\.\d{1,2})?$/.test(t)) return { problem: tr("A percent, with at most 2 decimal places.") };
  const [w, f = ""] = t.split(".");
  const bps = Number(w) * 100 + Number((f + "00").slice(0, 2));
  if (bps <= 0) return { problem: tr("More than 0%.") };
  if (bps > 10000) return { problem: tr("At most 100%.") };
  return { bps };
}
export const percentText = (bps) => { const b = Number(bps); return `${Math.floor(b / 100)}${b % 100 ? `.${String(b % 100).padStart(2, "0").replace(/0$/, "")}` : ""}%`; };
// A whole number of units: 1 to `most`, thousands commas allowed.
export function parseCount(text, most = MAX_QUANTITY) {
  const t = String(text == null ? "" : text).trim();
  if (!t) return { problem: tr("Enter a number.") };
  if (!/^(\d+|\d{1,3}(,\d{3})+)$/.test(t)) return { problem: tr("Whole units only.") };
  const n = BigInt(t.replace(/,/g, ""));
  if (n < 1n) return { problem: tr("At least 1.") };
  if (n > most) return { problem: tr`At most ${group(most.toString())}.` };
  return { n };
}
// An address in a field: none, or the words for its problem.
export function addressWords(a) {
  if (!a) return tr("Enter an address.");
  if (/^0x[0-9a-fA-F]{64}$/.test(a)) return OPEN_REASONS.toIdentity;
  if (!isAddress(a)) return tr("An address is 0x and 40 letters or digits.");
  if (!checksumOk(a)) return tr("One letter's case is wrong. Check the address where you copied it.");
  if (/^0x0{40}$/.test(a)) return tr("That's the zero address. Nothing sent there can be moved again.");
  return null;
}

// ---------------------------------------------------------------- the bodies
const word = (a) => addressWord(lc(a));
export const collectionBody = (o) => ({ conservationTier: TIER_WAIVED, delayDays: 0, bans: [], metadataCid: o.cid || "0x" });
const firstCreator = (power) => ({ power, holder: HOLDER_CREATOR, rule: RULE_PRIMARY });
const shareOf = (s) => ({ recipientKind: RECIPIENT_ADDRESS, recipient: word(s.to), bps: s.bps });
export function workBody(o) {
  const r = RIGHTS[o.rightsKey];
  return {
    collectionId: o.collectionId || ZERO32, hasController: 0, creators: o.creators.map(lc), contentRoot: o.contentRoot, manifestHash: o.manifestHash,
    contentCid: o.cid || "0x", storageGrade: o.stored ? STORED : EXTERNAL, mutability: FROZEN, conservationTier: o.collectionId ? TIER_IN_COLLECTION : TIER_WAIVED, floor: 0,
    rights: { basis: r.basis, licensor: o.rightsKey === "copyright" ? lc(o.creators[0]) : ZERO32, fromMs: "0", toMs: "0", instrument: ZERO32, grants: r.grants, widenMask: 0 },
    powers: [firstCreator(POWER.MINT), firstCreator(POWER.ADD_CLASS)], delayDays: 0,
    primarySplit: o.primary.map(shareOf), resaleSplit: o.resale.map(shareOf), noExport: 0, reEditionOf: ZERO32,
  };
}
export function classBody(o) {
  const resale = o.resaleBase === RESALE.NONE
    ? { base: 0, rateBps: 0, priceRateBps: 0, minPerSale: "0", maxPerSale: "0", termEndMs: "0" }
    : { base: o.resaleBase, rateBps: o.rateBps, priceRateBps: 0, minPerSale: "0", maxPerSale: "0", termEndMs: "0" };
  return {
    workId: lc(o.workId), role: o.role, variation: IDENTICAL, supplyRule: FIXED, cap: String(o.cap), startMs: "0", endMs: "0", decisionId: ZERO32, unitsPerAward: "0",
    numbering: o.numbering, binding: FREE, saleHandler: 0, price: "0", giftRule: FREE, giftFee: "0", saleFloor: "0", resale, perMintMax: 0,
  };
}
export const acceptBody = (w, accept) => ({ workId: lc(w.workId), manifestHash: lc(w.manifestHash), classCount: Number(w.classCount), floor: Number(w.floor), accept: accept ? 1 : 0 });
export const mintBody = (workId, classIndex, entries) => ({ workId: lc(workId), classIndex: Number(classIndex), mints: entries.map((e) => ({ recipientKind: RECIPIENT_ADDRESS, recipient: word(e.to), quantity: String(e.n) })), pay: "0", resultTime: "0", awardIndex: 0 });
export const sendBody = (workId, classIndex, serial, quantity, to) => ({ workId: lc(workId), classIndex: Number(classIndex), serial: String(serial), quantity: String(quantity), recipientKind: RECIPIENT_ADDRESS, recipient: word(to), asReceipt: 0, fee: "0" });
export const burnBody = (workId, classIndex, serial, quantity) => ({ workId: lc(workId), classIndex: Number(classIndex), serial: String(serial), quantity: String(quantity) });
export const claimBody = (receiptId) => ({ receiptId: lc(receiptId), fee: "0" });

// ---------------------------------------------------------------- who may
// A work's power holder (rule N-W, as the chain reads it): the first
// creator for CREATOR under PRIMARY, the controller for CONTROLLER; null
// when the covenant doesn't list it.
export function powerHolder(w, power) {
  if (!w || !Array.isArray(w.powers)) return null;
  const p = w.powers.find((x) => x && x.power === power);
  if (!p) return null;
  if (p.holder === "CREATOR" && p.rule === "PRIMARY") return Array.isArray(w.creators) && w.creators[0] ? lc(w.creators[0]) : null;
  if (p.holder === "CONTROLLER") return w.controller ? lc(w.controller) : null;
  return null;
}
const RETIRED = "This work was made while the network ran on $fake6529, so its units can only be burned now.";
const CLAIM_RETIRED = "This work was made while the network ran on $fake6529, so these can't be claimed now. They go back to the sender.";
const draftEnded = (w, now) => w.status === "DRAFT" && Number(w.expiresMs) > 0 && now >= Number(w.expiresMs);
// The creators who accepted: one bit each, in the creators' order.
export function acceptedBits(w) {
  const bits = big(w && w.accepted) || 0n;
  return (w && Array.isArray(w.creators) ? w.creators : []).map((_, i) => ((bits >> BigInt(i)) & 1n) === 1n);
}
// Why identity `mine` can't add a kind of unit to work `w`, or null.
export function classWhy(w, mine, o = {}) {
  if (!w) return tr("That work isn't on the chain.");
  if (w.retired) return RETIRED;
  if (!mine) return tr("Adding a kind of unit needs an identity, and this wallet isn't in one.");
  if (w.status === "DRAFT") {
    if (!same(w.maker, mine)) return tr("Only the identity that proposed this draft can add kinds of units to it.");
    if (draftEnded(w, o.now || 0)) return tr("This draft's time to be accepted ran out. Propose the work again.");
  } else if (!same(powerHolder(w, "ADD_CLASS"), mine)) return tr("Only the identity that holds the power to add kinds of units can add one to this work.");
  if (o.most != null && Number(w.classCount) >= Number(o.most)) return tr("This work has as many kinds of units as a work can have.");
  return null;
}
// Why identity `mine` can't accept (or refuse) draft `w`, or null.
export function acceptWhy(w, mine, o = {}) {
  if (!w) return tr("That work isn't on the chain.");
  if (w.status !== "DRAFT") return tr("This work is open already, so there's nothing to accept.");
  if (!mine) return tr("Accepting a work needs an identity, and this wallet isn't in one.");
  const creator = (w.creators || []).some((c) => same(c, mine));
  if (!creator && !same(w.maker, mine)) return tr("Only the work's creators can accept it, and your identity isn't one of them.");
  if (!(Number(w.classCount) >= 1)) return tr("This draft has no kinds of units yet. Its maker adds them before anyone accepts.");
  if (draftEnded(w, o.now || 0)) return tr("This draft's time to be accepted ran out. Propose the work again.");
  return null;
}
// Why identity `mine` can't issue units of work `w`'s class `c`, or null.
export function mintWhy(w, c, mine) {
  if (!w) return tr("That work isn't on the chain.");
  if (w.retired) return RETIRED;
  if (w.status !== "OPEN") return tr("This work isn't open yet. Each creator accepts it first.");
  if (!mine) return tr("Issuing units needs an identity, and this wallet isn't in one.");
  if (!same(powerHolder(w, "MINT"), mine)) return tr("Only the identity that holds the power to issue this work's units can issue them, and this wallet is in another.");
  if (!c) return NO_CLASS;
  if (left(c) === 0n) return tr("All of this kind of unit is issued. No more can be.");
  return null;
}
const NO_CLASS = "This work has no kind of unit yet. Add one first.";
const left = (c) => { const cap = big(c && c.cap), n = big(c && c.minted); return cap !== null && n !== null && cap > n ? cap - n : 0n; };
const numbered = (c) => c && c.numbering === "NUMBERED";

// ---------------------------------------------------------------- the page's state
const flow = (S) => S.nft || (S.nft = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null });
export function resetNftFlow(S) { const F = S.nft; if (F) Object.assign(F, { phase: "idle", msg: null, form: {}, pre: null, signing: null }); }
const isBusy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const mayChange = (S) => !(S.session && S.session.admin === false);
const DIDNT = "This validator didn't answer. Try again in a minute.";
// Before the switch to $6529 (rule N-X): what the switch does to what is
// made now, said before a work or a collection is made.
const switchWords = (S, what) => (S.chain && S.chain.currency && S.chain.currency.test ? `When the network moves from ${curOf(S)} to $6529, ${what} made before then can only be burned. Nobody can send them, issue more or add to them.` : null);

// Reads a form needs, asked once and kept a while.
function asked(S, A, key, load, ttl = 30000) {
  const F = flow(S), now = Date.now();
  const v = F.ask[key];
  if (v && "at" in v && now - v.at < ttl) return v.value;
  if (v && v.busy) return v.value;
  F.ask[key] = { busy: true, value: v && "value" in v ? v.value : undefined };
  load().then((value) => { F.ask[key] = { at: Date.now(), value }; A.rerender(); }, () => { F.ask[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return v && "value" in v ? v.value : undefined;
}
const read = (path) => fetch(path, { credentials: "same-origin", cache: "no-store" }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
// The answer's data, null for 404, "?" for anything else.
const dataOf = (r) => (r.status === 404 ? null : r.status === 200 && r.body ? r.body.data : "?");
const opsOf = (S, A) => asked(S, A, "ops", () => read(`${ID_API}/ops`).then(dataOf), 60000);
const workOf = (S, A, id) => asked(S, A, `w:${lc(id)}`, () => read(`${ID_API}/works/${lc(id)}${HEAD}`).then(dataOf), 10000);
const collectionOf = (S, A, id) => asked(S, A, `c:${lc(id)}`, () => read(`${ID_API}/collections/${lc(id)}${HEAD}`).then(dataOf), 30000);
const listOf = (key) => (r) => { const d = dataOf(r); return d && typeof d === "object" && Array.isArray(d[key]) ? d[key] : d; };
const worksOf = (S, A, p) => asked(S, A, `ws:${lc(p)}`, () => read(`${ID_API}/works/by-identity/${lc(p)}${HEAD}&limit=200`).then(listOf("works")), 15000);
const collectionsOf = (S, A, p) => asked(S, A, `cs:${lc(p)}`, () => read(`${ID_API}/collections/by-identity/${lc(p)}${HEAD}&limit=200`).then(listOf("collections")), 30000);
const holdingsOf = (S, A, a) => asked(S, A, `h:${lc(a)}`, () => read(`${ID_API}/holdings/by-wallet/${lc(a)}${HEAD}&limit=1000`).then(listOf("holdings")), 10000);
const unitsOf = (S, A, a, w, c) => asked(S, A, `u:${lc(a)}:${lc(w)}:${c}`, () => read(`${ID_API}/units/by-wallet/${lc(a)}/${lc(w)}/${c}${HEAD}&limit=1000`).then(listOf("units")), 10000);
const waitingFor = (S, A, a) => asked(S, A, `rr:${lc(a)}`, () => read(`${ID_API}/receipts/by-recipient/${lc(a)}${HEAD}`).then(listOf("receipts")), 10000);
const waitingFrom = (S, A, a) => asked(S, A, `rs:${lc(a)}`, () => read(`${ID_API}/receipts/by-sender/${lc(a)}${HEAD}`).then(listOf("receipts")), 15000);
const identityIdOf = (S, A, a) => asked(S, A, `i:${lc(a)}`, () => read(`${ID_API}/identities/by-wallet/${lc(a)}${HEAD}`).then((r) => { const d = dataOf(r); return d && typeof d === "object" ? lc(d.principalId) : d; }), 60000);
const handleOf = (S, A, p) => asked(S, A, `n:${lc(p)}`, () => read(`${ID_API}/identities/${lc(p)}${HEAD}`).then((r) => { const d = dataOf(r); return d && typeof d === "object" ? displayHandle(d.handle) || "" : d; }), 300000);
const byHandle = (S, A, n) => asked(S, A, `bh:${lc(n)}`, () => read(`${ID_API}/identities/by-handle/${lc(n)}${HEAD}`).then((r) => { const d = dataOf(r); return d && typeof d === "object" ? (matchesHandle(n, d) ? lc(d.principalId) : "?") : d; }), 60000);
const balanceOf = (S, A, a) => asked(S, A, `b:${lc(a)}`, () => read(`/api/v1/chain/account/${lc(a)}`).then((r) => {
  if (r.status === 404) return "0";
  if (r.status !== 200 || !r.body) return "?";
  return (isId(a) ? leftoverOf(r.body) : r.body.available) || "?";
}), 15000);
// Whether an address has signed on the chain (GET /api/v1/address/{a}:
// `signed`), else unknown.
const signedOf = (S, A, a) => asked(S, A, `s:${lc(a)}`, () => read(`/api/v1/address/${lc(a)}`).then((r) => (r.status === 200 && r.body && typeof r.body.signed === "boolean" ? r.body.signed : "?")), 60000);
export const nftOpen = (ops) => !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && o.name === "COLLECTION_CREATE"));
// The 6529 NFT's terms (GET ops' nft), rule version 12's where the node is
// older than its reads.
const termsOf = (ops) => (ops && ops.nft && typeof ops.nft === "object" ? ops.nft : {});
const receiptDays = (t) => { const ms = Number(t && t.receiptExpiryMs); return ms > 0 ? Math.round(ms / 86400000) : RECEIPT_DAYS_DEFAULT; };
const dayCount = (n) => (n === 1 ? "a day" : `${n} days`);
// An identity's name: @handle where it has one, else its short ID.
function idName(S, A, p) {
  if (!isId(p)) return short(p);
  const n = handleOf(S, A, p);
  return typeof n === "string" && n && n !== "?" ? `@${n}` : `identity ${short(p)}`;
}

// A work's name on the page. The chain holds no title, so: who made it and
// when, with its short ID after; a title only from a description file this
// computer checked against the work, and marked as from that file.
export function workLabel(S, A, w, o = {}) {
  if (!w || typeof w !== "object") return tr`a work · ${short(o.id || "")}`;
  const t = titleOf(S, w.workId);
  if (t) return tr`“${t}” (from its description file) · ${short(w.workId)}`;
  const by = Array.isArray(w.creators) && w.creators[0] ? idName(S, A, w.creators[0]) : null;
  const made = Number(w.bornMs) > 0 ? dayWords(Number(w.bornMs)) : null;
  return `a ${w.status === "DRAFT" ? "draft work" : "work"}${by ? ` by ${by}` : ""}${made ? `, ${w.status === "DRAFT" ? "proposed" : "made"} ${made}` : ""} · ${short(w.workId)}`;
}
// The same for a work known by its ID alone, read once.
// What names a work (its first creator, when it was made, draft or open)
// changes at most once, from draft to open: read once a session (an hour).
const nameOf = (S, A, id) => asked(S, A, `wn:${lc(id)}`, () => read(`${ID_API}/works/${lc(id)}${HEAD}`).then((r) => {
  const d = dataOf(r);
  return d && typeof d === "object" ? { workId: lc(id), creators: (d.creators || []).slice(0, 1), bornMs: d.bornMs, status: d.status } : d;
}), 3_600_000);
const workLabelOf = (S, A, id) => { const w = nameOf(S, A, id); return workLabel(S, A, w && typeof w === "object" ? w : null, { id }); };
// A long list shows its first 50, and the rest on asking.
export const LIST_FIRST = 50;
function firstOf(S, A, key, list) {
  const F = flow(S), all = !!(F.showAll || {})[key];
  if (all || list.length <= LIST_FIRST) return { rows: list, more: null };
  return { rows: list.slice(0, LIST_FIRST), more: btn(tr`Show all ${list.length}`, { cls: "btn-quiet btn-sm", on: () => { (F.showAll || (F.showAll = {}))[key] = true; A.rerender(); } }) };
}
// A collection's name: who made it and when, with its short ID after.
const collectionLabel = (S, A, c) => tr`a collection by ${idName(S, A, c.creator || c.controller)}${Number(c.bornMs) > 0 ? `, made ${dayWords(Number(c.bornMs))}` : ""} · ${short(c.collectionId)}`;
// A name at the start of a line or a sentence.
const upFirst = (t) => (t ? t.charAt(0).toUpperCase() + t.slice(1) : t);
// A title this computer checked in a description file this session.
const titleOf = (S, id) => { const c = (flow(S).checks || {})[lc(id)]; return c && c.manifest && c.manifest.ok && c.manifest.title ? c.manifest.title : null; };

// What happens to units sent to a wallet that has never signed on the
// chain: the held line, before anyone signs, with the day it comes back.
export const heldLine = (to, days, back, whenMs) => tr`${short(to)} hasn't signed anything on the 6529 chain yet, so this is held until they claim it. It comes back to ${back} after ${dayCount(days)}${whenMs ? `, on or soon after ${dayWords(whenMs)},` : ""} if they don't.`;
const backOn = (S, terms) => nodeNow(S) + (Number(terms.receiptExpiryMs) > 0 ? Number(terms.receiptExpiryMs) : RECEIPT_DAYS_DEFAULT * 86400000);

// ---------------------------------------------------------------- the screens
// Each screen's headline and the line under it.
export const KINDS = {
  [COLLECTION_NEW]: { title: () => tr("Make a collection."), lede: () => tr("A collection groups works your identity makes. Your identity controls it.") },
  [WORK_NEW]: { title: () => tr("Propose a work."), lede: () => tr("A work is one piece: a file and what it's called, who made it and its rights. It starts as a draft, and opens once each creator accepts it.") },
  [CLASS_PATH]: { title: () => tr("Add a kind of unit."), lede: () => tr("A kind of unit is one way to own the work: the original, an edition of many, or proofs. It's fixed for good once added.") },
  [ACCEPT_PATH]: { title: () => tr("Accept or refuse a work."), lede: () => tr("Each creator named on a draft accepts it as it stands. When the last one does, the work opens and its units can be issued.") },
  [MINT_PATH]: { title: () => tr("Issue units."), lede: () => tr("Issuing makes new units of a work's kind of unit and gives them to wallets, up to the number fixed when it was added.") },
  [SEND_PATH]: { title: () => tr("Send an NFT."), lede: () => tr("Sends units this wallet holds to another wallet. A send can't be undone.") },
  [BURN_PATH]: { title: () => tr("Burn an NFT."), lede: () => tr("Burning destroys units this wallet holds. Nobody can get them back, you included.") },
  [CLAIM_PATH]: { title: () => tr("Claim NFTs sent to you."), lede: ({ S }) => tr`Units sent to this wallet before it ever signed wait for it to claim them. Claiming costs a small fee in ${curOf(S)}, paid by this wallet, and from then on what is sent to it lands at once.` },
};

export function nftPage(S, A) {
  const r = nftRoute(S.path) || { page: NFT_PATH };
  // each screen starts from its own empty form; the wallet stays connected
  const F = flow(S);
  if (F.at !== S.path && !isBusy(F)) Object.assign(F, { at: S.path, form: {}, pre: null, msg: null, draft: null, signing: null });
  const main = (kids) => ({ top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "transactions", title: "NFTs" });
  const ops = opsOf(S, A);
  if (ops === null || ops === "?" || (ops && !nftOpen(ops))) {
    return main(layout(".idflow", [h("h1.h1", "NFTs."), h("p.lede", ops === "?" ? DIDNT : tr("The chain doesn't run the 6529 NFT yet, so nothing can be signed here."))], [h("div.btns", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }))], []));
  }
  if (r.page === NFT_PATH) return main(homeView(S, A));
  if (r.collection) return main(collectionView(S, A, r.collection));
  if (r.work && !r.action) return main(workView(S, A, r.work));
  if (r.work) return main(flowView(S, A, PATH_OF[r.action], { work: r.work }));
  return main(flowView(S, A, r.page, r.receipt ? { receipt: r.receipt } : null));
}

// /nft: this wallet's NFTs, what waits for it to claim, what it sent that
// waits, its identity's works and collections, and a work by its ID.
function homeView(S, A) {
  const F = flow(S), f = F.form;
  const id = lc(String(f.find || "").trim());
  const ok = isId(id);
  const find = h("div.card.sendcard", h("label.fld", h("span.fl", h("span.flname", tr("Work ID"))),
    h("span.inp.addr", h("input.v.mono", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "0x…", value: f.find || "", "aria-label": tr("Work ID"), oninput: (ev) => { f.find = ev.target.value.replace(/\s+/g, ""); A.rerender(); } })),
    f.find && !ok ? noteOf("bad", tr("A work ID is 0x and 64 letters or digits.")) : null),
    h("div.btns.mt12", btn(tr("Open"), { href: ok ? workPath(id) : null, disabled: !ok })));
  const head = [h("h1.h1", "NFTs."), h("p.lede", tr("Works made on the 6529 chain, and the units of them that wallets hold."))];
  const make = h("div.btns.mt16", btn(tr("Propose a work"), { href: WORK_NEW, cls: "btn-ghost" }), btn(tr("Make a collection"), { href: COLLECTION_NEW, cls: "btn-ghost" }));
  if (appTalks(S)) return layout(".idflow", head, [find, make], []);
  discover(() => A.rerender());
  if (!F.wallet) return layout(".idflow", head, [find, make, h("p.cap.mt16", tr("Connect a wallet to see what it holds and what waits for it."))], chooseWallet(S, A, NFT_PATH));
  const acct = lc(F.account);
  const lists = [mineList(S, A, acct), waitingList(S, A, acct), sentList(S, A, acct), worksList(S, A, acct)];
  return layout(".idflow", head, [...lists, find, make], [h("div.wide-only.idcards", h("div.card.walletcard", h("div.wname", F.wallet.info.name || tr("Your wallet")), h("div.waddr", short(acct))))]);
}
function mineList(S, A, acct) {
  const list = holdingsOf(S, A, acct);
  if (list === undefined) return h("div.card", noteOf("dim", tr("Reading what this wallet holds…")));
  if (!Array.isArray(list)) return h("div.card", noteOf("bad", DIDNT));
  const { rows, more } = firstOf(S, A, "held", list);
  return h("div.card", h("span.label", tr("This wallet holds")), list.length
    ? [h("ul.list.tight", rows.map((r) => h("li", h("a", { href: workPath(r.workId), "data-nav": "" }, upFirst(workLabelOf(S, A, r.workId))), `, kind ${r.classIndex}: ${count(r.quantity, "unit", "units")}${r.numbered ? ", numbered" : ""}`))), more]
    : h("p.small.m0", tr("No NFTs yet.")));
}
function waitingList(S, A, acct) {
  const list = waitingFor(S, A, acct);
  if (!Array.isArray(list) || !list.length) return null;
  const { rows, more } = firstOf(S, A, "waiting", list);
  return h("div.card", h("span.label", tr("Waiting for you to claim")), h("ul.list.tight", rows.map((r) => h("li",
    receiptWords(S, A, r), " ", h("a", { href: `${CLAIM_PATH}/${lc(r.receiptId)}`, "data-nav": "" }, tr("Claim"))))), more);
}
function sentList(S, A, acct) {
  const list = waitingFrom(S, A, acct);
  if (!Array.isArray(list) || !list.length) return null;
  const { rows, more } = firstOf(S, A, "sent", list);
  return h("div.card", h("span.label", tr("Sent and waiting to be claimed")), more, h("ul.list.tight", rows.map((r) => h("li",
    tr`${unitsWords(r)} of ${workLabelOf(S, A, r.workId)}, to ${short(r.recipient)}. Comes back to this wallet on ${dateOf(r.expiresMs)} if not claimed.`))));
}
function worksList(S, A, acct) {
  const mine = identityIdOf(S, A, acct);
  if (!isId(mine)) return null;
  const works = worksOf(S, A, mine);
  if (!Array.isArray(works) || !works.length) return null;
  return h("div.card", h("span.label", tr("Your identity's works")), h("ul.list.tight", works.map((w) => {
    const i = (w.creators || []).findIndex((c) => same(c, mine));
    const todo = w.status === "DRAFT" && i >= 0 && !acceptedBits(w)[i] ? " Waiting for your identity to accept it." : "";
    return h("li", h("a", { href: workPath(w.workId), "data-nav": "" }, upFirst(workLabel(S, A, w))), `: ${w.status === "DRAFT" ? "a draft" : "open"}.${todo}`);
  })));
}
const dateOf = (ms) => whenHere(Math.floor(Number(ms) / 1000));
const unitsWords = (r) => (digits(String(r.serial)) && r.serial !== "0" ? `Unit #${r.serial}` : count(r.quantity, "unit", "units"));
const receiptWords = (S, A, r) => `${unitsWords(r)} of ${workLabelOf(S, A, r.workId)}, kind ${r.classIndex}, from ${short(r.sender)}. Claim by ${dateOf(r.expiresMs)}.`;

// A collection's page.
function collectionView(S, A, id) {
  const c = collectionOf(S, A, id);
  const head = (t, l) => [h("h1.h1", t), h("p.lede", l)];
  if (c === undefined) return layout(".idflow", head(tr("Collection."), tr("Reading it from the chain…")), [], []);
  if (c === null || c === "?") return layout(".idflow", head(tr("Collection."), c === null ? tr("No collection with this ID is on the chain.") : DIDNT), [h("div.btns", btn(tr("Back to NFTs"), { href: NFT_PATH, cls: "btn-ghost" }))], []);
  const rows = [
    h("dt", tr("Controlled by")), h("dd", c.controller ? idName(S, A, c.controller) : tr("Nobody")),
    h("dt", tr("Made by")), h("dd", idName(S, A, c.creator)),
    h("dt", tr("Works")), h("dd", group(String(c.workCount))),
    h("dt", tr("Conservation")), h("dd", c.conservationTier === "CONSERVATION_WAIVED" ? tr("Waived") : tr("Museum tier")),
    c.metadataCid ? [h("dt", tr("Details")), h("dd", tr("On IPFS at "), h("span.mono", short(cidText(c.metadataCid) || "", 8, 6)))] : null,
    c.bornMs ? [h("dt", tr("Made")), h("dd", dateOf(c.bornMs))] : null,
  ];
  return layout(".idflow", head(`${upFirst(collectionLabel(S, A, { ...c, collectionId: id }).replace(/ · .*$/, ""))}.`, tr("A collection groups works its controller makes. Works join it when they're proposed.")),
    [c.retired ? h("div.card.idwarn", h("p.small", icon("alert", "g"), tr(" This collection was made while the network ran on $fake6529. It takes no new works, and its works' units can only be burned."))) : null,
      h("div.card", h("dl.kv", rows)), h("div.btns.mt16", btn(tr("Propose a work"), { href: WORK_NEW, cls: "btn-ghost" })), h("p.cap.mt12", "ID ", h("span.mono", id))], []);
}

// A work's page: what it is, who made it, its kinds of units, who is paid,
// its rights, and what this wallet can do with it.
function workView(S, A, id) {
  const w = workOf(S, A, id);
  const head = (t, l) => [h("h1.h1", t), h("p.lede", l)];
  if (w === undefined) return layout(".idflow", head(tr("Work."), tr("Reading it from the chain…")), [], []);
  if (w === null || w === "?") return layout(".idflow", head(tr("Work."), w === null ? tr("No work with this ID is on the chain. A refused or expired draft is deleted.") : DIDNT), [h("div.btns", btn(tr("Back to NFTs"), { href: NFT_PATH, cls: "btn-ghost" }))], []);
  const now = nodeNow(S), draft = w.status === "DRAFT";
  const acc = acceptedBits(w);
  const lede = draft
    ? (draftEnded(w, now) ? tr("A draft whose time to be accepted ran out. It can't open now.") : tr`A draft. It opens once each creator accepts it: ${acc.filter(Boolean).length} of ${acc.length} have. It must be accepted by ${dateOf(w.expiresMs)}.`)
    : w.retired ? tr("Its units can only be burned now.") : tr("An open work. Its units can be issued and sent.");
  const name = workLabel(S, A, w).replace(/ · .*$/, "");
  const creators = (w.creators || []).map((c, i) => h("li", `${idName(S, A, c)}${draft ? (acc[i] ? ", accepted" : ", not yet accepted") : ""}`));
  const classes = (w.classes || []).map((c) => h("li", `Kind ${c.classIndex}: ${classLabel(c)}, ${numbered(c) ? "numbered" : "counted"}. ${group(String(c.minted))} issued`
    + `${BigInt(c.pendingQty || "0") > 0n ? `, ${group(String(c.pendingQty))} waiting to be claimed` : ""}${BigInt(c.burned || "0") > 0n ? `, ${group(String(c.burned))} burned` : ""}.${resaleWords(c.resale)}`));
  const split = (list) => (list || []).map((s) => `${short(s.recipient)} ${percentText(s.bps)}`).join(", ");
  const rights = w.rights ? rightsWords(w.rights) : null;
  const rows = [
    w.collectionId && w.collectionId !== ZERO32 ? [h("dt", tr("Collection")), h("dd", h("a", { href: collectionPath(w.collectionId), "data-nav": "" }, short(w.collectionId)))] : [h("dt", tr("Collection")), h("dd", tr("Stands alone"))],
    h("dt", tr("Proposed by")), h("dd", idName(S, A, w.maker)),
    h("dt", tr("Fingerprint")), h("dd.mono", short(w.contentRoot)),
    w.contentCid && w.contentCid !== "0x" ? [h("dt", tr("Stored at")), h("dd.mono", cidText(w.contentCid) || "")] : [h("dt", tr("Stored")), h("dd", tr("Elsewhere; only its fingerprint is on the chain"))],
    rights ? [h("dt", tr("Rights")), h("dd", rights)] : null,
    h("dt", tr("First sale pays")), h("dd", split(w.primarySplit) || "–"),
    h("dt", tr("Resale pays")), h("dd", split(w.resaleSplit) || "–"),
    w.bornMs ? [h("dt", draft ? tr("Proposed") : tr("Made")), h("dd", dateOf(w.bornMs))] : null,
  ];
  // what this computer's connected wallet and its identity can do
  const F = flow(S), acct = F.account ? lc(F.account) : null;
  const mine = acct ? identityIdOf(S, A, acct) : null;
  const me = isId(mine) ? mine : null;
  const can = [];
  if (!classWhy(w, me, { now })) can.push(["class", "Add a kind of unit"]);
  if (me && !acceptWhy(w, me, { now })) {
    const i = (w.creators || []).findIndex((c) => same(c, me));
    can.push(["accept", i >= 0 && acc[i] ? "Refuse this draft" : "Accept or refuse"]);
  }
  if (me && !draft && (w.classes || []).some((c) => !mintWhy(w, c, me))) can.push(["mint", "Issue units"]);
  const held = acct ? holdingsOf(S, A, acct) : null;
  // a retired work's units can only be burned
  if (Array.isArray(held) && held.some((r) => same(r.workId, id))) can.push(...(w.retired ? [] : [["send", "Send"]]), ["burn", "Burn"]);
  const buttons = can.map(([k, label], i) => btn(label, { href: `${workPath(id)}/${k}`, cls: i ? "btn-ghost" : "btn-primary" }));
  return layout(".idflow", head(`${upFirst(name)}.`, lede),
    [titleOf(S, id) ? h("p.cap", tr("Its title is from its description file, checked on this computer.")) : null,
      w.retired ? h("div.card.idwarn", h("p.small", icon("alert", "g"), " ", RETIRED)) : null,
      h("div.card", h("span.label", tr("Creators")), h("ul.list.tight", creators)),
      h("div.card", h("span.label", tr("Kinds of units")), classes.length ? h("ul.list.tight", classes) : h("p.small.m0", draft ? tr("None yet. The draft's maker adds them before the creators accept.") : tr("None."))),
      h("div.card", h("dl.kv", rows)),
      buttons.length ? h("div.btns.mt16", buttons) : !F.wallet ? h("p.cap.mt16", tr("Connect a wallet on one of its screens to act on it.")) : null,
      fileChecks(S, A, w),
      h("p.cap.mt12", "ID ", h("span.mono", id))], []);
}

// The two checks anyone can make of a work here, on this computer: its
// description file against the manifestHash it names, and its original
// file against its contentRoot. What they find is kept for the session
// (F.checks), so a checked title names the work.
function fileChecks(S, A, w) {
  const F = flow(S), id = lc(w.workId), busy = isBusy(F);
  const C = (F.checks || (F.checks = {}))[id] || (F.checks[id] = {});
  const man = C.manifest;
  const manNote = !man ? null : man.ok
    ? noteOf("dim", tr`Matches. Title: “${man.title}”.${man.description ? ` ${man.description}` : ""}${man.rights ? ` Rights: ${man.rights}` : ""}${man.rightsDiffer ? " The file words its rights differently from this page; the words shown are this page's for the same rights." : ""}`)
    : noteOf("bad", man.problem);
  const org = C.original;
  const orgNote = C.hashing ? noteOf("dim", tr`Working out its fingerprint… ${C.hashing}`)
    : !org ? null : org.ok ? noteOf("dim", tr`Matches: ${org.name} is this work's original file.`) : noteOf("bad", tr`Doesn't match: ${org.name} isn't this work's original file.`);
  const input = (label, onfile, off) => h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v", { type: "file", disabled: busy || !!off, "aria-label": label, onchange: (ev) => onfile(ev.target.files && ev.target.files[0]) }));
  const readManifest = (file) => {
    if (!file) return;
    file.arrayBuffer().then((buf) => { C.manifest = checkManifest(new Uint8Array(buf), w); A.rerender(); }, () => { C.manifest = { problem: tr("This browser couldn't read that file.") }; A.rerender(); });
  };
  const readOriginal = (file) => {
    if (!file) return;
    C.hashing = "0%";
    A.rerender();
    hashFile(file, (done, size) => { C.hashing = `${Math.floor((100 * done) / Math.max(1, size))}%`; A.rerender(); }).then((root) => {
      C.hashing = null; C.original = { ok: same(root, w.contentRoot), name: file.name }; A.rerender();
    }, () => { C.hashing = null; C.original = { ok: false, name: file.name }; A.rerender(); });
  };
  return h("div.card.sendcard", h("span.label", tr("Check its files")),
    field(tr("Its description file"), null, input("Its description file", readManifest), manNote),
    field(tr("Its original file"), null, input("Its original file", readOriginal, C.hashing), orgNote),
    noteOf("dim", tr("Each is checked against what the chain holds, on this computer. Nothing is sent anywhere.")));
}
const resaleWords = (r) => (!r ? "" : tr` A resale pays ${percentText(r.rateBps)} of ${r.base === "GAIN" ? "the seller's gain" : "the price"} to the resale split.`);

// A screen: its headline, its form, the fee, the wallet and what to check
// in it, then Sign.
function flowView(S, A, key, on) {
  const K = KINDS[key];
  const F = flow(S);
  const head = [h("h1.h1", K.title({ S })), h("p.lede", K.lede({ S }))];
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (!mayChange(S)) return lay([h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  if (appTalks(S)) return lay(appWindow(S, A, S.path), []);
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A, on && on.work ? workPath(on.work) : "/transactions"), otherWays(S, A));
  const FORMS = { [COLLECTION_NEW]: collectionForm, [WORK_NEW]: workForm, [CLASS_PATH]: classForm, [ACCEPT_PATH]: acceptForm, [MINT_PATH]: mintForm, [SEND_PATH]: holderForm, [BURN_PATH]: holderForm, [CLAIM_PATH]: claimForm };
  const form = FORMS[key](S, A, on, key === BURN_PATH ? "burn" : "send");
  const busy = isBusy(F);
  // a complete change is drafted, and its fee and what it does shown, even
  // while Sign waits on a step of the person's own (a saved file, the terms read)
  const complete = form.ok || !!form.draftable;
  if (!busy) preDraft(S, A, complete ? draftReq(form.spec()) : null, form);
  const fee = complete ? feeLine(S, A, form) : null;
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg))) : null;
  const what = form.what ? h("p.idfee.idwhat", { "data-what": "" }, form.what) : null;
  // while signing, the table is the change being signed, never the form
  const lines = busy && F.signing ? F.signing.lines : form.ok ? form.check() : null;
  const check = lines && !(fee && fee.short && !busy) ? checkCard(S, lines) : null;
  const notes = (form.warnings || []).filter(Boolean);
  const body = [form.fields, notes.length ? h("div.card.idwarn", notes.map((w) => h("p.small", icon("alert", "g"), " ", w))) : null, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, form), check), actionRow(S, A, form, fee, on)];
  return lay(body, [h("div.wide-only.idcards", walletCard(S, form), check)]);
}

// ---------------------------------------------------------------- the forms
const field = (label, extra, input, ...notes) => h("label.fld", h("span.fl", h("span.flname", label), extra || null), input, notes.filter(Boolean));
const noteOf = (kind, words) => (words ? h("div", { class: `fnote ${kind}` }, icon(kind === "bad" ? "alert" : "info", "g"), h("span", words)) : null);
const closed = (fields) => ({ ok: false, fields, spec: () => null, check: () => [] });
const card = (...kids) => h("div.card.sendcard", ...kids);
function textIn(S, A, f, key, o = {}) {
  const busy = isBusy(flow(S));
  const set = (v) => (o.addr ? v.replace(/\s+/g, "") : v);
  const attrs = { type: "text", inputmode: o.numeric ? "decimal" : "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: o.placeholder || "", value: f[key] == null ? "" : f[key], disabled: busy, "aria-label": o.label || key, oninput: (ev) => { f[key] = set(ev.target.value); A.rerender(); } };
  if (o.max) attrs.maxlength = String(o.max);
  if (o.area) { delete attrs.value; delete attrs.type; delete attrs.inputmode; attrs.rows = "4"; }
  const el = h(o.addr ? "input.v.mono" : o.area ? "textarea.v" : "input.v", attrs, o.area && f[key] != null ? String(f[key]) : null);
  return h("span", { class: `inp${o.addr ? " addr" : ""}${o.area ? " area" : ""}${busy ? " locked" : ""}` }, el);
}
// A choice of radios, frozen while a change is being signed.
function radios(S, A, f, key, options, onPick) {
  const busy = isBusy(flow(S));
  return h("div.choice", options.map(([v, label, off]) => h("label.radio", h("input", { type: "radio", name: key, checked: f[key] === v, disabled: busy || !!off, onchange: () => { f[key] = v; if (onPick) onPick(v); A.rerender(); } }), label, off ? h("small", ` ${off}`) : null)));
}
function pick(S, A, f, key, label, options, onPick) {
  const busy = isBusy(flow(S));
  return field(label, null, h("select.v", { "aria-label": label, disabled: busy, onchange: (ev) => { f[key] = ev.target.value; if (onPick) onPick(ev.target.value); A.rerender(); } },
    options.map(([v, words]) => h("option", { value: v, selected: f[key] === v }, words))));
}
// The identity a screen acts for, or the closed form that says why not.
function identityFirst(S, A, what) {
  const acct = lc(flow(S).account);
  const mine = identityIdOf(S, A, acct);
  if (mine === undefined) return { form: closed(card(noteOf("dim", tr("Reading this wallet's identity…")))) };
  if (mine === "?") return { form: closed(card(noteOf("bad", DIDNT))) };
  if (!isId(mine)) return { form: closed(card(noteOf("bad", tr`${what} needs an identity, and this wallet isn't in one. Create an identity first, or connect a wallet that's in one.`), h("div.btns.mt12", btn(tr("Create an identity"), { href: "/identity/create", cls: "btn-ghost" })))) };
  return { mine };
}
const createFee = (terms, key) => (digits(String(terms[key])) ? BigInt(terms[key]) : null);
const costWords = (S, fee, what) => (fee !== null && fee > 0n ? tr`${what} also costs ${amount(fee.toString())} ${curOf(S)}, taken from this wallet and shared among the validators, as fees are.` : null);

// Make a collection: its details link, if any.
function collectionForm(S, A) {
  const F = flow(S), f = F.form, acct = lc(F.account);
  const id = identityFirst(S, A, "Making a collection");
  if (!id.mine) return id.form;
  const terms = termsOf(opsOf(S, A));
  const fee = createFee(terms, "collectionCreateFee");
  const cid = f.cid ? parseCid(f.cid) : null;
  const fields = card(
    field(tr("Details link"), h("span", tr("Optional")), textIn(S, A, f, "cid", { addr: true, placeholder: "bafy…", label: tr("Details link") }), noteOf("bad", cid && cid.problem),
      noteOf("dim", tr("The IPFS link of a file that names and describes the collection. The chain keeps only the link."))),
    noteOf("dim", TIER_WORDS));
  const ok = !(cid && cid.problem) && fee !== null;
  const body = ok ? collectionBody({ cid: cid ? cid.hex : null }) : null;
  return {
    ok, fields, payer: id.mine, extra: fee, op: "COLLECTION_CREATE",
    warnings: [switchWords(S, "collections and their works"), fee === null ? tr("This validator doesn't say what making a collection costs yet. Update it, then try again.") : null],
    what: ok ? tr("A new collection is made, controlled by your identity. Works your identity proposes can go in it. You'll find its ID on the record once it's made.") : null,
    spec: () => ({ op: "COLLECTION_CREATE", principal: id.mine, signer: acct, body }),
    check: () => [["conservationTier", "3", "conservation waived"], ["delayDays", "0", "no waiting time for later changes"], ["bans", "", "no power banned"], ["metadataCid", body.metadataCid === "0x" ? "0x" : body.metadataCid.slice(-4), body.metadataCid === "0x" ? "no details link" : `the details link ${cid.text.slice(0, 10)}…`, body.metadataCid !== "0x"]],
    feeWords: costWords(S, fee, "Making a collection"),
  };
}

// Propose a work: its title and description (for its description file),
// its original file's fingerprint, where it's stored, its collection, its
// creators, its rights, and who is paid when its units sell.
function workForm(S, A) {
  const F = flow(S), f = F.form, acct = lc(F.account), busy = isBusy(F);
  const id = identityFirst(S, A, "Proposing a work");
  if (!id.mine) return id.form;
  const mine = id.mine;
  const terms = termsOf(opsOf(S, A));
  const fee = createFee(terms, "workCreateFee");
  if (f.stored == null) Object.assign(f, { stored: "ipfs", others: [], collection: "", nonce: nonce32(), primary: [{ to: acct, pct: "100" }], resale: [{ to: acct, pct: "100" }], sameResale: true });
  const P = {};
  const title = String(f.title || "").trim();
  if (!title) P.title = tr("Enter a title.");
  else if (title.length > 200) P.title = tr("At most 200 letters.");
  const description = String(f.description || "").trim();
  if (description.length > 4000) P.description = "At most 4,000 letters.";
  // the original file: its fingerprint, worked out here; the file never leaves this computer
  const fileIn = h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v", { type: "file", disabled: busy || !!f.hashing, "aria-label": tr("The original file"), onchange: (ev) => readFile(S, A, ev.target.files && ev.target.files[0]) }));
  const file = f.file || null;
  if (!file) P.file = f.hashing ? null : "Choose the work's original file.";
  const cid = f.stored === "ipfs" ? parseCid(f.cid) : null;
  if (cid && cid.problem && f.cid) P.cid = cid.problem;
  // the collection: one your identity controls, or none
  const cols = collectionsOf(S, A, mine);
  const own = Array.isArray(cols) ? cols.filter((c) => same(c.controller, mine)) : [];
  if (f.collection && !own.some((c) => same(c.collectionId, f.collection))) f.collection = "";
  // creators: your identity first, then others by @handle or ID
  const most = Number(terms.maxWorkCreators) > 0 ? Number(terms.maxWorkCreators) : 8;
  const others = [];
  f.others.forEach((t, i) => {
    const v = String(t || "").trim();
    if (!v) return;
    const handle = lookupHandle(v, levelHandles(S.chain));
    let p = null, why = null;
    if (/^0x[0-9a-fA-F]{64}$/.test(v)) p = lc(v);
    else if (handle) { const r = byHandle(S, A, handle); p = r === undefined ? undefined : isId(r) ? r : null; if (r === null) why = tr("No identity has that handle."); else if (r === "?") why = DIDNT; }
    else why = "An identity's @handle, or its ID: 0x and 64 letters or digits.";
    if (p && (same(p, mine) || others.some((o) => same(o.p, p)))) why = tr("That identity is on the list already.");
    others.push({ i, p, why });
  });
  if (others.some((o) => o.why || o.p === undefined)) P.others = true;
  if (1 + others.length > most) P.others = true;
  // the splits: each a wallet that has signed on the chain, the shares summing to 100%
  const splitOf = (rows, k) => {
    const out = [];
    let sum = 0, bad = false;
    rows.forEach((r, i) => {
      const to = String(r.to || "").trim(), why = addressWords(to), sh = parseShare(r.pct);
      const dup = !why && rows.slice(0, i).some((x) => same(String(x.to || "").trim(), to));
      // the connected wallet signs this very change, so it has signed by the time it runs
      const signed = why ? null : same(to, acct) ? true : signedOf(S, A, to);
      const problem = why || (dup ? tr("That wallet is on the list already.") : sh.problem || (signed === false ? tr`${short(to)} hasn't signed on the 6529 chain, so it can't be paid from a split. Use a wallet that has.` : null));
      if (problem || signed === undefined) bad = true;
      else sum += sh.bps;
      out.push({ to: lc(to), bps: sh.bps, problem, i });
    });
    if (!bad && sum !== 10000) P[k] = `The shares add up to ${percentText(sum)}. They must add up to 100%.`;
    if (bad) P[`${k}Rows`] = true;
    return out;
  };
  if (f.sameResale) f.resale = f.primary.map((r) => ({ ...r }));
  const primary = splitOf(f.primary, "primary"), resale = splitOf(f.resale, "resale");
  if (!RIGHTS[f.rights]) P.rights = "Choose the work's rights.";
  const creators = [mine, ...others.map((o) => o.p)];
  const ready = !Object.keys(P).filter((k) => P[k]).length && file && (f.stored !== "ipfs" || (cid && cid.hex)) && fee !== null;
  let body = null, manifest = null;
  if (ready) {
    manifest = canonicalJson(workManifest({ nonce: f.nonce, title, description, fileName: file.name, mediaType: file.type, size: file.size, contentRoot: file.root, cidText: cid ? cid.text : null, creators, rightsKey: f.rights }));
    body = workBody({ collectionId: f.collection || null, creators, contentRoot: file.root, manifestHash: docCommitment(DOC_WORK_MANIFEST, f.nonce, manifest), cid: cid ? cid.hex : null, stored: f.stored === "ipfs", rightsKey: f.rights, primary, resale });
  }
  const rowsIn = (k) => h("div", f[k].map((r, i) => {
    const got = (k === "primary" ? primary : resale)[i] || {};
    return h("div.nftrow", textIn(S, A, r, "to", { addr: true, placeholder: "0x…", label: tr("Wallet") }), textIn(S, A, r, "pct", { numeric: true, placeholder: "100", label: tr("Percent") }),
      f[k].length > 1 ? btn(tr("Remove"), { cls: "btn-quiet btn-sm", disabled: busy, on: () => { f[k].splice(i, 1); A.rerender(); } }) : null,
      r.to || r.pct ? noteOf("bad", got.problem) : null);
  }), f[k].length < (Number(terms.maxSplitRecipients) || 8) ? btn(tr("Add a wallet"), { cls: "btn-quiet btn-sm", disabled: busy, on: () => { f[k].push({ to: "", pct: "" }); A.rerender(); } }) : null, noteOf("bad", P[k]));
  const days = Math.round((Number(terms.draftLifeMs) || 0) / 86400000);
  const fields = card(
    field(tr("Title"), null, textIn(S, A, f, "title", { placeholder: tr("What the work is called"), label: tr("Title"), max: 200 }), noteOf("bad", f.title != null ? P.title : null)),
    field(tr("Description"), h("span", tr("Optional")), textIn(S, A, f, "description", { area: true, label: tr("Description"), max: 4000 }), noteOf("bad", P.description)),
    field(tr("The original file"), null, fileIn, f.hashing ? noteOf("dim", tr`Working out its fingerprint… ${f.hashing}`) : file ? noteOf("dim", `${file.name}: fingerprint ${short(file.root)}. The file stays on this computer; only its fingerprint goes on the chain.`) : null, noteOf("bad", f.fileProblem)),
    field(tr("Where it's kept"), null, radios(S, A, f, "stored", [["ipfs", "On IPFS"], ["elsewhere", tr("Elsewhere: only its fingerprint goes on the chain")]])),
    f.stored === "ipfs" ? field(tr("IPFS link"), null, textIn(S, A, f, "cid", { addr: true, placeholder: "bafy…", label: tr("IPFS link") }), noteOf("bad", P.cid)) : null,
    own.length ? pick(S, A, f, "collection", "Collection", [["", "Stands alone"], ...own.map((c) => [lc(c.collectionId), upFirst(collectionLabel(S, A, c))])]) : null,
    field(tr("Creators"), h("span", `Up to ${most}`), h("div", h("p.small.m0", `${idName(S, A, mine)}, your identity, first.`),
      f.others.map((t, i) => h("div.nftrow", textIn(S, A, f.others, i, { placeholder: "@handle or 0x…", label: tr("Another creator") }),
        btn(tr("Remove"), { cls: "btn-quiet btn-sm", disabled: busy, on: () => { f.others.splice(i, 1); A.rerender(); } }),
        noteOf("bad", (others.find((o) => o.i === i) || {}).why))),
      1 + f.others.length < most ? btn(tr("Add a creator"), { cls: "btn-quiet btn-sm", disabled: busy, on: () => { f.others.push(""); A.rerender(); } }) : null),
      noteOf("dim", tr("Each creator accepts the work before it opens. Your identity, as its first creator, issues its units and adds kinds of units."))),
    field(tr("Rights"), null, radios(S, A, f, "rights", Object.entries(RIGHTS).map(([k, r]) => [k, r.label])), RIGHTS[f.rights] ? noteOf("dim", RIGHTS[f.rights].line) : null),
    field(tr("First sale pays"), null, rowsIn("primary"), noteOf("dim", tr("Who is paid, and how much, when a unit is first sold. Fixed for good."))),
    field(tr("Resale pays"), null, h("label.check", h("input", { type: "checkbox", checked: !!f.sameResale, disabled: busy, onchange: (ev) => { f.sameResale = ev.target.checked; if (!f.sameResale) f.resale = f.primary.map((r) => ({ ...r })); A.rerender(); } }), tr("The same wallets")), f.sameResale ? null : rowsIn("resale")),
    noteOf("dim", f.collection ? tr("In a collection, the work takes its conservation.") : TIER_WORDS));
  // The description file holds the only copy of the title and the words: it is saved, or the maker says it
  // was, before Sign opens. Either holds only for the file as it is now.
  const saved = !!manifest && (f.savedOf === manifest || f.tickOf === manifest);
  const save = manifest ? h("div.card.sendcard", h("span.label", tr("The description file")),
    h("p.small", tr("It holds the work's title, description and rights words. The chain keeps only its fingerprint, so without this file nobody can show the title. Anyone with a copy can check it against the work.")),
    h("div.btns.mt12", btn(tr("Save the description file"), { cls: "btn-ghost btn-sm", disabled: busy, on: () => {
      const text = manifest;
      saveFile(`work-${title.replace(/[^A-Za-z0-9]+/g, "-").slice(0, 40) || "manifest"}.json`, text).then((how) => {
        f.saveHow = how;
        if (how === "saved") f.savedOf = text;
        A.rerender();
      });
    } })),
    f.saveHow === "failed" ? noteOf("bad", tr("This browser didn't save the file. Try again.")) : f.saveHow === "cancelled" && !saved ? noteOf("dim", tr("You cancelled the save.")) : f.saveHow === "started" && !saved ? noteOf("dim", tr("Your browser is saving it. Tick the box once you have the file.")) : null,
    h("label.check.mt12", h("input", { type: "checkbox", checked: f.tickOf === manifest || f.savedOf === manifest, disabled: busy, onchange: (ev) => { f.tickOf = ev.target.checked ? manifest : null; A.rerender(); } }), tr("I saved the description file. Without it, nobody can show this work's title.")),
    saved ? null : noteOf("bad", tr("Save the description file before you sign."))) : null;
  const n = creators.length;
  return {
    ok: !!ready && saved, draftable: !!ready, fields: [fields, save], payer: mine, extra: fee, op: "WORK_CREATE",
    warnings: [switchWords(S, "works and their units"), ...(ready ? ["Nothing in a draft can be changed later. A wrong draft is refused and proposed again."] : fee === null ? ["This validator doesn't say what proposing a work costs yet. Update it, then try again."] : [])],
    what: ready ? `A draft of “${title}” is made${f.collection ? " in your collection" : ""}, with ${n === 1 ? "your identity as its creator" : `${n} creators`}. It opens once ${n === 1 ? "your identity accepts" : "each creator accepts"} it${days > 0 ? `, within ${dayCount(days)}` : ""}. First, add its kinds of units.` : null,
    spec: () => ({ op: "WORK_CREATE", principal: mine, signer: acct, body }),
    check: () => [["contentRoot", body.contentRoot.slice(-4), "the original file's fingerprint", true], ["manifestHash", body.manifestHash.slice(-4), "the description file's fingerprint", true],
      ["creators", String(n), n === 1 ? "one creator: your identity" : `${n} creators, your identity first`], ["storageGrade", String(body.storageGrade), body.storageGrade === STORED ? "kept on IPFS" : "kept elsewhere"],
      ["basis", String(body.rights.basis), RIGHTS[f.rights].label], ["powers", "2", "issuing units and adding kinds of units, held by the first creator"],
      ["primarySplit", String(primary.length), `${primary.length === 1 ? "one wallet" : `${primary.length} wallets`} paid at a first sale`], ["resaleSplit", String(resale.length), `${resale.length === 1 ? "one wallet" : `${resale.length} wallets`} paid at a resale`]],
    feeWords: costWords(S, fee, "Proposing a work"),
  };
}
// The original file's fingerprint: keccak-256 of its bytes, here.
function readFile(S, A, file) {
  const F = flow(S), f = F.form;
  if (!file) { f.file = null; return A.rerender(); }
  f.hashing = "0%"; f.fileProblem = null;
  A.rerender();
  hashFile(file, (done, size) => { f.hashing = `${Math.floor((100 * done) / Math.max(1, size))}%`; A.rerender(); }).then((root) => {
    f.file = { name: file.name, type: file.type || "", size: file.size, root };
    f.hashing = false;
    A.rerender();
  }, () => { Object.assign(f, { hashing: false, file: null, fileProblem: "This browser couldn't read that file." }); A.rerender(); });
}
// A file the person keeps: the work's description file, saved from here.
// Where the browser can write a file and say so (showSaveFilePicker), the
// save counts once it is written; elsewhere it starts a download, which no
// browser confirms, so the person ticks that they have the file.
// Resolves to "saved", "started", "cancelled" or "failed".
export async function saveFile(name, text) {
  const w = typeof window !== "undefined" ? window : globalThis;
  if (typeof w.showSaveFilePicker === "function") {
    try {
      const handle = await w.showSaveFilePicker({ suggestedName: name, types: [{ description: "Description file", accept: { "application/json": [".json"] } }] });
      const out = await handle.createWritable();
      await out.write(text);
      await out.close();
      return "saved";
    } catch (e) { return e && e.name === "AbortError" ? "cancelled" : "failed"; }
  }
  try {
    const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    return "started";
  } catch (_) { return "failed"; }
}

// The work a screen acts on: the one in its path, or one picked from the
// identity's works that `fits`.
function workPick(S, A, on, mine, fits, none) {
  const F = flow(S), f = F.form;
  if (on && on.work) return { w: workOf(S, A, on.work), pick: null };
  const list = worksOf(S, A, mine);
  if (list === undefined) return { w: undefined, pick: noteOf("dim", tr("Reading your identity's works…")) };
  if (!Array.isArray(list)) return { w: "?", pick: noteOf("bad", DIDNT) };
  const rows = list.filter(fits);
  if (!rows.length) return { w: null, pick: noteOf("dim", none) };
  if (!rows.some((r) => same(r.workId, f.work))) f.work = lc(rows[0].workId);
  const w = workOf(S, A, f.work);
  return { w, pick: pick(S, A, f, "work", "Work", rows.map((r) => [lc(r.workId), upFirst(workLabel(S, A, r))]), () => { f.classIndex = ""; }) };
}
// The work's facts above a form.
const workFacts = (S, A, w) => h("dl.kv", h("dt", tr("Work")), h("dd", h("a", { href: workPath(w.workId), "data-nav": "" }, upFirst(workLabel(S, A, w)))),
  h("dt", tr("Kinds of units")), h("dd", (w.classes || []).length ? (w.classes || []).map(classLabel).join("; ") : tr("None yet")));

// Add a kind of unit: what it is, how many, numbered or counted, and a
// royalty on resales.
function classForm(S, A, on) {
  const F = flow(S), f = F.form, acct = lc(F.account), now = nodeNow(S);
  const id = identityFirst(S, A, "Adding a kind of unit");
  if (!id.mine) return id.form;
  const mine = id.mine, terms = termsOf(opsOf(S, A));
  const { w, pick: picker } = workPick(S, A, on, mine, (r) => (r.status === "DRAFT" ? same(r.maker, mine) : true), "Your identity has no work it can add a kind of unit to. Propose a work first.");
  if (w === undefined || w === null || w === "?") return closed(card(picker, w === undefined && !picker ? noteOf("dim", tr("Reading the work…")) : w === null && !picker ? noteOf("bad", tr("No work with this ID is on the chain.")) : w === "?" ? noteOf("bad", DIDNT) : null));
  const why = classWhy(w, mine, { now, most: terms.maxWorkClasses });
  if (why) return closed(card(picker, workFacts(S, A, w), noteOf("bad", why)));
  if (f.role == null) Object.assign(f, { role: w.hasOriginal ? String(ROLE.EDITION) : String(ROLE.ORIGINAL), numbering: String(NUMBERING.NUMBERED), resale: String(RESALE.NONE) });
  const role = Number(f.role);
  const original = role === ROLE.ORIGINAL;
  const P = {};
  const cap = original ? { n: 1n } : parseCount(f.cap);
  if (cap.problem) P.cap = cap.problem;
  const resaleBase = Number(f.resale);
  let rateBps = 0;
  if (resaleBase !== RESALE.NONE) {
    const r = parseShare(f.rate);
    const most = Number(terms.maxRoyaltyBps) || 10000;
    if (r.problem) P.rate = r.problem;
    else if (r.bps > most) P.rate = `At most ${percentText(most)}.`;
    else rateBps = r.bps;
  }
  if (role === ROLE.OPEN) P.role = OPEN_REASONS.openEdition;
  const num = original ? NUMBERING.NUMBERED : Number(f.numbering);
  const ok = !Object.keys(P).length;
  const body = ok ? classBody({ workId: w.workId, role, cap: cap.n, numbering: num, resaleBase, rateBps }) : null;
  const roleOptions = [ROLE.ORIGINAL, ROLE.EDITION, ROLE.AP, ROLE.PP, ROLE.HC, ROLE.BAT, ROLE.TRIAL, ROLE.OPEN].map((r) => [String(r),
    r === ROLE.ORIGINAL ? "The original (one of one)" : ROLE_WORDS[r],
    r === ROLE.ORIGINAL && w.hasOriginal ? "This work has its original already." : r === ROLE.OPEN ? OPEN_REASONS.openEdition : null]);
  const fields = card(picker, workFacts(S, A, w),
    field(tr("Kind"), null, radios(S, A, f, "role", roleOptions)), noteOf("bad", P.role),
    original ? noteOf("dim", tr("One numbered unit: the original. A work has one original at most.")) : field(tr("How many"), h("span", tr("Fixed for good")), textIn(S, A, f, "cap", { numeric: true, placeholder: "100", label: tr("How many") }), noteOf("bad", f.cap ? P.cap : null)),
    original ? null : field(tr("Numbering"), null, radios(S, A, f, "numbering", [[String(NUMBERING.NUMBERED), tr("Each unit has its own number")], [String(NUMBERING.POOLED), tr("Units are alike and counted")]])),
    field(tr("Royalty on resales"), null, radios(S, A, f, "resale", [[String(RESALE.NONE), tr("None")], [String(RESALE.PRICE), tr("A share of each resale price")], [String(RESALE.GAIN), tr("A share of the seller's gain")]])),
    resaleBase !== RESALE.NONE ? field(tr("Share"), h("span", "%"), textIn(S, A, f, "rate", { numeric: true, placeholder: "5", label: tr("Share") }), noteOf("bad", f.rate ? P.rate : null), noteOf("dim", tr("Paid to the work's resale split when units are resold on the market."))) : null);
  const kind = original ? "the original, one numbered unit" : `${ROLE_WORDS[role].toLowerCase()} of ${group(String(cap.n))} ${num === NUMBERING.NUMBERED ? "numbered" : "counted"} units`;
  const draft = w.status === "DRAFT";
  const royalty = resaleBase === RESALE.NONE ? "" : `, with ${percentText(rateBps)} of each resale ${resaleBase === RESALE.GAIN ? "gain" : "price"} to its resale split`;
  return {
    ok, fields, payer: mine, op: "CLASS_ADD",
    warnings: ok ? [tr("A kind of unit can't be changed or removed once it's added."), draft && acceptedBits(w).some(Boolean) ? tr("Adding one asks every creator to accept the draft again.") : null] : [],
    what: ok ? tr`The work gets kind ${Number(w.classCount) + 1}: ${kind}${royalty}. Nothing is issued yet.${draft ? " Each creator accepts the work with its kinds of units as they stand then." : ""}` : null,
    spec: () => ({ op: "CLASS_ADD", principal: mine, signer: acct, body }),
    check: () => [["workId", lc(w.workId).slice(-4), `the work ${short(w.workId)}`, true], ["role", String(role), original ? "the original" : ROLE_WORDS[role]], ["cap", String(cap.n), `${group(String(cap.n))} units at most`],
      ["numbering", String(num), num === NUMBERING.NUMBERED ? "numbered" : "counted"], ["base", String(resaleBase), resaleBase === RESALE.NONE ? "no royalty" : resaleBase === RESALE.PRICE ? "a share of the price" : "a share of the gain"],
      ...(resaleBase !== RESALE.NONE ? [["rateBps", String(rateBps), `${percentText(rateBps)}, in hundredths of a percent`]] : [])],
  };
}

// Accept or refuse a draft that names your identity.
function acceptForm(S, A, on) {
  const F = flow(S), f = F.form, acct = lc(F.account), now = nodeNow(S), busy = isBusy(F);
  const id = identityFirst(S, A, "Accepting a work");
  if (!id.mine) return id.form;
  const mine = id.mine;
  const waiting = (r) => { if (r.status !== "DRAFT") return false; const i = (r.creators || []).findIndex((c) => same(c, mine)); return i >= 0 && !acceptedBits(r)[i]; };
  const { w, pick: picker } = workPick(S, A, on, mine, waiting, "No draft waits for your identity to accept it.");
  if (w === undefined || w === null || w === "?") return closed(card(picker, w === undefined && !picker ? noteOf("dim", tr("Reading the work…")) : w === null && !picker ? noteOf("bad", tr("No work with this ID is on the chain. A refused or expired draft is deleted.")) : w === "?" ? noteOf("bad", DIDNT) : null));
  const why = acceptWhy(w, mine, { now });
  if (why) return closed(card(picker, workFacts(S, A, w), noteOf("bad", why)));
  const acc = acceptedBits(w), i = (w.creators || []).findIndex((c) => same(c, mine));
  const already = i >= 0 && acc[i];
  // nothing is chosen until the creator chooses; one who accepted can only refuse
  if (already && f.accept === "yes") f.accept = undefined;
  const yes = f.accept === "yes", no = f.accept === "no";
  const others = acc.filter((a, k) => !a && k !== i).length;
  const waitingOn = (w.creators || []).filter((c, k) => !acc[k] && k !== i).map((c) => idName(S, A, c));
  const split = (list) => (list || []).map((x) => `${short(x.recipient)} ${percentText(x.bps)}`).join(", ") || "–";
  const kinds = (w.classes || []).map((c) => `Kind ${c.classIndex}: ${classLabel(c)}, ${numbered(c) ? "numbered" : "counted"}.${resaleWords(c.resale) || " No royalty on resales."}`);
  const kept = w.contentCid && w.contentCid !== "0x" ? `On IPFS at ${short(cidText(w.contentCid) || "", 8, 6)}` : "Elsewhere; only its fingerprint is on the chain";
  const C = (F.checks || {})[lc(w.workId)] || {};
  const checked = !!(C.manifest && C.manifest.ok);
  // what is accepted, in full: the creators, the kinds and their royalties, who is paid, the rights, the files
  const facts = h("dl.kv",
    h("dt", tr("Creators")), h("dd", (w.creators || []).map((c, k) => `${idName(S, A, c)}${acc[k] ? " (accepted)" : ""}`).join(", ")),
    h("dt", tr("Kinds of units")), h("dd", h("ul.list.tight", kinds.map((t) => h("li", t)))),
    h("dt", tr("Rights")), h("dd", rightsWords(w.rights)),
    h("dt", tr("First sale pays")), h("dd", split(w.primarySplit)),
    h("dt", tr("Resale pays")), h("dd", split(w.resaleSplit)),
    h("dt", tr("The original file")), h("dd", `${kept}. Fingerprint ${short(w.contentRoot)}.`),
    h("dt", tr("Accept by")), h("dd", dateOf(w.expiresMs)));
  const standing = already
    ? `Your identity accepted this draft. ${others === 0 ? "It opens when the last creator accepts." : `It opens once ${waitingOn.join(", ")} ${others === 1 ? "accepts" : "accept"}.`} You can still refuse it, which deletes it for every creator.`
    : `${acc.filter(Boolean).length} of ${acc.length} creators have accepted.${waitingOn.length ? ` Still to accept: ${waitingOn.join(", ")}.` : ""}`;
  // the tick holds for the terms it was given for: a kind, a split or the rights changing clears it
  const terms = acceptTerms(w);
  const seen = f.seenOf === terms;
  const fields = [card(picker, h("p.small", h("a", { href: workPath(w.workId), "data-nav": "" }, upFirst(workLabel(S, A, w))), tr(" names your identity as a creator. Accepting signs everything below, for good.")), facts,
    h("p.small", standing)),
  fileChecks(S, A, w),
  card(field(tr("Your answer"), null, radios(S, A, f, "accept", [["yes", tr("Accept it as it stands"), already ? tr("Your identity accepted it already.") : null], ["no", tr("Refuse and delete this draft for every creator")]])),
    yes ? h("label.check", h("input", { type: "checkbox", checked: seen, disabled: busy, onchange: (ev) => { f.seenOf = ev.target.checked ? terms : null; A.rerender(); } }), tr("I've read the kinds of units, the rights and who is paid, above.")) : null)];
  const body = f.accept ? acceptBody(w, yes) : null;
  const ok = no || (yes && seen);
  return {
    ok, draftable: !!f.accept, fields, payer: mine, op: "CREATOR_ACCEPT",
    warnings: yes && C.manifest && C.manifest.named ? [tr("The description file and the work disagree. Accepting signs the file as it is. Ask the maker before you accept.")]
      : yes && !checked ? [tr("You haven't checked the description file. Accepting signs its title and words as they are.")] : no ? [tr("Refusing deletes the draft for every creator. Its maker can propose it again.")] : [],
    what: yes ? (others === 0 ? tr("Your identity accepts the work, and it opens: its units can be issued from then on.") : tr`Your identity accepts the work as it stands. It opens once ${others === 1 ? "the other creator accepts" : `the other ${others} creators accept`}.`)
      : no ? tr("The draft is deleted. Nothing of it stays, and no units of it can be issued.") : null,
    spec: () => ({ op: "CREATOR_ACCEPT", principal: mine, signer: acct, body }),
    check: () => [["workId", lc(w.workId).slice(-4), `the work ${short(w.workId)}`, true], ["manifestHash", lc(w.manifestHash).slice(-4), "the draft's description file, as it stands", true],
      ["classCount", String(w.classCount), `its ${w.classCount === 1 ? "one kind" : `${w.classCount} kinds`} of units`], ["accept", yes ? "1" : "0", yes ? "accept" : "refuse and delete the draft"]],
  };
}

// What a creator's "I've read" holds for: the terms the accept screen shows.
export const acceptTerms = (w) => JSON.stringify([w.manifestHash, w.classCount, w.floor, w.classes, w.primarySplit, w.resaleSplit, w.rights, w.contentCid, w.creators]);

// Issue units of a work's kind of unit to wallets.
function mintForm(S, A, on) {
  const F = flow(S), f = F.form, acct = lc(F.account), busy = isBusy(F);
  const id = identityFirst(S, A, "Issuing units");
  if (!id.mine) return id.form;
  const mine = id.mine, terms = termsOf(opsOf(S, A)), days = receiptDays(terms);
  const { w, pick: picker } = workPick(S, A, on, mine, (r) => r.status === "OPEN", "Your identity has no open work. A work opens once each creator accepts it.");
  if (w === undefined || w === null || w === "?") return closed(card(picker, w === undefined && !picker ? noteOf("dim", tr("Reading the work…")) : w === null && !picker ? noteOf("bad", tr("No work with this ID is on the chain.")) : w === "?" ? noteOf("bad", DIDNT) : null));
  const classes = (w.classes || []).filter((c) => left(c) > 0n);
  if (!classes.some((c) => String(c.classIndex) === String(f.classIndex))) f.classIndex = classes.length ? String(classes[0].classIndex) : "";
  const c = (w.classes || []).find((x) => String(x.classIndex) === String(f.classIndex)) || null;
  // who may, then which kind: one with units left to issue
  const auth = mintWhy(w, null, mine);
  const why = auth !== NO_CLASS ? auth : !(w.classes || []).length ? NO_CLASS : !c ? tr("Every kind of unit of this work is fully issued. No more can be.") : null;
  if (why) return closed(card(picker, workFacts(S, A, w), noteOf("bad", why)));
  if (!f.to) f.to = [{ to: acct, n: "1" }];
  const most = Math.min(MAX_MINT_UNITS, Number(terms.maxMintUnits) || MAX_MINT_UNITS);
  const maxRows = Number(terms.maxMintRecipients) || 16;
  const P = {};
  let sum = 0n;
  const entries = f.to.map((r, i) => {
    const to = String(r.to || "").trim(), why2 = addressWords(to), q = parseCount(r.n);
    const problem = why2 || q.problem || null;
    if (problem) P.rows = true; else sum += q.n;
    const signed = why2 ? null : same(to, acct) ? true : signedOf(S, A, to);
    return { i, to: lc(to), n: q.n, problem, held: signed === false };
  });
  if (!P.rows && sum > left(c)) P.sum = `Up to ${group(left(c).toString())}, what's left of this kind to issue.`;
  if (!P.rows && numbered(c) && sum > BigInt(most)) P.sum = `At most ${most} numbered units in one go. Issue the rest in another.`;
  const ok = !Object.keys(P).length;
  const body = ok ? mintBody(w.workId, c.classIndex, entries) : null;
  const fields = card(picker, workFacts(S, A, w),
    pick(S, A, f, "classIndex", "Kind of unit", classes.map((x) => [String(x.classIndex), `Kind ${x.classIndex}: ${classLabel(x)}, ${group(left(x).toString())} left`])),
    field("To", h("span", numbered(c) ? tr("Numbered units each") : tr("Units each")), h("div", f.to.map((r, i) => h("div.nftrow",
      textIn(S, A, r, "to", { addr: true, placeholder: "0x…", label: tr("Wallet") }), textIn(S, A, r, "n", { numeric: true, placeholder: "1", label: tr("How many") }),
      f.to.length > 1 ? btn(tr("Remove"), { cls: "btn-quiet btn-sm", disabled: busy, on: () => { f.to.splice(i, 1); A.rerender(); } }) : null,
      r.to || r.n ? noteOf("bad", entries[i].problem) : null,
      entries[i].held ? noteOf("dim", heldLine(entries[i].to, days, "this wallet", backOn(S, terms))) : null)),
    f.to.length < maxRows ? btn(tr("Add a wallet"), { cls: "btn-quiet btn-sm", disabled: busy, on: () => { f.to.push({ to: "", n: "1" }); A.rerender(); } }) : null), noteOf("bad", P.sum)));
  const unitWord = numbered(c) ? "numbered unit" : "unit", unitsWord = numbered(c) ? "numbered units" : "units";
  const toWords = ok ? entries.map((e) => `${group(e.n.toString())} to ${same(e.to, acct) ? "this wallet" : short(e.to)}`).join(", ") : "";
  return {
    ok, fields, payer: mine, op: "NFT_MINT",
    warnings: ok && entries.some((e) => e.held) ? [tr`Units issued to a wallet that has never signed wait for it to claim them. They come back to this wallet after ${dayCount(days)} if not claimed.`] : [],
    what: ok ? `${count(sum, unitWord, unitsWord)} of kind ${c.classIndex}, ${classLabel(c).toLowerCase()}, ${sum === 1n ? "is" : "are"} issued: ${toWords}. ${group((left(c) - sum).toString())} ${left(c) - sum === 1n ? "is" : "are"} left to issue after this.` : null,
    spec: () => ({ op: "NFT_MINT", principal: mine, signer: acct, body }),
    check: () => [["workId", lc(w.workId).slice(-4), `the work ${short(w.workId)}`, true], ["classIndex", String(c.classIndex), `kind ${c.classIndex}: ${classLabel(c)}`],
      ["mints", String(entries.length), entries.length === 1 ? "one wallet" : `${entries.length} wallets`],
      ...entries.flatMap((e) => [["recipient", e.to.slice(-4), `the wallet ${short(e.to)}`, true], ["quantity", e.n.toString(), `${group(e.n.toString())} to ${short(e.to)}`]]), ["pay", "0", "nothing paid"]],
  };
}

// Send or burn units this wallet holds: from its holdings, the work and
// kind, then a numbered unit or a number of counted ones.
function holderForm(S, A, on, verb) {
  const F = flow(S), f = F.form, acct = lc(F.account);
  const terms = termsOf(opsOf(S, A)), days = receiptDays(terms);
  const list = holdingsOf(S, A, acct);
  const bal = balanceOf(S, A, acct);
  const broke = digits(bal) && BigInt(bal) === 0n ? `The fee is paid in ${curOf(S)} from this wallet, and it holds none. Send it a little from another wallet first.` : null;
  if (list === undefined) return closed(card(noteOf("dim", tr("Reading what this wallet holds…"))));
  if (!Array.isArray(list)) return closed(card(noteOf("bad", DIDNT)));
  const rows = list.filter((r) => (!on || !on.work || same(r.workId, on.work)) && (big(r.quantity) || 0n) > (big(r.locked) || 0n));
  if (!rows.length) return closed(card(noteOf("dim", on && on.work ? tr("This wallet holds no units of this work it can move.") : tr("This wallet holds no NFT it can move."))));
  const keyOf = (r) => `${lc(r.workId)}:${r.classIndex}`;
  if (!rows.some((r) => keyOf(r) === f.holding)) f.holding = keyOf(rows[0]);
  const hd = rows.find((r) => keyOf(r) === f.holding);
  const w = workOf(S, A, hd.workId);
  const shown = rows.slice(0, LIST_FIRST).concat(rows.slice(LIST_FIRST).filter((r) => keyOf(r) === f.holding));
  const cut = rows.length > LIST_FIRST ? noteOf("dim", tr`${LIST_FIRST} of ${rows.length} shown. Open a work's page to ${verb} the others.`) : null;
  const picker = pick(S, A, f, "holding", "NFT", shown.map((r) => [keyOf(r), `${upFirst(workLabelOf(S, A, r.workId))}, kind ${r.classIndex}: ${count(r.quantity, "unit", "units")}`]), () => { f.serial = ""; f.quantity = ""; });
  if (w === undefined) return closed(card(picker, noteOf("dim", tr("Reading the work…"))));
  if (!w || w === "?") return closed(card(picker, noteOf("bad", w === null ? tr("No work with this ID is on the chain.") : DIDNT)));
  // a retired work's units can only be burned (rule N-X)
  if (w.retired && verb === "send") return closed(card(picker, noteOf("bad", RETIRED)));
  const c = (w.classes || []).find((x) => Number(x.classIndex) === Number(hd.classIndex)) || {};
  const P = {};
  let serial = 0n, quantity = 0n, unitPick = null;
  const free = (big(hd.quantity) || 0n) - (big(hd.locked) || 0n);
  if (hd.numbered) {
    const units = unitsOf(S, A, acct, hd.workId, hd.classIndex);
    if (units === undefined) return closed(card(picker, noteOf("dim", tr("Reading this wallet's units…"))));
    if (!Array.isArray(units)) return closed(card(picker, noteOf("bad", DIDNT)));
    const movable = units.filter((u) => u.status === "HELD" && !u.lockRef);
    if (!movable.length) return closed(card(picker, noteOf("dim", tr("Each of this wallet's units of this kind is listed for sale, so none can move now."))));
    if (!movable.some((u) => String(u.serial) === String(f.serial))) f.serial = String(movable[0].serial);
    unitPick = pick(S, A, f, "serial", "Unit", movable.map((u) => [String(u.serial), `#${u.serial}${digits(String(c.cap)) ? ` of ${group(String(c.cap))}` : ""}`]));
    serial = BigInt(f.serial); quantity = 1n;
  } else {
    const q = parseCount(f.quantity);
    if (q.problem) P.quantity = q.problem;
    else if (q.n > free) P.quantity = `This wallet holds ${count(free, "unit", "units")} it can move.`;
    else quantity = q.n;
  }
  let to = "", signed = null;
  if (verb === "send") {
    to = String(f.to || "").trim();
    const why = addressWords(to);
    if (why) P.to = why;
    else if (same(to, acct)) P.to = "That's this wallet. Enter the wallet it goes to.";
    else signed = signedOf(S, A, to);
  }
  const ok = !Object.keys(P).length;
  const held = verb === "send" && ok && signed === false;
  const fields = card(picker, cut, h("p.small", h("a", { href: workPath(w.workId), "data-nav": "" }, upFirst(workLabel(S, A, w))), `, kind ${hd.classIndex}: ${classLabel(c)}.`), w.retired ? noteOf("dim", RETIRED) : null, noteOf("bad", broke), unitPick,
    hd.numbered ? null : field(tr("How many"), h("span", `Up to ${group(free.toString())}`), textIn(S, A, f, "quantity", { numeric: true, placeholder: "1", label: tr("How many") }), noteOf("bad", f.quantity ? P.quantity : null)),
    verb === "send" ? field("To", null, textIn(S, A, f, "to", { addr: true, placeholder: "0x…", label: "To" }), noteOf("bad", f.to ? P.to : null), held ? noteOf("dim", heldLine(to, days, "you", backOn(S, terms))) : null) : null);
  const what = hd.numbered ? `Unit #${serial}` : count(quantity, "unit", "units");
  const keeps = hd.numbered ? "" : ` This wallet keeps ${count(free - quantity, "unit", "units")} of this kind.`;
  return {
    ok, fields, payer: acct, op: verb === "burn" ? "NFT_BURN" : "NFT_TRANSFER",
    warnings: ok ? [verb === "burn" ? tr("Nobody can get it back, you included.") : held ? tr`Held until they claim it; it comes back to you after ${dayCount(days)}.` : tr("Check the address. A send can't be undone.")] : [],
    what: ok ? (verb === "burn" ? tr`${what} of this work ${quantity === 1n ? "is" : "are"} destroyed for good.${keeps}` : held ? `${what} of this work ${quantity === 1n ? "is" : "are"} held for ${short(to)} until they claim ${quantity === 1n ? "it" : "them"}. If they don't within ${dayCount(days)}, ${quantity === 1n ? "it comes" : "they come"} back to this wallet on or soon after ${dayWords(backOn(S, terms))}.${keeps}` : tr`${what} of this work ${quantity === 1n ? "goes" : "go"} to ${short(to)} at once.${keeps}`) : null,
    spec: () => ({ op: verb === "burn" ? "NFT_BURN" : "NFT_TRANSFER", principal: null, signer: acct, body: verb === "burn" ? burnBody(hd.workId, hd.classIndex, serial, quantity) : sendBody(hd.workId, hd.classIndex, serial, quantity, to) }),
    check: () => [["workId", lc(hd.workId).slice(-4), `the work ${short(hd.workId)}`, true], ["classIndex", String(hd.classIndex), `kind ${hd.classIndex}`],
      ["serial", serial.toString(), hd.numbered ? `unit #${serial}` : "counted units"], ["quantity", quantity.toString(), count(quantity, "unit", "units")],
      ...(verb === "send" ? [["recipient", lc(to).slice(-4), `the wallet ${short(to)}`, true], ["asReceipt", "0", held ? "sent the usual way: held until they claim it" : "sent the usual way: it lands at once"]] : [])],
  };
}

// Claim units waiting for this wallet.
function claimForm(S, A, on) {
  const F = flow(S), f = F.form, acct = lc(F.account), cur = curOf(S), now = nodeNow(S);
  const list = waitingFor(S, A, acct);
  if (list === undefined) return closed(card(noteOf("dim", tr("Reading what waits for this wallet…"))));
  if (!Array.isArray(list)) return closed(card(noteOf("bad", DIDNT)));
  const rows = on && on.receipt ? list.filter((r) => same(r.receiptId, on.receipt)) : list;
  if (!rows.length) return closed(card(noteOf("dim", on && on.receipt ? tr("Nothing waits for this wallet under that claim. It was claimed or went back, or it's for another wallet.") : tr("Nothing waits for this wallet to claim."))));
  if (!rows.some((r) => same(r.receiptId, f.receipt))) f.receipt = lc(rows[0].receiptId);
  const r = rows.find((x) => same(x.receiptId, f.receipt));
  const picker = rows.length > 1 ? pick(S, A, f, "receipt", "What to claim", rows.map((x) => [lc(x.receiptId), `${unitsWords(x)} of ${workLabelOf(S, A, x.workId)}, from ${short(x.sender)}`])) : null;
  const ended = now >= Number(r.expiresMs);
  const bal = balanceOf(S, A, acct);
  const none = digits(bal) && BigInt(bal) === 0n;
  const fields = card(picker, h("p.small", receiptWords(S, A, r)),
    none ? noteOf("bad", tr`Claiming needs a little ${cur} in this wallet to pay its fee, and it holds none. Ask the sender, or anyone you know on the chain, to send it some first.`) : noteOf("dim", tr`Claiming needs a little ${cur} in this wallet to pay its fee.`));
  if (ended) return closed(card(fields, noteOf("bad", tr`The time to claim these ran out on ${dateOf(r.expiresMs)}. They go back to ${short(r.sender)}.`)));
  const wr = workOf(S, A, r.workId);
  if (wr && typeof wr === "object" && wr.retired) return closed(card(fields, noteOf("bad", CLAIM_RETIRED)));
  return {
    ok: true, fields, payer: acct, op: "RECEIPT_ACCEPT", warnings: [],
    what: tr`${unitsWords(r)} of ${workLabelOf(S, A, r.workId)} ${BigInt(r.quantity) === 1n ? "comes" : "come"} to this wallet. From then on it can send ${BigInt(r.quantity) === 1n ? "it" : "them"} like any other.`,
    spec: () => ({ op: "RECEIPT_ACCEPT", principal: null, signer: acct, body: claimBody(r.receiptId) }),
    check: () => [["receiptId", lc(r.receiptId).slice(-4), "what waits for this wallet", true], ["fee", "0", "no fee to the sender"]],
  };
}

// ---------------------------------------------------------------- the draft and the fee
const draftReq = (spec) => (spec && spec.body ? { opType: spec.op, principal: spec.principal || null, signer: spec.signer, body: spec.body } : null);
function preDraft(S, A, req, form) {
  const F = flow(S);
  let key = null;
  try { key = req ? JSON.stringify(req) : null; } catch (_) { key = null; }
  if (!key) { if (F.preT) clearTimeout(F.preT); F.preT = null; F.pre = null; return; }
  if (F.pre && F.pre.key === key) return;
  if (F.preT) clearTimeout(F.preT);
  F.pre = { key, state: "wait" };
  F.preT = setTimeout(() => {
    F.preT = null;
    if (!F.pre || F.pre.key !== key) return;
    postJson(DRAFT, req).then((r) => {
      if (!F.pre || F.pre.key !== key) return;
      const fe = r && r.data && r.data.fee;
      F.pre = fe && digits(String(fe.maxFee)) ? { key, state: "ok", maxFee: String(fe.maxFee), worst: digits(String(fe.worst)) ? String(fe.worst) : null, feePayer: payerFrom(r.data) } : { key, state: "fail" };
      A.rerender();
    }, (e) => { if (F.pre && F.pre.key === key) { F.pre = { key, state: "fail", why: nftRefusal(e, { op: req.opType, body: req.body }) }; A.rerender(); } });
  }, S.nftPreMs != null ? S.nftPreMs : 600);
}
// The fee line: about the figure at today's fees, at most the limit the
// wallet signs, and who pays it: the identity's leftover or the wallet the
// draft names (payerFrom). Sign stays off while that payer holds less than
// its reservation (reserveOf), with a create cost from the signing wallet
// beside it, and while a balance is still being read.
function feeLine(S, A, form) {
  const F = flow(S), cur = curOf(S);
  const pre = F.pre;
  if (!pre || pre.state === "wait") return { node: h("p.idfee", tr("Fee: working it out…")), short: true };
  if (pre.state === "fail") return { node: h("div.fnote.bad", icon("alert", "g"), h("span", pre.why || tr("This validator couldn't work out the fee. Nothing was signed."))), short: true };
  const about = pre.worst || pre.maxFee;
  const acct = lc(F.account);
  const fp = pre.feePayer || { kind: "wallet", account: acct };
  const byId = fp.kind === "identity";
  const payerBal = balanceOf(S, A, byId ? form.payer : fp.account);
  const walletBal = byId && form.extra ? balanceOf(S, A, acct) : payerBal;
  const reserve = reserveOf(pre.maxFee, pre.worst) || BigInt(pre.maxFee);
  const extra = form.extra || 0n;
  const reading = payerBal === undefined || walletBal === undefined;
  let short_ = false, why = null;
  if (byId) {
    if (digits(payerBal) && BigInt(payerBal) < reserve) { short_ = true; why = tr`Your identity has ${amount(payerBal)} ${cur} left, less than the fee.`; }
    if (extra > 0n && digits(walletBal) && BigInt(walletBal) < extra) { short_ = true; why = tr`This wallet holds ${amount(walletBal)} ${cur}, less than this costs. Send it a little ${cur} from another wallet.`; }
  } else if (digits(payerBal) && BigInt(payerBal) < reserve + extra) { short_ = true; why = tr`${same(fp.account, acct) ? "This wallet" : short(fp.account)} holds ${amount(payerBal)} ${cur}, less than this needs. Send it a little ${cur} from another wallet.`; }
  const bal = byId ? null : payerBal;
  const head = tr`Fee: about ${feeAmount(about)} ${cur}, at most ${feeAmount(pre.maxFee, true)}.`;
  const held = digits(bal) ? ` (${amount(bal)} ${cur} in ${same(fp.account, acct) ? "this wallet" : "it"})` : "";
  const line = byId ? h("p.idfee", tr`${head} Paid from what's left in your identity.`)
    : same(fp.account, acct) ? h("p.idfee", tr`${head} Paid by this wallet${held}.`)
    : h("p.idfee", tr`${head} Paid by wallet `, mono(fp.account), `${held}.`);
  const extraLine = form.feeWords ? h("p.idfee", form.feeWords) : null;
  if (!short_) return { node: h("div.idfeewrap", line, extraLine), short: reading };
  return { node: h("div.idfeewrap", line, extraLine, h("div.fnote.bad", icon("alert", "g"), h("span", why))), short: true };
}

// ---------------------------------------------------------------- the wallet
function checkCard(S, lines) {
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet";
  const most = F.draft && F.draft.fee ? String(F.draft.fee.maxFee) : F.pre && F.pre.state === "ok" ? F.pre.maxFee : null;
  const all = [...lines, ...(most ? [["maxFee", most, "the most the fee can be, written with 18 decimal places"]] : [])];
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("p.small.idwallet", tr`${name} opens a Signature request from this page. Under Message, find these lines.`),
    h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
      h("tbody", all.map(([k, v, meaning, ends]) => h("tr", h("td", h("span.idfield", k), v ? [" ", ends ? h("span.idends", "ends ", h("span.tail", v)) : h("span.tail", v)] : null), h("td", meaning || "–"))))));
}
function walletCard(S, form) {
  const F = flow(S), name = F.wallet.info.name || "Your wallet";
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (name || "?").slice(0, 1)), name), h("div.waddr", short(F.account)),
    h(form.ok ? "div.wline" : "div.wline.dim", icon(form.ok ? "checkc" : "info", "g"), h("span", form.ok ? tr("This wallet signs.") : tr("Fill in the form; Sign opens once it's complete."))));
}
function chooseWallet(S, A, back) {
  const F = flow(S), wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
    h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()), h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
  F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  h("div.btns.mt20", btn(tr("Cancel"), { href: back || "/transactions", cls: "btn-quiet" }))];
}
function otherWays(S, A) {
  return h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser on this computer. ")), tr("Copy a one-time link, then paste it into the address bar of the browser with your wallet."), h("br"), linkButton(S, A, false, S.path))),
    h("li", icon("key", "g"), h("span", h("b", tr("A hardware wallet. ")), "Connect it through MetaMask or Rabby in your browser."))));
}
function appWindow(S, A, path) {
  const url = sessionLink(S, A, path);
  return [h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true", onclick: (e) => { if (!url) { e.preventDefault(); A.flash(tr("The link is on its way. Press again in a moment.")); } } }, icon("globe", ""), h("span", tr("Sign in your browser")))),
    h("p.cap.mt12", tr("This opens the step in your default browser, signed in. Your wallet signs there."))];
}
async function connect(S, A, w) {
  const F = flow(S);
  const req = ++F.req;
  Object.assign(F, { wallet: w, phase: "connecting", msg: null });
  A.rerender();
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (F.req !== req) return;
    const acct = accounts && accounts[0] ? String(accounts[0]) : "";
    if (!isAddress(acct)) throw Object.assign(new Error("no account"), { code: -1 });
    Object.assign(F, { account: acct, phase: "idle" });
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { wallet: null, phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  }
  A.rerender();
}

// ---------------------------------------------------------------- signing
function actionRow(S, A, form, fee, on) {
  const F = flow(S), name = F.wallet.info.name || "your wallet";
  const back = on && on.work ? workPath(on.work) : NFT_PATH;
  if (isBusy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words), h("p.small.dim.m0", F.phase === "signing" ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until you sign."))),
      F.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; Object.assign(F, { phase: "idle", draft: null, signing: null }); A.rerender(); } }) : null);
  }
  const ok = form.ok && !!fee && !fee.short && !!(F.pre && F.pre.state === "ok");
  return h("div.signrow", h("div.btns", btn(tr`Sign with ${name}`, { on: () => start(S, A, form), disabled: !ok }), btn(tr("Cancel"), { href: back, cls: "btn-quiet" })), ok ? h("p.cap", tr("Nothing changes until you sign.")) : null);
}
// What a draft's answer reads again after a change: the work and the
// lists it changed.
const fresh = (F) => { for (const k of Object.keys(F.ask)) if (/^(w|wn|c|ws|cs|h|u|rr|rs|b):/.test(k)) delete F.ask[k]; };
async function start(S, A, form) {
  const F = flow(S);
  const spec = form.spec();
  if (!spec || !form.ok) return;
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const shown = F.pre && F.pre.state === "ok" ? F.pre.maxFee : null;
  if (shown === null) return;
  const ask = draftReq(spec);
  // the form is frozen from here; the table shows this change until it's signed or dropped
  Object.assign(F, { phase: "drafting", msg: null, draft: null, signing: { spec, lines: form.check() } });
  A.rerender();
  let d;
  try {
    const r = await postJson(DRAFT, ask);
    d = r && r.data;
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", signing: null, msg: nftRefusal(e, { op: spec.op, body: spec.body }) });
    return A.rerender();
  }
  if (F.req !== req) return;
  const drafted = d && d.fee && digits(String(d.fee.maxFee)) ? String(d.fee.maxFee) : null;
  if (d && d.typedData && drafted && BigInt(drafted) > BigInt(shown)) {
    F.pre = { key: JSON.stringify(ask), state: "ok", maxFee: drafted, worst: d.fee.worst != null ? String(d.fee.worst) : null, feePayer: payerFrom(d) };
    Object.assign(F, { phase: "idle", draft: null, signing: null, msg: tr`Fees went up while you filled this in. The fee can now be as much as ${feeAmount(drafted, true)} ${curOf(S)}. Check it, then sign again.` });
    return A.rerender();
  }
  const problems = d && d.typedData ? checkNftDraft(d.typedData, { op: spec.op, body: spec.body, principal: spec.principal, signer: lc(F.account), networkId: S.chain && S.chain.network_id, txId: d.txId, shownFee: shown, draftFee: drafted, now: nodeNow(S), mainnet: !!(S.session && S.session.network === "mainnet") }) : ["it isn't a draft"];
  if (problems.length) {
    Object.assign(F, { phase: "idle", signing: null, msg: tr`This validator prepared a different change from the one you asked for, so it never reached ${name}: ${problems[0]}. Nothing was changed.` });
    return A.rerender();
  }
  F.draft = d;
  F.phase = "signing";
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await F.wallet.provider.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(d.typedData)] }));
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", draft: null, signing: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was changed.` : tr`${name} didn't sign. Nothing was changed.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", draft: null, signing: null, msg: tr`${name} gave a signature the chain can't use. Nothing was changed.` }); return A.rerender(); }
  F.phase = "sending";
  A.rerender();
  try {
    const r = await postJson(SUBMIT, { unsigned: d.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    const id = lc((r && r.data && r.data.txId) || d.txId);
    fresh(F);
    Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null, signing: null });
    A.go(`/chain/tx/${id}`);
  } catch (e) {
    if (F.req !== req) return;
    if (lostAnswer(e)) { fresh(F); Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null, signing: null }); return A.go(`/chain/tx/${lc(d.txId)}`); }
    Object.assign(F, { phase: "idle", draft: null, signing: null, msg: nftRefusal(e, { op: spec.op, body: spec.body }) });
    A.rerender();
  }
}

// ---------------------------------------------------------------- the Transactions page's entries and hooks
// The screens the Transactions page lists, each with the operation it
// sends (GET ops' name, chain-tx schema.rs) and whether only a wallet in
// an identity can use it.
const ENTRIES = [
  { route: SEND_PATH, glyph: "out", name: "Send an NFT", line: "Units your wallet holds, to another wallet. Your wallet signs, and it can't be undone.", op: "NFT_TRANSFER", needsId: false },
  { route: CLAIM_PATH, glyph: "in", name: "Claim NFTs sent to you", line: "Units sent to your wallet before it ever signed. Your wallet signs and pays a small fee.", op: "RECEIPT_ACCEPT", needsId: false },
  { route: WORK_NEW, glyph: "plus", name: "Propose a work", line: "A new work by your identity, as a draft that opens once each creator accepts it.", op: "WORK_CREATE", needsId: true },
  { route: CLASS_PATH, glyph: "plus", name: "Add a kind of unit", line: "The original, an edition or proofs of one of your identity's works.", op: "CLASS_ADD", needsId: true },
  { route: ACCEPT_PATH, glyph: "checkc", name: "Accept or refuse a work", line: "A draft that names your identity as a creator.", op: "CREATOR_ACCEPT", needsId: true },
  { route: MINT_PATH, glyph: "in", name: "Issue units", line: "Units of an open work your identity issues, to any wallet.", op: "NFT_MINT", needsId: true },
  { route: COLLECTION_NEW, glyph: "plus", name: "Make a collection", line: "A group for works your identity makes.", op: "COLLECTION_CREATE", needsId: true },
  { route: BURN_PATH, glyph: "trash", name: "Burn an NFT", line: "Destroys units your wallet holds. Nobody can get them back.", op: "NFT_BURN", needsId: false },
];

// The page of what a wallet holds (/nft), first in the Transactions page's
// "Assets and NFTs": it lists the NFTs a wallet holds, those waiting for it
// to claim and its identity's works, and links each work. It is listed while
// the chain runs NFT sends. Created assets' family opens that group, so it
// puts this entry first (assets.js txEntries); it opens the page as it is.
export const HOME_ENTRY = { route: NFT_PATH, glyph: "board", name: "Your NFTs", line: "The NFTs your wallet holds, those waiting for you to claim, and your identity's works.", op: "NFT_TRANSFER" };

// The Transactions page's entries (txEntries): the NFT screens join the
// "assets" group ("Assets and NFTs"), after the created assets'. The page
// lists each while GET ops lists its op; those an identity signs only for
// a wallet in one (a wallet whose identity isn't known yet still sees
// them).
export function txEntries(S, o = {}) {
  const entries = ENTRIES.filter((e) => hasNftScreen(e.route) && !(e.needsId && o.identity === null))
    .map(({ route, glyph, name, line, op }) => ({ route, glyph, name, line, op, start: resetNftFlow }));
  return entries.length ? { key: "assets", label: tr("Assets and NFTs"), entries } : null;
}

// The wallet the Transactions page asks about: the one the NFT screens are
// connected to, else this validator's own.
const claimer = (S) => {
  const a = (S && S.nft && S.nft.account) || myWallet(S);
  return isAddress(a) ? lc(a) : null;
};
const claimKey = (a) => `nft.claim.${a}`;

// The page's read (txReads): what waits for that wallet to claim (GET
// receipts by-recipient), at the page's own pace, while the chain runs
// the claim (GET ops lists RECEIPT_ACCEPT).
export function txReads(S) {
  const a = opsOpen(S, "RECEIPT_ACCEPT") ? claimer(S) : null;
  return a ? [{ key: claimKey(a), url: `${ID_API}/receipts/by-recipient/${a}${HEAD}` }] : [];
}

// What waits (txWaiting): units sent to that wallet before it ever signed, which
// it can still claim (one past its expiry goes back to its sender at the
// next day's turn and can't be claimed). [] until read, or with none.
export function txWaiting(S, reads = {}) {
  const a = claimer(S);
  const r = a && reads ? reads[claimKey(a)] : undefined;
  const list = r && r.data && Array.isArray(r.data.receipts) ? r.data.receipts : [];
  const now = nodeNow(S);
  const n = list.filter((x) => x && typeof x === "object" && !(Number(x.expiresMs) > 0 && Number(x.expiresMs) <= now)).length;
  if (n === 0) return [];
  return [{ key: "claim", count: n, words: n === 1 ? tr("An NFT sent to you waits for you to claim it") : tr("NFTs sent to you wait for you to claim them"), route: CLAIM_PATH }];
}

// The records (txRecords): the 6529 NFT's record sentences, moved from
// records.js TYPES with the same words. From `op` (t.op, the node's decoded fields): a
// work by its short ID, a numbered unit by its number, counted units by
// how many; the plain words where the node gave no operation.
const opOf = (t) => (t && t.op && typeof t.op === "object" ? t.op : null);
// an account in a sentence, as records.js's `who`: { acct, own, as }
const who = (acct, own, as = "actor") => ({ acct: lc(acct), own: own == null ? null : own, as });
const isWord = (x) => typeof x === "string" && /^0x[0-9a-fA-F]{64}$/.test(x);
// A work in a sentence: who made it, where the page has read the work
// (ctx.work(id): { creator }), its short ID beside; else its short ID.
const workParts = (o, ctx = {}) => {
  const w = ctx.work ? ctx.work(lc(o.work)) : null;
  return w && w.creator ? ["a work by ", who(w.creator, null), ` (${short(o.work)})`] : [`work ${short(o.work)}`];
};
// A send or an issue to a wallet that had never signed waits for a claim.
// Where the page has read each receipt the transaction could have opened
// (ctx.receipts(t): each the receipt open under its ID now, null for none),
// an open one says so; else, or once none is open, the record says both.
const MAYBE_HELD = ", held until they claim it if that wallet had never signed";
const HELD = ", held until they claim it";
const openReceipts = (t, ctx) => {
  const list = ctx.receipts ? ctx.receipts(t) : null;
  return Array.isArray(list) && list.length && list.every((x) => x !== undefined) ? list.filter((x) => x && typeof x === "object") : [];
};
const recordUnits = (o) => (o.serial && o.serial !== "0" ? `unit #${o.serial}` : `${exactAt(o.quantity, 0)} ${o.quantity === "1" ? "unit" : "units"}`);
const NFT_ROLES = { artist_proof: "artist proofs", printer_proof: "printer proofs", hors_commerce: "copies not for sale", bon_a_tirer: "approval proofs", trial_proof: "trial proofs" };
function nftWork(t, ask) {
  const o = opOf(t);
  if (!o || !Array.isArray(o.creators)) return null;
  const n = o.creators.length;
  if (ask) return ["propose a work"];
  return [n > 1 ? `proposed a work with ${n} creators, a draft until each accepts it` : "proposed a work, a draft until its creator accepts it"];
}
function nftClass(t, ask, ctx) {
  const o = opOf(t);
  if (!o || !isWord(o.work) || o.cap == null) return null;
  const counted = o.numbering === "pooled" ? "counted" : "numbered";
  const kind = o.role === "original" ? "the original, one numbered unit"
    : o.role === "edition" ? `an edition of ${exactAt(o.cap, 0)} ${counted} units`
    : `${NFT_ROLES[o.role] || "units"} (${exactAt(o.cap, 0)}, ${counted})`;
  return [`${ask ? "add" : "added"} ${kind} to `, ...workParts(o, ctx)];
}
function nftAnswer(t, ask, ctx) {
  const o = opOf(t);
  if (!o || !isWord(o.work) || typeof o.accept !== "boolean") return null;
  if (o.accept) return [`${ask ? "accept" : "accepted"} `, ...workParts(o, ctx)];
  return ask ? ["refuse ", ...workParts(o, ctx)] : ["refused ", ...workParts(o, ctx), ", which deleted the draft"];
}
function nftMint(t, ask, ctx) {
  const o = opOf(t);
  if (!o || !isWord(o.work) || !Array.isArray(o.mints) || !o.mints.length || o.quantity == null) return null;
  const what = [`${ask ? "issue" : "issued"} ${exactAt(o.quantity, 0)} ${o.quantity === "1" ? "unit" : "units"} of `, ...workParts(o, ctx)];
  // the wallet that signed has signed: an issue to it alone was never held
  const signer = lc(((t.signers || [])[0] || {}).wallet || "");
  const self = o.mints.every((m) => lc(m.recipient) === signer);
  const open = ask || self ? [] : openReceipts(t, ctx);
  const waiting = new Set(open.map((r) => lc(r.recipient))).size;
  const n = new Set(o.mints.map((m) => lc(m.recipient))).size;
  const caveat = ask || self ? "" : waiting && o.mints.length === 1 ? HELD
    : waiting >= n ? ", held until each claims theirs" : waiting === 1 ? ", held until one of them claims theirs"
    : waiting ? `, held until ${waiting} of them claim theirs` : o.mints.length === 1 ? MAYBE_HELD : MAYBE_HELD.replace("that wallet", "a wallet");
  if (o.mints.length === 1) return [...what, " to ", who(o.mints[0].recipient, null), caveat];
  return [...what, ` to ${o.mints.length} wallets`, caveat];
}
function nftMoved(t, verb, ask, ctx) {
  const o = opOf(t);
  if (!o || !isWord(o.work) || o.quantity == null) return null;
  const head = [`${ask ? (verb === "sent" ? "send" : "burn") : verb} ${recordUnits(o)} of `, ...workParts(o, ctx)];
  const held = !ask && openReceipts(t, ctx).some((r) => lc(r.recipient) === lc(o.recipient));
  return verb === "sent" && o.recipient ? [...head, " to ", who(o.recipient, null), ask ? "" : held ? HELD : MAYBE_HELD] : head;
}
// Rule version 18's content changes (P61 "6529 NFT content changes: rule
// version 18"), from the node's decoded fields: a new version offered or
// the content locked, offering new versions given up, a change that
// waited undone, and a version a holder takes. Giving up and locking
// take effect after the work's waiting period (its covenant's delay).
const AFTER_WAIT = ", after the work's waiting period";
// The work a content change names: its `work`, or a work `object`.
const contentWork = (o) => (!o ? null : isWord(o.work) ? o.work : o.object_kind === "work" && isWord(o.object) ? o.object : null);
const contentParts = (o, ctx) => workParts({ work: contentWork(o) }, ctx);
function nftGiveUp(t, ask, ctx) {
  const o = opOf(t);
  if (!o || o.power !== "edit" || !contentWork(o)) return null;
  const as = o.creator == null ? "" : " as one of its creators";
  return [`${ask ? "give" : "gave"} up offering new versions of `, ...contentParts(o, ctx), as, ask ? "" : AFTER_WAIT];
}
function nftContent(t, ask, ctx) {
  const o = opOf(t);
  if (!o || !contentWork(o)) return null;
  if (o.act === "offer") return [`${ask ? "offer" : "offered"} a new version of `, ...contentParts(o, ctx)];
  if (o.act === "freeze") return [`${ask ? "lock" : "locked"} the content of `, ...contentParts(o, ctx), ask ? "" : AFTER_WAIT];
  return null;
}
function nftUndo(t, ask, ctx) {
  const o = opOf(t);
  if (!o || !contentWork(o)) return null;
  const what = o.undoes === "power_ending" && o.power === "edit" ? "giving up offering new versions of "
    : o.undoes === "freeze" ? "locking the content of " : null;
  return what ? [`${ask ? "undo" : "undid"} ${what}`, ...contentParts(o, ctx)] : null;
}
function nftTake(t, ask, ctx) {
  const o = opOf(t);
  if (!o || !contentWork(o) || !Number.isSafeInteger(o.content_version) || o.serial == null) return null;
  const units = o.serial !== "0" ? ` for unit #${o.serial}` : " for {its} counted units";
  return [`${ask ? "take" : "took"} version ${o.content_version} of `, ...contentParts(o, ctx), units];
}
const plain = (label, did, ask) => ({ label, did: () => [did], ask: () => [ask] });
// The work a record names, as a page of this app (a record's link).
const workLink = (t) => {
  const o = opOf(t);
  const w = contentWork(o);
  return w ? { label: tr("Work"), href: workPath(w), words: tr("Open this work") } : null;
};
export const txRecords = {
  "0x1405": plain("New collection", "made a collection", "make a collection"),
  "0x1407": { label: "New work", did: (t) => nftWork(t, false) || ["proposed a work"], ask: (t) => nftWork(t, true) || ["propose a work"] },
  "0x1411": { label: "Kind of unit", did: (t, ctx) => nftClass(t, false, ctx) || ["added a kind of unit to a work"], ask: (t, ctx) => nftClass(t, true, ctx) || ["add a kind of unit to a work"], link: workLink },
  "0x1410": { label: "Creator's answer", did: (t, ctx) => nftAnswer(t, false, ctx) || ["answered a draft work"], ask: (t, ctx) => nftAnswer(t, true, ctx) || ["answer a draft work"], link: workLink },
  "0x1408": { label: "Units issued", did: (t, ctx) => nftMint(t, false, ctx) || ["issued units of a work"], ask: (t, ctx) => nftMint(t, true, ctx) || ["issue units of a work"], link: workLink },
  "0x1409": { label: "NFT sent", did: (t, ctx) => nftMoved(t, "sent", false, ctx) || ["sent units of a work"], ask: (t, ctx) => nftMoved(t, "sent", true, ctx) || ["send units of a work"], link: workLink },
  "0x140a": { label: "NFT burned", did: (t, ctx) => nftMoved(t, "burned", false, ctx) || ["burned units of a work"], ask: (t, ctx) => nftMoved(t, "burned", true, ctx) || ["burn units of a work"], link: workLink },
  "0x1413": plain("NFTs claimed", "claimed units that waited for {it} to claim them", "claim units that waited for {it} to claim them"),
  "0x1406": { label: "New versions given up", did: (t, ctx) => nftGiveUp(t, false, ctx) || ["gave up offering new versions of a work"], ask: (t, ctx) => nftGiveUp(t, true, ctx) || ["give up offering new versions of a work"], link: workLink },
  "0x140b": { label: "Work's content", did: (t, ctx) => nftContent(t, false, ctx) || ["offered a new version of a work, or locked its content"], ask: (t, ctx) => nftContent(t, true, ctx) || ["offer a new version of a work, or lock its content"], link: workLink },
  "0x1415": { label: "Change undone", did: (t, ctx) => nftUndo(t, false, ctx) || ["undid a change to a work that was waiting"], ask: (t, ctx) => nftUndo(t, true, ctx) || ["undo a change to a work that is waiting"], link: workLink },
  "0x1430": { label: "New version taken", did: (t, ctx) => nftTake(t, false, ctx) || ["took a new version of a work"], ask: (t, ctx) => nftTake(t, true, ctx) || ["take a new version of a work"], link: workLink },
};
