import { tr } from "./language.js";
// Identity (rc.27): this validator's identity on the 6529 chain, its
// wallets as one group, its handle and level, its REP and NIC, and its
// delegations; and the changes its wallets sign in the browser, as Send's
// transfer is signed (send.js): the node drafts the operation, this page
// checks the draft whole before any wallet sees it (wallet-api.js
// checkedDraft, the one whole draft check), the wallet signs the page's own checked
// copy (approveDrafts), and the node sends it on.
//
// Every figure comes from this validator's own node: its identity routes
// (`/api/v1/chain/id/...`, the chain API's routes over this node's state)
// and its chain routes. Nothing is looked up anywhere else, 6529.io
// included.
//
// Adding a wallet takes two signatures over one draft, in either order: a
// wallet already in the identity and the new one. The page holds the first
// signature (in memory and in this tab's sessionStorage, until the draft
// expires) until the other wallet signs the same draft.

import { h, s, icon, btn, here, whenHere, copyText, dayDate, getJson, getOwn, postJson, deleteJson, appTalks, lostAnswer, lineOnce, UNREAD, opListed, opsOpen, walletCap, walletStop } from "./lib.js";
import { discover, foundWallets, sessionLink, deviceLinks } from "./grant.js";
import { myWallet, chainSigning } from "./chainauth.js";
import { INTO_IDENTITY_WORDS, TERM_REFUSED } from "./records.js";
import * as D from "./statements.js";
import { testHandleFormat, matchesHandle, levelHandles, isTestHandle, isHandle, displayHandle, lookupHandle, handleOptions, handleWait, units, amount, feeAmount, parseAmount, isAddress, checksumOk, eip712Digest, addressWord, keccak256, rulesV7, rulesV8, ruleKnown, centsOrUnder, TX_HEADER, TX_TYPES, MAINNET_NETWORK_ID, MAX_WINDOW_MS } from "./chain.js";
import { layout, nodeNow, refusalOf, whyFold, signChecked as walletSigns, FEE_NOT_SHOWN } from "./send.js";
import { readWallet, loadMemory, wlIsPicked, refusedRow, mergeRuleWords, draftCtx, checkedDraft, keepDraft, restoreDraft, OVER_WINDOW_WORDS, dailyLimitWords, overLimitWords } from "./wallet-api.js";
import { HOLD_KEY, MERGE_KEY, SENT_KEY, pendingSent, spaceOfHeader, noteTx, noteSent, staleWhy, unsentWait, lineFor, sameStepWait, reserveNumbers, reserveAt, gapWords, waitNote } from "./pending.js";
import { meets, POLICY, isHelper, wordAddress, lockState, ptdhWalletClass } from "./wallet-rules.js";
import { WAITING, FINAL_SOON, afterBlock, afterWords, memo } from "./txstate.js";
import {
  EXTRAS_OPS, EXTRAS_PATHS, EXTRAS_DONE, EXTRAS_LABEL, EXTRAS_WORDS, RELEASE_PATH, HANDLE_BACK_PATH, EXIT_PATH, MANAGER_PATH, MANAGED_SET_PATH, MANAGED_REVOKE_PATH, REFUSE_PATH, MANAGER,
  EXTRAS_OP, extrasReads, extrasDescribe, takeBackOf, takeBackWords, giveUpWords, cooldownMs,
  releaseForm, handleBackForm, exitForm, managerForm, managedSetForm, managedRevokeForm, refuseForm, releasedBanner, extrasSection, listedIn,
  rulesState, holderAddress, isWalletHolder, freedManagers, freedManagersCard, coolWords,
} from "./idextras.js";
import {
  PTDH_OPS, PTDH_PATHS, PTDH_DONE, PTDH_LABEL, PTDH_WORDS, LEND_PATH, TAKE_BACK_PATH, END_PATH, RATE_LENT_PATH,
  PTDH_OP, ptdhReads, ptdhDescribe, ownRoom, lendForm, takeBackForm, endForm, rateLentForm, lentSection, lendSent,
} from "./ptdh.js";
import { ID_RULES_UNREAD, controlDecides, controlRead, controlHeld, longStanding, CONTROL_READING, CONTROL_UNREAD, rulesSection, rulesInForce, underRules, signFirst, leavingWords, draftReq as ruledDraftReq, signersWords, signWords, leavesOnlyByOthers, removeUnderRules, REQUEST_VALID_MS, waitText, identityRules, rulesReadFailed, rulesOpen, setRemovalExtra, freeNumbers, waitChoices, managersNote, revokeManagers, standIns, lentTdhStop, meetsAlone } from "./rules.js";
import { ruleWords as treeWords } from "./cosign.js";

// ---------------------------------------------------------------- the routes
export const ID_API = "/api/v1/chain/id";
const DRAFT = `${ID_API}/draft`;
const SUBMIT = `${ID_API}/submit`;
// Identity data is read at the head: a change shows as soon as a block
// holds it, while its own page follows it to final.
const HEAD = "?at=head";

export const isIdentityPath = (p) => p === "/identity" || p.startsWith("/identity/");
// Giving REP or NIC to another identity (RATING_SET): its screen's path.
export const RATE_PATH = "/identity/rate";
// Rule version 7: the identity's leftover moved to one of its wallets (a
// BALANCE_TRANSFER from the identity to an address), in place of Fund.
export const MOVE_PATH = "/identity/move";
// The leftover, in one line, beside its figure and on Move's screen.
export const LEFTOVER_LINE = "What your identity holds itself, apart from its wallets. It goes to one of them.";
// Rule version 10: a detail on the identity (PROFILE_STATEMENT_SET, added
// or changed; statements.js), and its removal (PROFILE_STATEMENT_REMOVE).
export const DETAIL_PATH = "/identity/statement";
export const DETAIL_REMOVE_PATH = "/identity/statement/remove";
// Rule version 10: two identities merged (IDENTITY_MERGE), and more of a
// merge under way run (IDENTITY_MERGE_STEP).
export const MERGE_PATH = "/identity/merge";
export const MERGE_STEP_PATH = "/identity/merge/finish";
// The words every detail screen says about where the words are kept.
export const DETAIL_KEPT = "The words stay on this computer. The chain keeps only a code that shows they haven't changed.";
export const DETAIL_SEEN = "Others can see which kind you added, such as Phone, but not what it says.";
// What happens to words no detail uses any more: the node's sweep.
export const DETAIL_SWEPT = "Words a removed or changed detail used are deleted from this computer a day later.";
// Its one name, on Identity, on Balance (holdings.js) and on Move's screen.
export const LEFT_NAME = "Left in the identity";
// Under Move's amount when the identity pays and holds less than the most
// fee the chain can reserve: a rise before the block can stop the move.
export const FEE_RISE_WORDS = "If fees rise before it's in a block, it may not go through, and its fee is still paid.";
// An account's page on Chain (explorer.js accountHref's path).
export const accountPath = (a) => `/chain/account/${String(a || "").toLowerCase()}`;
// What the identity itself holds beside its wallets, base units: rule
// version 7's leftover (GET /chain/account/{principal}'s holdings.identity),
// else the account's own balance, which is that leftover before the node
// says it apart. Null when the node gave neither.
export function leftoverOf(bal) {
  if (!bal || typeof bal !== "object") return null;
  const own = bal.holdings && typeof bal.holdings === "object" ? bal.holdings.identity : undefined;
  const v = own != null ? String(own) : bal.available != null ? String(bal.available) : null;
  return v !== null && /^\d{1,40}$/.test(v) ? v : null;
}


// ---------------------------------------------------------------- NFTDelegation's choices
// The collections and use cases NFTDelegation offers, as 6529.io's
// delegation center lists them (components/delegation/delegation-constants.ts).
export const ALL_COLLECTIONS = "0x" + "88".repeat(20);
export const COLLECTIONS = [
  { name: "Any collection", contract: ALL_COLLECTIONS },
  { name: "The Memes", contract: "0x33fd426905f149f8376e227d0c9d3340aad17af1" },
  { name: "Meme Lab", contract: "0x4db52a61dc491e15a2f78f5ac001c14ffe3568cb" },
  { name: "6529 Gradient", contract: "0x0c58ef43ff3032005e472cb5709f8908acb00205" },
];
export const USE_CASES = [
  [1, "All uses"], [2, "Minting / Allowlist"], [3, "Airdrops"], [4, "Voting / Governance"], [5, "Avatar Display"],
  [6, "Social Media"], [7, "Physical Events Access"], [8, "Virtual Events Access"], [9, "Club Access"],
  [10, "Metaverse Access"], [11, "Metaverse Land"], [12, "Gameplay"], [13, "IP Licensing"], [14, "NFT rentals"],
  [15, "View Access"], [16, "Manage Access"], [17, "Mint To Address"], [997, "Primary Address"],
  [998, "Delegation Management (Sub-Delegation)"],
];
// NFTDelegation's "never" as 6529.io writes it (NEVER_DATE): 1 Jan 4000,
// in Unix seconds. A record at or past it reads as never expiring.
export const NEVER = 64060588800;
// A delegation lasts a year at most (safety row E12; the chain's 366 days
// from rule version 9, a day's margin under it): the date field's cap.
export const TERM_WORDS = "A delegation can last a year at most.";
export const TERM_LINE = `It ends on this date. ${TERM_WORDS}`;
export const useCaseName = (n) => { const u = USE_CASES.find(([k]) => k === Number(n)); return u ? u[1] : `Use ${n}`; };
export const collectionName = (a) => { const c = COLLECTIONS.find((x) => same(x.contract, a)); return c ? c.name : short(a); };

// ---------------------------------------------------------------- small helpers
const ZERO32 = "0x" + "0".repeat(64);
const LEGACY_NONE = "0x" + "0".repeat(32);
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
export const short = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || ""));
const mono = (a) => h("span.mono", short(a));
// A whole address in groups of four, breaking only between groups: "0x7a3f
// 0000 … c91e". Copied, it is one string (no spaces in the text).
export const fullAddr = (a) => {
  const x = String(a || ""), g = [x.slice(0, 6)];
  for (let i = 6; i < x.length; i += 4) g.push(x.slice(i, i + 4));
  return h("span.mono.idgroups", g.map((c, i) => [i ? h("wbr") : null, h("span.nw", c)]));
};
const isZeroAddress = (a) => /^0x0{40}$/i.test(String(a));
// An address typed in mixed case carries a checksum (EIP-55); a wrong one
// is a copying slip, so it is refused, never lowered quietly.
const CASE_WRONG = "One letter's case is wrong. Check the address where you copied it.";
// The words for an address the holder typed: null when it is fine (or
// empty), else why it isn't.
export function addressProblem(raw) {
  const a = String(raw == null ? "" : raw).trim();
  if (!a) return null;
  if (!isAddress(a)) return tr("An address is 0x and 40 characters, digits and a to f.");
  if (!checksumOk(a)) return CASE_WRONG;
  return null;
}
// An address typed with capitals, once it checks out: its lowercase form,
// the one the chain keeps and this page compares. Null otherwise.
export const lowerForm = (raw) => { const a = String(raw == null ? "" : raw).trim(); return isAddress(a) && checksumOk(a) && a !== a.toLowerCase() ? a.toLowerCase() : null; };
const lowerNote = (raw) => { const l = lowerForm(raw); return l ? h("div.fnote.dim", icon("info", "g"), h("span", tr("Your wallet shows it in lowercase: "), h("span.mono", l))) : null; };
const sec = (ms) => Math.floor(Number(ms) / 1000);
// A whole number written with its thousands, sign kept: REP and NIC sums.
export function whole(x) {
  let v;
  try { v = BigInt(String(x)); } catch (_) { return "–"; }
  const neg = v < 0n, t = (neg ? -v : v).toString();
  return (neg ? "−" : "") + t.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };

// ---------------------------------------------------------------- the operations the page signs
// Each operation's EIP-712 primary type and body fields, as chain-tx's
// schema table defines them (P40 3.2, P61 1.14): chain.js's TX_TYPES, the
// one table every page checks drafts by. A draft whose types differ is
// refused before any wallet sees it.
const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];
export const OPS = {
  IDENTITY_CREATE: TX_TYPES.IDENTITY_CREATE, HANDLE_CLAIM: TX_TYPES.HANDLE_CLAIM, IDENTITY_JOIN: TX_TYPES.IDENTITY_JOIN, IDENTITY_REMOVE: TX_TYPES.IDENTITY_REMOVE,
  DELEGATION_SET: TX_TYPES.DELEGATION_SET, DELEGATION_REVOKE: TX_TYPES.DELEGATION_REVOKE, BALANCE_TRANSFER: TX_TYPES.BALANCE_TRANSFER, RATING_SET: TX_TYPES.RATING_SET,
  // rule version 10 (P61): details (profile statements) and merges
  PROFILE_STATEMENT_SET: TX_TYPES.PROFILE_STATEMENT_SET, PROFILE_STATEMENT_REMOVE: TX_TYPES.PROFILE_STATEMENT_REMOVE,
  IDENTITY_MERGE: TX_TYPES.IDENTITY_MERGE, IDENTITY_MERGE_STEP: TX_TYPES.IDENTITY_MERGE_STEP,
  // the identity extras (idextras.js)
  ...EXTRAS_OPS,
  // proxy TDH (the pTDH row, ptdh.js): a proxy's body names two struct types
  // of its own (`types`), checked as the body is
  ...PTDH_OPS,
};
// How long a draft stays valid: an hour, as Send's; a join 23 hours, so
// the new wallet can sign later the same day. The chain refuses a window
// longer than a day (row 6's maxValidityMs); the node's draft starts a
// minute or more before its time (earlier while its head block is behind
// its clock), never more than a day before its end.
export const VALID_MS = 3_600_000;
export const JOIN_VALID_MS = 23 * 3_600_000;

const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => list[i] && list[i].name === n && list[i].type === t);
const strayFields = (obj, want) => !!obj && typeof obj === "object" && Object.keys(obj).some((k) => !want.some(([n]) => n === k));
// A value as it compares: integers as decimal, strings as written, the
// rest (addresses, bytes) in lower case; a list item by item, and a struct
// of the operation's own types (`types`) field by field, with no field its
// type doesn't name. Null for anything that isn't of its type.
function canon(type, v, types = {}) {
  if (v === null || v === undefined) return null;
  // a list (the AI row's keys, proofs and contacts): each item as its type compares
  if (type.endsWith("[]")) {
    if (!Array.isArray(v)) return null;
    const items = v.map((x) => canon(type.slice(0, -2), x, types));
    return items.includes(null) ? null : JSON.stringify(items);
  }
  if (types[type]) {
    if (typeof v !== "object" || Array.isArray(v) || strayFields(v, types[type])) return null;
    const fields = types[type].map(([n, t]) => canon(t, v[n], types));
    return fields.includes(null) ? null : JSON.stringify(fields);
  }
  // decimal digits only (a minus sign for intN): never "0x", never empty,
  // which BigInt would read as a number
  if (/^u?int\d+$/.test(type)) {
    const t = typeof v === "number" && Number.isSafeInteger(v) ? String(v) : typeof v === "string" ? v : null;
    if (t === null || !(type.startsWith("u") ? /^\d+$/ : /^-?\d+$/).test(t)) return null;
    return BigInt(t).toString();
  }
  if (type === "string") return String(v);
  return lc(v);
}

// The draft the node sent, checked against what the holder asked for,
// before any wallet sees it (as chain.js checkTransferDraft does for a
// transfer). `o`: { op, body (the request's body, as compared), principal
// (0x and 64 hex digits, or null for none), signer (the connected
// wallet), networkId, txId, maxFee (the draft's fee figure, what the page
// shows), now (ms), validMs, mainnet, spec (the operation's primary type
// and body fields, for an operation OPS doesn't list: providers.js's and
// models.js's, with `structs`, the structs its body names, each checked as
// its own type) }.
// Returns the problems, in words that finish "…, so it never reached your
// wallet: <problem>."; empty means it is exactly that change, signed by
// that wallet, and nothing else.
export function checkIdentityDraft(typed, o) {
  const spec = o.spec || OPS[o.op];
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
  if (!sameFields(t.EIP712Domain, DOMAIN_TYPE)) p.push("its EIP712Domain type isn't the chain's");
  if (!sameFields(t[spec.primary], [["header", "TxHeader"], ["body", bodyName]])) p.push(tr`its ${spec.primary} type isn't the chain's`);
  if (!sameFields(t.TxHeader, TX_HEADER)) p.push("its TxHeader type isn't the chain's");
  if (!sameFields(t[bodyName], spec.body)) p.push(tr`its ${bodyName} type isn't the chain's`);
  const own = { ...(spec.types || {}), ...(spec.structs || {}) };
  for (const [name, fields] of Object.entries(own)) if (!sameFields(t[name], fields)) p.push(tr`its ${name} type isn't the chain's`);
  const extra = Object.keys(t).filter((k) => !["EIP712Domain", spec.primary, "TxHeader", bodyName, ...Object.keys(own)].includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {}, hd = m.header || {}, b = m.body || {};
  if (strayFields(m, [["header"], ["body"]]) || strayFields(hd, TX_HEADER) || strayFields(b, spec.body)) p.push("it carries fields its types don't name");
  for (const [n, ty] of spec.body) {
    const got = canon(ty, b[n], own), want = canon(ty, (o.body || {})[n], own);
    if (got === null || got !== want) { p.push(tr`its ${n} isn't the one you chose`); break; }
  }
  if (!same(hd.principal, o.principal || ZERO32)) p.push(o.principal ? "it is for another identity" : "it is for an identity, not this wallet");
  if (Number(hd.keyType) !== 1 || !isAddress(o.signer) || !same(hd.keyId, addressWord(o.signer))) p.push("its signer isn't the connected wallet");
  if (!same(hd.authRef, ZERO32)) p.push("it names a grant");
  if (Number(hd.feeMode) !== 3 || !same(hd.sponsorRef, ZERO32)) p.push("its fee is paid by someone else");
  if (big(hd.ethRefNumber) !== 0n || !same(hd.ethRefHash, ZERO32)) p.push("it reads Ethereum");
  if (big(hd.tipPerRU) !== 0n) p.push("it adds a tip");
  if (o.maxFee != null && (big(hd.maxFee) === null || big(hd.maxFee) !== big(o.maxFee))) p.push("its fee limit isn't the one shown");
  // a number asked for (the step after the managers' revokes): the
  // header's, in the line asked for, in rules.js's words
  if (o.nonce != null && Number(hd.nonceLane) !== Number(o.nonceLane || 0)) p.push("it would wait in another line than the one asked");
  if (o.nonce != null && big(hd.nonce) !== big(o.nonce)) p.push("its number isn't the one asked for");
  if (big(hd.nonce) === null) p.push("its number isn't a whole number");
  // It ends validMs after the node's time, and starts a minute or more
  // before that time (hours earlier while the node's head is behind), so
  // a draft made more than ten minutes ago is told by its end.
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

// A wallet's signature as the chain takes it: 65 bytes, r, s and v, with v
// 27 or 28 and s in the lower half of the curve's order (a hardware wallet
// may give v 0 or 1). Null for anything else. CURVE_N is secp256k1's group
// order n (SEC 2, 2.4.1): a high s becomes n - s, with v flipped, the twin
// that recovers the same wallet.
const CURVE_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export function normalizeSig(sig) {
  const x = String(sig || "").replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{130}$/.test(x)) return null;
  let sv = BigInt("0x" + x.slice(64, 128));
  let v = parseInt(x.slice(128, 130), 16);
  if (v < 27) v += 27;
  if (v !== 27 && v !== 28) return null;
  if (sv > CURVE_N >> 1n) { sv = CURVE_N - sv; v = v === 27 ? 28 : 27; }
  return ("0x" + x.slice(0, 64) + sv.toString(16).padStart(64, "0") + v.toString(16)).toLowerCase();
}

// ---------------------------------------------------------------- the bodies
// A token ID as the chain's bytes32: NFTDelegation's uint256, big-endian.
export function tokenWord(id) {
  const n = big(String(id).trim());
  if (n === null || n < 0n || n >= 1n << 256n || !/^\d{1,78}$/.test(String(id).trim())) return null;
  return "0x" + n.toString(16).padStart(64, "0");
}
// Unix seconds at 00:00 UTC of a yyyy-mm-dd date, or null.
export function expiryOf(date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(date))) return null;
  const ms = Date.parse(`${date}T00:00:00Z`);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}
// DELEGATION_SET's body from the form: { collection, delegate, useCase,
// token (null for every token, else its decimal ID), expiry (Unix
// seconds) }. Every delegation ends on a date: the chain refuses one
// with no end or more than 366 days out (0x2123
// DELEGATION_TERM), so no body this page makes carries NEVER; without an
// expiry there is no body.
export function delegationBody(f) {
  const word = f.token == null ? ZERO32 : tokenWord(f.token);
  if (word === null || f.expiry == null || !/^\d{1,20}$/.test(String(f.expiry)) || BigInt(String(f.expiry)) >= BigInt(NEVER)) return null;
  return { collection: lc(f.collection), delegate: lc(f.delegate), useCase: Number(f.useCase), allTokens: f.token == null ? 1 : 0, tokenId: word, expiry: String(f.expiry) };
}
// DELEGATION_REVOKE's body from a record as the node lists it.
export function revokeBody(r) {
  return {
    scope: r.scope === "identity" ? 1 : 2,
    holder: r.scope === "identity" ? lc(r.holder) : addressWord(r.holder),
    collection: lc(r.collection), delegate: lc(r.delegate), useCase: Number(r.useCase),
    allTokens: r.allTokens === true || r.allTokens === 1 ? 1 : 0, tokenId: lc(r.tokenId),
  };
}
export const createBody = (handle) => ({ legacyId: LEGACY_NONE, handle: handle || "", profileDocCid: "0x" });
export const transferBody = (assetId, amountUnits, principal) => ({ assetId: lc(assetId), amount: amountUnits.toString(), recipientKind: 1, recipient: lc(principal), memo: ZERO32 });

// ---------------------------------------------------------------- REP and NIC (RATING_SET)
// Rule version 6's limits, its entry's values: maxVoteAbs (0x0609), the
// largest size of one rating, and maxRatingsPerRater (0x0608); and check
// 5's ceiling on what a rater gives in all, 2^59 (chain-exec rating.rs).
// No route gives them yet (GET ops carries the rule version, the currency,
// rejoinWaitMs and maxValidityMs): read them from it once it does.
export const MAX_VOTE_ABS = 9_007_199_254_740_991n;
export const MAX_RATINGS = 4096;
const SPENT_MAX = 1n << 59n;
const utf8 = (s) => [...new TextEncoder().encode(String(s))];
const hexToBytes = (x) => (String(x).replace(/^0x/, "").match(/../g) || []).map((b) => parseInt(b, 16));
// A REP category's ID, chain-tx ids::category_id: H("6529.RepCategory.v1",
// keccak256(the name with A to Z lowered)), so "Art" and "art" are one.
export function categoryId(name) {
  const key = String(name).replace(/[A-Z]/g, (c) => c.toLowerCase());
  return "0x" + keccak256([...hexToBytes(keccak256(utf8("6529.RepCategory.v1"))), ...hexToBytes(keccak256(utf8(key)))]);
}
// A REP category's name, P40 5.3 as widened on 22 Nov (chain-tx text.rs):
// 1 to 100 of ASCII letters, digits, space and & ' . - _ , ! ? ( ),
// starting with a letter or digit, not ending with a space.
export const isCategoryName = (s) => typeof s === "string" && /^[A-Za-z0-9][A-Za-z0-9 &'.\-_,!?()]{0,99}$/.test(s) && !s.endsWith(" ");
export const CATEGORY_RULE = "Letters, digits, spaces and & ' . - _ , ! ? ( ), up to 100. Start with a letter or digit.";
// The rating the holder types: a whole number, below 0 with a minus sign,
// thousands commas allowed. { value } (a BigInt) or { problem }.
export function parseRating(text) {
  const t = String(text == null ? "" : text).trim().replace(/^[−–]/, "-");
  if (!t) return { problem: tr("Enter a number.") };
  if (!/^[+-]?(\d+|\d{1,3}(,\d{3})+)$/.test(t)) return { problem: tr("A whole number. Put a minus sign in front to give less than 0.") };
  const v = BigInt(t.replace(/,/g, ""));
  if (v > MAX_VOTE_ABS || -v > MAX_VOTE_ABS) return { problem: tr`At most ${whole(MAX_VOTE_ABS)}, above or below 0.` };
  return { value: v };
}
// Whom the holder names: a handle (an @ in front is fine), a wallet, or an
// identity's ID (0x and 64 hex digits). { kind, key (lowercase), raw } or
// { problem }; null for nothing typed.
export function targetOf(text, tests = true) {
  const raw = String(text == null ? "" : text).trim();
  if (!raw) return null;
  if (/^0x[0-9a-fA-F]{64}$/.test(raw)) return { kind: "id", key: raw.toLowerCase(), raw };
  if (/^0x[0-9a-fA-F]{40}$/.test(raw)) return checksumOk(raw) ? { kind: "wallet", key: raw.toLowerCase(), raw } : { problem: CASE_WRONG };
  const hd = lookupHandle(raw, tests);
  if (hd) return { kind: "handle", key: hd, raw };
  if (tests && /^@?t-/i.test(raw)) return { problem: testHandleFormat() };
  if (/^0x/i.test(raw)) return { problem: tr("An address is 0x and 40 characters, digits and a to f.") };
  return { problem: tr("A handle is 3 to 15 letters, digits or underscores.") };
}
// What a rater gives in a matter, from its ratings as the node lists them:
// { spent (the sum of their sizes, RaterBudget's spent), count, rows }.
export function bookOf(rows) {
  let spent = 0n;
  for (const r of rows) { const v = big(r.value); if (v !== null) spent += v < 0n ? -v : v; }
  return { spent, count: rows.length, rows };
}
// The rater's rating of `target` in category `cat`: { value, updatedHeight } or null.
export function oldRating(book, target, cat) {
  const r = (book.rows || []).find((x) => Number(x.targetKind || 1) === 1 && same(x.target, target) && same(x.category && x.category.id, cat));
  return r ? { value: String(r.value), updatedHeight: String(r.updatedHeight) } : null;
}
// The largest size the new rating can have, by check 5: with the others'
// sizes `spent - |old|`, it passes at or under min(cap, 2^59) less them,
// and always at or under |old| (a rating that falls or repeats). `cap`
// null (the TDH not known) leaves only |old|.
export function ratingMost(spent, oldValue, cap) {
  const ab = (x) => (x < 0n ? -x : x);
  const others = spent - ab(oldValue);
  let most = ab(oldValue);
  if (cap !== null) { const room = (cap < SPENT_MAX ? cap : SPENT_MAX) - others; if (room > most) most = room; }
  return most > MAX_VOTE_ABS ? MAX_VOTE_ABS : most;
}
// A rating as the page writes it: thousands, a minus sign below 0.
const signedWords = (v) => whole(String(v));
// The rating's sentence: what the holder gives whom, and what it replaces.
export function ratingSentence(o) {
  const { name, nic, cat, value, old } = o;
  const word = nic ? "NIC" : "REP";
  const forCat = nic ? "" : ` for ${cat}`;
  if (value === 0n) return tr`You take back the ${word} you gave ${name}${forCat}.`;
  return `You give ${name} ${signedWords(value)} ${word}${forCat}${old !== null && old !== 0n ? `, in place of ${signedWords(old)}` : ""}.`;
}

// ---------------------------------------------------------------- refusals in words
// A payment past what its wallet's limit lets it send now (0x042F, rule
// version 17), in wallet-api.js's words: Sign a request and the Wallet
// page say the same.
export { OVER_WINDOW_WORDS };
const WORDS = {
  IMPORT_RUNNING: "Identities open when the import finishes, so nothing was changed.",
  ADDRESS_BOUND: "That wallet already belongs to an identity.",
  REJOIN_WAIT: "That wallet left an identity too recently to join another one yet.",
  // the chain refused a join or a merge for its maxWalletsPerIdentity: no
  // number, as the refusal names none
  IDENTITY_FULL: "That's more wallets than an identity can hold.",
  LAST_WALLET: "An identity keeps at least one wallet.",
  NOT_IN_IDENTITY: "That wallet isn't part of this identity.",
  // the chain gives it for a removal no wallet signed, and with no rules
  // before the control rule for a wallet naming another (chain-exec
  // handlers/membership.rs:157-173); this page sends neither
  REMOVE_NOT_SELF: "Only a wallet can sign this removal.",
  HANDLE_TAKEN: "Another identity has that handle.",
  HANDLE_RESERVED: "That handle is reserved.",
  // a delegation ends after today and within 366 days, a manager's by its own end (0x2123)
  DELEGATION_TERM: TERM_REFUSED,
  // rule version 8 (codes 0x2130 to 0x2132)
  HANDLE_TOO_SHORT: "Short handles open later.",
  HANDLE_CLAIM_WAIT: "One handle change per 30 days.",
  HANDLE_TDH_LOW: "You need 1,000 eligible TDH for a handle. A newly linked wallet counts after 30 daily TDH updates.",
  BAD_SIGNATURE: "A signature doesn't match its wallet.",
  NONCANONICAL_SIGNATURE: "A wallet gave a signature the chain can't use.",
  KEY_NOT_BOUND: "The signing wallet isn't part of this identity.",
  DELEGATION_ABSENT: "That delegation is already gone.",
  NOT_DELEGATOR: "That delegation belongs to a wallet outside this identity.",
  NONCE: "Another change from this identity went first. Try again.",
  EXPIRED: "It expired before it reached a block.",
  NOT_YET_VALID: "The chain is behind this computer's clock, so it can't take this yet. Try again once it has caught up.",
  FEE_UNCOVERED: "The balance can't pay the fee.",
  FEE_ALLOWANCE_SPENT: "This identity has signing rules, so its session keys and the changes one wallet makes alone can spend only a set amount in fees each day, and today's is spent. Try again tomorrow, or sign with enough of your wallets for your spending rule.",
  INSUFFICIENT_BALANCE: "The balance is too low.",
  OVER_WINDOW: OVER_WINDOW_WORDS,
  PRINCIPAL_INACTIVE: "This identity isn't active.",
  WALLET_ONLY_OP: "Only a wallet can sign this change.",
  PRE_IDENTITY_OP: "This change is signed by a wallet on its own, not for an identity.",
  STALE_VERSION: "Something changed meanwhile. Reload and try again.",
  NO_CHANGE: "Nothing would change.",
  LIMIT: "That goes over a limit of the chain.",
  SELF_RATING: "An identity can't rate itself.",
  OVER_RATING_BUDGET: "That's more than your TDH lets you give in all.",
  CATEGORY_NOT_FOUND: "That category doesn't exist yet.",
  RATING_LIMIT: "You have 4,096 ratings of that kind, the most the chain allows. Take one back first.",
  REDUCTION_UNDER_WAY: "Your ratings are being adjusted, after a TDH drop or a merge. Try again in a few minutes.",
  TARGET_INACTIVE: "That identity can't be rated now.",
  MERGED: "That identity joined another, so what you give it can only go down.",
  // rule version 10: details and merges
  NOT_FOUND: "It isn't there any more. Reload and try again.",
  NOT_AUTHORIZED_FOR_OBJECT: "Only a wallet can change that one.",
  PRINCIPAL_RECONCILING: "One of these identities is already being merged.",
  MERGE_RUNNING: "One of these identities is already in a merge. Wait until it finishes.",
  MERGE_OVER_CAP: "One of these identities gives more REP or NIC than its TDH covers. It has to give less first.",
  MERGE_NOT_ALL_SIGNED: "Every wallet of both identities has to sign.",
  MERGE_TDH_LENT: "The identity that stays has granted some of its TDH as proxy TDH, and that TDH is in use. End that proxy TDH, or wait for it to end, before merging.",
  // the identity extras (P61 "Identity extras")
  ...EXTRAS_WORDS,
  // proxy TDH (P65 10's codes)
  ...PTDH_WORDS,
};
// A change too large for one transaction, as the draft refuses it.
export const TOO_LARGE_WORDS = "This change is too large for one transaction, so nothing was changed. Split it into smaller ones, such as fewer people at once.";
// The node's refusal as the page says it: its code's words, else its own.
export function refusalWords(e, ctx = {}) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  if (err && err.code === "not_admitted") return tr("The chain's rules don't run this change yet, so nothing was changed.");
  const msg = err ? String(err.message || "") : "";
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(msg);
  // a merge's wallet whose own rules its key alone doesn't meet (0x2212):
  // that wallet, from the refused entry of the list as sent (ctx.rows)
  if (m && m[1] === "POLICY_ON_MEMBER" && ctx.op === "IDENTITY_MERGE") { const r = refusedRow(msg, ctx.rows); return mergeRuleWords(r && r.signer); }
  // 0x0217 by the field its detail names, in the Wallet page's words
  if (m && m[1] === "OVER_DAILY_LIMIT") return tr`${dailyLimitWords(msg)} Nothing was changed.`;
  if (m && m[1] === "HANDLE_CLAIM_WAIT" && ctx.ruleVersion !== undefined) return resultWords(m[1], null, ctx.ruleVersion);
  if (m && m[1] === "HANDLE_LEVEL_LOW") return levelWords(6);
  if (m && WORDS[m[1]]) return WORDS[m[1]];
  if (e && e.status === 404) return tr("This validator doesn't read identities, so nothing was changed.");
  if (e && (e.status === 503 || e.status === 504)) return tr("This validator didn't answer in time. Nothing was changed. Try again in a minute.");
  if (m) return tr`The chain refused it (${m[1].toLowerCase().replace(/_/g, " ")}). Nothing was changed.`;
  // the node's draft of one whose work passes what a transaction may reserve
  if (/can't be drafted\.?$/.test(msg)) return TOO_LARGE_WORDS;
  return tr("This validator couldn't prepare the change. Nothing was changed. Try again in a moment.");
}
// A failed result's words (GET tx's result.name), naming the wallet when
// the change was about one.
export function resultWords(name, wallet, ruleVersion) {
  if (name === "HANDLE_CLAIM_WAIT") {
    // A failed transaction can be read after a rule change. Its status
    // carries no execution version. Only the claim form's current state
    // can say when this identity may change its name again.
    if (ruleVersion == null) return tr`This identity can't claim a handle now. ${LATER_HANDLE}`;
    return ruleVersion >= 21 ? handleWait(7) : WORDS[name];
  }
  if (name === "HANDLE_LEVEL_LOW") return levelWords(6);
  // A failed result never carries 0x0217: both its sources are step 9's,
  // and step 9's refusals are inadmissible (chain-exec tx.rs), so none ends
  // in a block. Should a name ever say it, the payment's words.
  if (name === "OVER_DAILY_LIMIT") return overLimitWords();
  const w = WORDS[name];
  if (w && wallet && /^That wallet /.test(w)) return w.replace(/^That wallet /, `${short(wallet)} `);
  return w || (name ? tr`The chain refused it (${String(name).toLowerCase().replace(/_/g, " ")}).` : tr("The chain refused it."));
}

// ---------------------------------------------------------------- what the page reads
// The chain view says the identity routes run (GET ops lists IDENTITY_JOIN),
// and whether the import has completed (GET membership).
export const identitiesOpen = (ops) => opListed(ops, "IDENTITY_JOIN");
// Rule version 10 (Fri 4 Dec): details and merges.
export const detailsOpen = (ops) => opListed(ops, "PROFILE_STATEMENT_SET");
export const mergesOpen = (ops) => opListed(ops, "IDENTITY_MERGE");
export const importDone = (mb) => !!(mb && mb.import && mb.import.completed);
export function importShare(mb) {
  const im = mb && mb.import;
  if (!im || !(Number(im.count) > 0)) return null;
  return Math.max(0, Math.min(1, Number(im.next) / Number(im.count)));
}

// Every read of the screen, as app.js refresh asks them: `get(name, path,
// ms, apply, onErr)`. The identity's own reads follow at once when it is
// first known (followUps), then on their own clocks.
export function identityReads(S, get) {
  const I = S.idv || (S.idv = { tx: {} });
  const gone = (k) => (e) => { if (e && e.status === 404) I[k] = null; };
  get("id:ops", `${ID_API}/ops`, 60000, (v) => { I.ops = v.data; }, gone("ops"));
  get("id:membership", `${ID_API}/membership${HEAD}`, importDone(I.membership) ? 60000 : 5000, (v) => { I.membership = v.data; }, gone("membership"));
  const mineUrl = (wl) => `${ID_API}/identities/by-wallet/${wl}${HEAD}`;
  const mine = (wl) => (v) => {
    const first = !I.mine || I.mine.principalId !== v.data.principalId;
    I.mineLevelFailed = !!v.read?.stale;
    I.mine = v.data; I.mineFor = lc(wl);
    return first ? followUps(S) : null;
  };
  const none = (wl) => (e) => { I.mineLevelFailed = true; if (e && e.status === 404) { I.mine = null; I.mineFor = lc(wl); } };
  const w = myWallet(S);
  if (w) get("id:mine", mineUrl(w), 10000, mine(w), none(w));
  // The first look: this validator's wallet (GET chain/me, as Account
  // reads it), then its identity in the same refresh.
  else get("id:boot", "/api/v1/chain/me", 60000, (v) => {
    if (S.chainMe === undefined) S.chainMe = v;
    const wl = myWallet(S);
    return wl ? getJson(mineUrl(wl)).then(mine(wl), none(wl)) : null;
  }, () => {});
  const id = I.mine;
  if (id && id.principalId) {
    const p = id.principalId;
    get("id:totals", `${ID_API}/ratings/totals/${p}${HEAD}`, 30000, (v) => { I.totals = v.data; }, gone("totals"));
    // a read the node didn't answer is "?" until one does (idextras.js freedManagers)
    get("id:deleg", `${ID_API}/delegations/by-holder/${p}${HEAD}`, 15000, (v) => { I.deleg = v.data; }, (e) => { if (e && e.status === 404) I.deleg = null; else if (I.deleg === undefined) I.deleg = "?"; });
    for (const wl of id.wallets || []) get(`id:wdeleg:${wl}`, `${ID_API}/delegations/by-holder/${wl}${HEAD}`, 30000, (v) => { (I.wdeleg || (I.wdeleg = {}))[lc(wl)] = v.data; }, (e) => { const W = I.wdeleg || (I.wdeleg = {}); if (e && e.status === 404) W[lc(wl)] = []; else if (W[lc(wl)] === undefined) W[lc(wl)] = "?"; });
    // the identity's own balance; none on the chain (404) is 0
    get("id:balance", `/api/v1/chain/account/${p}`, 15000, (v) => { I.balance = v; }, (e) => { if (e && e.status === 404) I.balance = { available: "0" }; });
    // rule version 10: its details, and the words of each new one from
    // this computer's document store, checked on the page against the chain
    if (detailsOpen(I.ops)) get("id:stmts", `${ID_API}/identities/${p}/statements${HEAD}`, 15000, (v) => { I.stmts = v.data; return wordsOf(I); }, gone("stmts"));
    // the identity extras: what names this identity's wallets, and a handle it can take back
    extrasReads(S, get, ID_API);
    // the proxy TDH it gave and the proxy TDH it holds, while the chain runs proxy TDH
    ptdhReads(S, get, ID_API, getJson);
  }
  // each change sent from this browser and not yet in a block: its status,
  // so the number it holds is known used or free (pending.js), more often
  // here than the app-wide read of the same key (pending.js nonceReads)
  // a 404 is kept with its time: two minutes after the send it means gone
  for (const [id] of pendingSent(S, nodeNow(S))) get(`nonce:${lc(id)}`, `${ID_API}/tx/${lc(id)}`, 5000, (v) => { noteTx(S, id, v.data, nodeNow(S)); }, (e) => { if (e && e.status === 404) noteTx(S, id, null, nodeNow(S)); });
  const tx = /^\/identity\/tx\/(0x[0-9a-fA-F]{64})$/.exec(S.path);
  if (tx) get(`id:tx:${tx[1]}`, `${ID_API}/tx/${tx[1]}`, 3000, (v) => { (I.tx || (I.tx = {}))[lc(tx[1])] = v.data; }, (e) => { if (e && e.status === 404) (I.tx || (I.tx = {}))[lc(tx[1])] = null; });
}
// The words of each detail the page hasn't read yet, as soon as the chain's
// list of them arrives: GET docs/{contentHash}, null when this computer
// doesn't keep them (404).
function wordsOf(I) {
  const rows = I.stmts && Array.isArray(I.stmts.statements) ? I.stmts.statements : [];
  const docs = I.docs || (I.docs = {});
  return Promise.all(rows.map((r) => lc(r.contentHash)).filter((k) => /^0x[0-9a-f]{64}$/.test(k) && docs[k] === undefined)
    .map((k) => getOwn(`${ID_API}/docs/${k}`).then((v) => { docs[k] = v.data || null; }, (e) => { if (e && e.status === 404) docs[k] = null; })));
}

// The identity's own reads, the first time it is known.
function followUps(S) {
  const I = S.idv, p = I.mine.principalId;
  const one = (path, apply) => getJson(path).then(apply, () => {});
  return Promise.all([
    one(`${ID_API}/ratings/totals/${p}${HEAD}`, (v) => { I.totals = v.data; }),
    one(`${ID_API}/delegations/by-holder/${p}${HEAD}`, (v) => { I.deleg = v.data; }),
    getJson(`/api/v1/chain/account/${p}`).then((v) => { I.balance = v; }, (e) => { if (e && e.status === 404) I.balance = { available: "0" }; }),
    ...(I.mine.wallets || []).map((wl) => one(`${ID_API}/delegations/by-holder/${wl}${HEAD}`, (v) => { (I.wdeleg || (I.wdeleg = {}))[lc(wl)] = v.data; })),
  ]);
}

// Which screen the reads add up to. Returns a word for each state, so the
// tests can hold each one.
export function screenOf(S) {
  const c = S.chain, I = S.idv || {};
  if (c === undefined) return "loading";
  if (c === null) return "no-chain";
  if (c.state === "off" || c.state === "stopped") return "chain-off";
  if (c.state === "before_start") return "chain-soon";
  if (c.state === "catching_up") return "catching-up";
  if (I.ops === undefined) return "loading";
  if (I.ops === null) return "no-routes";
  if (!identitiesOpen(I.ops)) return "not-open";
  if (I.membership === undefined) return "loading";
  if (!importDone(I.membership)) return "importing";
  const w = myWallet(S);
  if (!w) return S.awards === undefined || S.chainMe === undefined ? "loading" : "no-wallet";
  if (I.mine === undefined || (I.mineFor && I.mineFor !== lc(w))) return "loading";
  if (I.mine === null) return "no-identity";
  return "identity";
}

// The delegations shown: the identity's own, then each wallet's, newest
// set first; expired ones last.
export function delegationRows(I) {
  const own = Array.isArray(I.deleg) ? I.deleg : [];
  const wallets = Object.values(I.wdeleg || {}).flatMap((x) => (Array.isArray(x) ? x : []));
  const seen = new Set();
  const out = [];
  for (const r of [...own, ...wallets]) {
    const k = [r.scope, lc(r.holder), lc(r.collection), lc(r.delegate), r.useCase, r.allTokens, lc(r.tokenId)].join("|");
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(r);
  }
  return out.sort((a, b) => (a.expired === b.expired ? (Number(b.setHeight) || 0) - (Number(a.setHeight) || 0) : a.expired ? 1 : -1));
}
// A day as the app writes one: weekday, day and month, with the year only
// when it isn't this year's. Date.now(), so a test's fixed clock counts here
// too (new Date() would pass it by).
export const dayWords = (ms) => { const d = Math.floor(Number(ms) / 86400000); return dayDate(d, new Date(Number(ms)).getUTCFullYear() !== new Date(Date.now()).getUTCFullYear()); };
// A record's expiry in words. The chain's no end is exactly expiry 0
// (chain-exec delegations NO_EXPIRY: a Safe's delegation read "Thu 1 Jan
// 1970" beside others' "No end"), as is NEVER. Any other value is a real
// date in seconds, even one before 2020: an imported NFTDelegation record
// carries an Ethereum-era expiry ("Ended Fri 14 Jul 2017").
export function hasNoExpiry(r) {
  const e = big(r.expiry);
  // an expiry of 0 never expires (chain-exec Delegation::expired_at), as
  // an imported record may carry
  return e === null || e === 0n || e >= BigInt(NEVER);
}
export function expiryWords(r) {
  if (hasNoExpiry(r)) return tr("No end");
  const e = big(r.expiry);
  const d = dayDate(Math.floor(Number(e) / 86400), true);
  return r.expired ? tr`Ended ${d}` : d;
}

// REP by category, highest first, and the totals: { rep: [{ name, total,
// raters }], all: { total, raters }, nic: { total, raters } }.
// A category's raters and NIC's are people. All's `raters` is the chain's
// count of REP ratings: each rating adds one to its category and one to
// All (chain-exec ratings/lists.rs add_totals), so a rater who rates in
// three categories adds three. Screens say it as ratings, or count the
// people themselves (idstanding.js).
export const allRatingsNote = (n) => tr`All categories has ${whole(n)} ${Number(n) === 1 ? "rating" : "ratings"}. A rater who rates in several categories gives one in each.`;
export function ratingTables(totals, id) {
  const rows = Array.isArray(totals) ? totals : [];
  const rep = rows.filter((r) => r.matter === "rep" && r.category && r.category.name !== "ALL")
    .map((r) => ({ name: r.category.name || "Unnamed", total: String(r.total), raters: Number(r.raters) || 0 }))
    .sort((a, b) => { const x = big(b.total) - big(a.total); return x > 0n ? 1 : x < 0n ? -1 : a.name.localeCompare(b.name); });
  const allRow = rows.find((r) => r.matter === "rep" && r.category && r.category.name === "ALL");
  const nicRow = rows.find((r) => r.matter === "nic");
  return {
    rep,
    // the identity's own REP (RatingTotal ALL), with its count of ratings
    all: id && id.rep ? { total: String(id.rep.total), raters: Number(id.rep.raters) || 0 } : allRow ? { total: String(allRow.total), raters: Number(allRow.raters) || 0 } : { total: "0", raters: 0 },
    nic: nicRow ? { total: String(nicRow.total), raters: Number(nicRow.raters) || 0 } : id && id.nic ? { total: String(id.nic.total), raters: Number(id.nic.raters) || 0 } : { total: "0", raters: 0 },
  };
}

// The primary wallet after `gone` is removed, when it changes (null when
// it doesn't). IDENTITY_REMOVE moves the anchor to the remaining wallet
// with the lowest address when the anchor goes (INTERFACES 3.4); the
// primary is the delegate of the newest live identity-scope Primary
// Address (997) record whose delegate is still bound, else the anchor
// (13.3). `deleg`: the identity's own records.
export function nextPrimary(id, gone, deleg = []) {
  const rest = (id.wallets || []).filter((w) => !same(w, gone)).map(lc);
  if (!rest.length) return null;
  const anchor = same(id.anchor, gone) || !rest.includes(lc(id.anchor)) ? [...rest].sort()[0] : lc(id.anchor);
  const named = (deleg || []).filter((r) => r && r.scope === "identity" && Number(r.useCase) === 997 && !r.expired && rest.includes(lc(r.delegate)))
    .sort((a, b) => (Number(b.setHeight) || 0) - (Number(a.setHeight) || 0));
  // a primary named by delegation, with that delegation not in the list read: it stays
  if (!named.length && id.primarySource === "delegation" && !same(id.primary, gone) && !(deleg || []).length) return null;
  const after = named.length ? lc(named[0].delegate) : anchor;
  return same(after, id.primary) ? null : after;
}

// A wallet takes only itself out of an identity (the chain refuses any
// other, 0x2112 REMOVE_NOT_SELF), so the page offers one way out: on the
// row of the wallet that signs here, the one connected for a change when
// it is in this identity, else this validator's. Null when neither is.
export function leaver(S, id) {
  const F = flow(S);
  if (F.account && inIdentity(id, F.account)) return lc(F.account);
  const me = myWallet(S);
  return me && inIdentity(id, me) ? lc(me) : null;
}
export const LEAVE = "Leave this identity";
export const LATER = "Removing another wallet comes in a later update.";
// Under signing rules (rule version 9, rules.js), adding a wallet and
// removing another are the rules' to approve: their own screens.
const addHref = (S) => (rulesInForce(S) ? "/identity/rules/add" : "/identity/wallets/add");
const underRulesLine = () => h("p.cap.m0", tr("Your signing rules decide who removes another wallet. "), h("a", { href: "/identity/rules/remove", "data-nav": "" }, tr("Remove a wallet")));
const LAST = "An identity keeps at least one wallet, so this one can't leave.";

// ---------------------------------------------------------------- the join's first signature, held
// { txId, principal, signer, joining, unsigned, typedData, sig, until (ms) }
export function holdJoin(S, rec) {
  const F = flow(S);
  F.hold = rec;
  try { window.sessionStorage.setItem(HOLD_KEY, JSON.stringify(rec)); } catch (_) { /* storage off: this tab's memory only */ }
}
export function heldJoin(S, principal, now) {
  const F = flow(S);
  let rec = F.hold;
  if (!rec) { try { rec = JSON.parse(window.sessionStorage.getItem(HOLD_KEY) || "null"); } catch (_) { rec = null; } }
  if (!rec || typeof rec !== "object" || !rec.sig || !rec.typedData || !(Number(rec.until) > now) || (principal && !same(rec.principal, principal))) return null;
  F.hold = rec;
  return rec;
}
export function dropJoin(S) {
  flow(S).hold = null;
  try { window.sessionStorage.removeItem(HOLD_KEY); } catch (_) { /* storage off */ }
}

// The changes sent from this tab, so a change's own page can say what it
// was after a reload.
function remember(S, txId, rec) {
  (S.idSent || (S.idSent = {}))[lc(txId)] = rec;
  try {
    const all = JSON.parse(window.sessionStorage.getItem(SENT_KEY) || "{}") || {};
    all[lc(txId)] = rec;
    window.sessionStorage.setItem(SENT_KEY, JSON.stringify(all));
  } catch (_) { /* storage off */ }
}
// A change another page sent (Send from another wallet of the identity):
// kept the same way, so its page here says what it was.
export const rememberChange = (S, txId, rec) => remember(S, txId, rec);
function recalled(S, txId) {
  const mem = (S.idSent || {})[lc(txId)];
  if (mem) return mem;
  try { return (JSON.parse(window.sessionStorage.getItem(SENT_KEY) || "{}") || {})[lc(txId)] || null; } catch (_) { return null; }
}

// ---------------------------------------------------------------- the flow
const flow = (S) => S.idf || (S.idf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {} });
export function resetIdentityFlow(S) { const F = S.idf; if (F) Object.assign(F, { phase: "idle", msg: null, target: null, form: {} }); }

// Whether a change has its own screen at `p` (KINDS, below): Transactions
// (transactions.js) links only the screens this release has.
export const hasScreen = (p) => Object.prototype.hasOwnProperty.call(KINDS, p);

// Rule version 10's changes in Transactions' Identity group (txfamilies.js
// txEntries): details and merges, each only where this page has its screen
// (`o.has`), with an identity; the page lists each while the chain runs
// the operation it names. Removing a detail and finishing a merge need a
// choice made on Identity, so they open Identity, where it is made.
export function txEntries(S, o = {}) {
  if (o.identity === null || typeof o.has !== "function") return null;
  const e = (screen, glyph, name, line, op, route = screen) => (o.has(screen) ? { route, glyph, name, line, op } : null);
  return { key: "identity", label: tr("Identity"), entries: [
    e(DETAIL_PATH, "plus", tr("Add or change a detail"), tr("A link, an account or a few words on your identity. A wallet in the identity signs."), "PROFILE_STATEMENT_SET"),
    e(DETAIL_REMOVE_PATH, "x", tr("Remove a detail"), tr("Takes a detail off your identity. A wallet in the identity signs. Choose the detail on Identity."), "PROFILE_STATEMENT_REMOVE", "/identity"),
    e(MERGE_PATH, "swap", tr("Merge two identities"), tr("One identity takes in another. Every wallet of both signs, and it can't be undone."), "IDENTITY_MERGE"),
    e(MERGE_STEP_PATH, "arrow", tr("Finish a merge"), tr("Runs more of a merge that has started. Any wallet signs it and pays the fee. On Identity while one runs."), "IDENTITY_MERGE_STEP", "/identity"),
  ].filter(Boolean) };
}

// ---------------------------------------------------------------- the page
export function identityPage(S, A) {
  const p = S.path;
  const I = S.idv || {};
  const F = S.idf || { form: {} };
  // the top bar names a change's page as its headline does
  // the top bar names the section on every page under it, as Send's do
  const crumb = "Identity";
  const top = { on: "identity", crumb };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.idpage", kids)), tab: "identity", title: tr("Identity") });
  const tx = /^\/identity\/tx\/(0x[0-9a-fA-F]{64})$/.exec(p);
  const sc = screenOf(S);
  const w = myWallet(S);
  if (sc === "loading") return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (sc === "no-chain") return wrap(answer(tr("Identities aren't here yet."), tr("This release of the validator doesn't run the 6529 chain.")));
  if (sc === "chain-off") return wrap(answer(tr("Your identity"), tr("The 6529 chain isn't running on this computer, so it can't show identities now.")));
  if (sc === "chain-soon") return wrap(answer(tr("Your identity"), tr("Identities show here once the 6529 chain starts.")));
  if (sc === "catching-up") return wrap(answer(tr("Your identity"), tr("This computer is catching up with the 6529 chain. Your identity shows once it has the latest blocks.")));
  if (sc === "no-routes") return wrap(answer(tr("Identities aren't here yet."), tr("This release of the validator doesn't read identities. They come with an update.")));
  if (sc === "not-open") return wrap(answer(tr("Identities aren't open yet."), tr("They open with a chain update."), w ? h("div.card.idhero.idlone", h("div.idfig", ringFigure({ wallets: [w], primary: null }, w, null, { hub: "Not open yet" }), treeFigure({ wallets: [w], primary: null }, w, null, { hub: "Not open yet" }))) : null));
  if (tx) return wrap(txView(S, A, tx[1]));
  if (sc === "importing") return wrap(importView(S, I.membership));
  // with the chain signature off (chainauth.js CHAIN_SIGNING), the daily
  // grant on Keys gives this validator its wallet
  if (sc === "no-wallet") {
    return wrap(chainSigning() ? answer(tr("Your identity"), tr("It shows here once this validator is authorized for the 6529 chain."), h("div.btns", btn(tr("Authorize for the chain"), { href: "/keys/chain" })))
      : answer(tr("Your identity"), tr("Authorize it for daily TDH on Keys, and it shows here."), h("div.btns", btn(tr("Open Keys"), { href: "/keys", icon: "key" }))));
  }
  if (sc === "no-identity") {
    // with no identity: create one, add this validator's wallet to one,
    // or fund the identity it joins
    if (p === "/identity/create" || p === "/identity/wallets/add" || (p === "/identity/fund" && F.fundFor)) return wrap(flowView(S, A, null, p));
    return wrap(noIdentity(S));
  }
  const id = I.mine;
  if ((p === "/identity/wallets/remove" || p === "/identity/delegations/revoke" || p === DETAIL_PATH || p === DETAIL_REMOVE_PATH || EXTRAS_PATHS.includes(p) || PTDH_PATHS.includes(p)) && S.idf && S.idf.target && !openedFromIdentity()) S.idf.target = null;
  if (KINDS[p]) return wrap(flowView(S, A, id, p));
  return wrap(mainView(S, A, id));
}

// Remove a wallet and Revoke a delegation act on the row chosen on Identity.
// Opened from anywhere else (Transactions, a link), the page has no choice,
// so an earlier one never comes back filled in. app.js go() names the page
// each entry was opened from (history.state.from).
const openedFromIdentity = () => {
  const hs = typeof history !== "undefined" ? history : null;
  if (!hs) return true;
  const st = hs.state;
  // /wallet opens the identity page too (idpage.js), at its wallets
  return !!(st && ["/identity", "/wallet", EXIT_PATH, "/identity/wallets/remove", "/identity/rules/remove"].includes(st.from));
};

// A screen that says one thing: its headline, one line, and what goes with it.
function answer(title, lede, extra) {
  return h("div.idanswer", { "data-answer": "" }, h("h1.h1.mb12", title), h("p.lede", lede), extra ? h("div.mt24", extra) : null);
}

// ---------------------------------------------------------------- the import
function importView(S, mb) {
  const share = importShare(mb);
  const im = mb && mb.import;
  const pct = share == null ? null : Math.floor(share * 100);
  const started = im && Number(im.startMs) > 0 ? `Started ${here(sec(im.startMs))}` : null;
  const w = myWallet(S);
  const o = { hub: pct == null ? "Not started" : `${pct}%`, sub: "imported", progress: share, note: started };
  return h("div.idanswer.idimport", { "data-answer": "" },
    h("h1.h1.mb12", tr("Identities open when the import finishes.")),
    h("p.lede", tr("This validator is importing the identities that came with this release. If this wallet has one, it shows here when that's done.")),
    h("div.card.idhero.idlone.mt24", { role: "img", "aria-label": pct == null ? tr("The import hasn't started") : `${pct}% imported` },
      h("div.idfig", ringFigure({ wallets: w ? [w] : [], primary: null }, w, null, o), treeFigure({ wallets: w ? [w] : [], primary: null }, w, null, o))));
}

// ---------------------------------------------------------------- no identity
function noIdentity(S) {
  const w = myWallet(S);
  const can = mayChange(S);
  return h("div.idanswer", { "data-answer": "" },
    h("h1.h1.mb12", tr("This wallet has no identity yet.")),
    h("p.lede", tr("Create a new identity, or add this wallet to one you have.")),
    h("div.card.idhero.idlone.mt24", h("div.idfig", ringFigure({ wallets: [w], primary: null }, w, null, { hub: "No identity" }), treeFigure({ wallets: [w], primary: null }, w, null, { hub: "No identity" }))),
    can ? h("div.btns.mt24", btn(tr("Create an identity"), { href: "/identity/create" }), btn(tr("Add it to your identity"), { href: "/identity/wallets/add", cls: "btn-ghost" })) : readOnlyNote(S));
}

// ---------------------------------------------------------------- the identity
function mainView(S, A, id) {
  const I = S.idv, me = myWallet(S);
  const can = mayChange(S);
  const cur = curOf(S);
  const R = ratingTables(I.totals, id);
  const lvl = id.level ? id.level.level : null;
  const held = heldJoin(S, id.principalId, nodeNow(S));
  // its account on Chain (the explorer's page of this principal), at every rule version
  const acctLink = h("a", { href: accountPath(id.principalId), "data-nav": "" }, tr("Its page on Chain"));
  const head = h("div.idhead", { "data-answer": "" },
    id.status !== "active" ? h("div.eyebrow1.mb12", h("span.tag", id.status)) : null,
    h("h1.h1", displayHandle(id.handle) || tr("Your identity")),
    // rule version 8: the way to a handle only when the chain allows a claim
    // now; else, with none yet, that one can be claimed later
    h("p.idsub", can ? (claimWhy(claimOf(S, A, id)) ? (id.handle ? null : [h("span", LATER_HANDLE), " · "]) : [h("a", { href: "/identity/handle", "data-nav": "" }, id.handle ? tr("Change your handle") : tr("Claim a handle")), " · "]) : null, acctLink));
  const raters = (n) => h("small.idraters", n ? `from ${n} ${n === 1 ? "rater" : "raters"}` : tr("no ratings yet"));
  // REP's count is the chain's count of ratings (ratingTables): this
  // screen doesn't count its people, so it says ratings
  const ratings = (n) => h("small.idraters", n ? `from ${whole(n)} ${n === 1 ? "rating" : "ratings"}` : tr("no ratings yet"));
  const bal = I.balance || null;
  const v7 = rulesV7(S.chain);
  const left = leftoverOf(bal);
  // rule version 7: its wallets hold its $fake6529; only a leftover above 0
  // shows, with the way to move it to one of them. Before: the balance its
  // changes are paid from, and the way to add to it.
  const money = (cls) => (v7
    ? left !== null && BigInt(left) > 0n ? h(cls, h("dt", LEFT_NAME), h("dd", centsOrUnder(left), h("small", ` ${cur}`)), h("dd.idnote", h("small", LEFTOVER_LINE)), can ? h("dd.idadd", h("a", { href: MOVE_PATH, "data-nav": "" }, tr("Move to a wallet"))) : null) : null
    : bal ? h(cls, h("dt", tr("Balance for fees")), lineOnce(() => h("dd", amount(bal.available), h("small", ` ${cur}`)), () => h("dd.dim", UNREAD)), can ? h("dd.idadd", h("a", { href: "/identity/fund", "data-nav": "", onclick: () => { flow(S).fundFor = null; } }, tr`Add ${cur}`)) : null) : null);
  const facts = h("dl.idfacts",
    h("div", h("dt", "REP"), h("dd", whole(R.all.total), ratings(R.all.raters))),
    h("div", h("dt", "NIC"), h("dd", whole(R.nic.total), raters(R.nic.raters))),
    money("div.idbal"));
  // a wallet that is joining shows in the group, dashed, until it signs
  const pend = held ? held.joining : null;
  // the headline is the handle: the hub holds the level alone
  const fig = { handle: null, pending: pend, until: held ? held.until : null };
  const side = h("dl.idt-facts",
    h("div", h("dt", "REP"), h("dd", whole(R.all.total), h("small", ` · ${whole(R.all.raters)} ${R.all.raters === 1 ? "rating" : "ratings"}`))),
    h("div", h("dt", "NIC"), h("dd", whole(R.nic.total), h("small", ` · ${R.nic.raters} ${R.nic.raters === 1 ? "rater" : "raters"}`))),
    money("div"));
  const hero = h("div.card.idhero", h("div.idfig", ringFigure(id, me, lvl, fig), treeFigure(id, me, lvl, { ...fig, side, actions: { can, leaver: leaver(S, id), remove: (w) => removeWallet(S, A, w), flash: (m, bad) => A.flash(m, bad), add: addHref(S), ruled: rulesInForce(S), cap: walletCap(S), stop: walletStop(S) } })), facts);
  const merging = mergesOpen(I.ops) && id.merge ? mergeBanner(S, id, can) : null;
  const heldMerge = !merging && mergesOpen(I.ops) && can ? heldMergeOf(S, id.principalId, nodeNow(S)) : null;
  // the identity extras: a handle to take back, and the delegation managers
  const extras = opsOpen(S, EXTRAS_OP);
  const X = extras ? extrasHelpers(S, A, null) : null;
  const choose = (path, target) => { Object.assign(flow(S), { target, msg: null, phase: "idle", draft: null, form: {} }); A.go(path); };
  // proxy TDH, while the chain runs it: each row opens its screen with that proxy chosen
  const lent = opsOpen(S, PTDH_OP) ? lentSection(S, A, id, can, ptdhHelpers(S, A, null), (path, target) => { Object.assign(flow(S), { target, msg: null, phase: "idle", draft: null }); A.go(path); }) : null;
  return [head, extras ? releasedBanner(S, id, can, X) : null, held ? holdBanner(S, held) : null, merging, heldMerge ? h("div.card.you.idhold", { role: "status" }, icon("info", "g you"), h("div.grow", h("b", tr("A merge is waiting for its signatures."))), btn(tr("Go on signing"), { href: MERGE_PATH, cls: "btn-sm btn-primary" })) : null,
    hero, walletsSection(S, A, id, me, can, held), rulesSection(S, A, id), detailsOpen(I.ops) ? detailsSection(S, A, id, can) : null, ratingsSection(S, A, R, can && opsOpen(S, "RATING_SET")), lent,
    extras ? extrasSection(S, id, can, X, delegationRows(I), choose) : null, delegationsSection(S, A, id, can),
    mergesOpen(I.ops) && can && !id.merge ? h("section.section.idsec", h("div.idsechead", h("h2.sechead", tr("Merge")), btn(tr("Merge two identities"), { href: MERGE_PATH, cls: "btn-sm btn-ghost" })), h("p.cap", tr("Bring another identity of yours into this one, or this one into it. Every wallet of both signs, and it can't be undone."))) : null];
}

// ---------------------------------------------------------------- details (rule version 10)
// Each detail the chain lists for the identity, grouped as 6529.io groups
// them, with its words only when this computer's copy makes the chain's
// code (statements.js checkStored); Change and Remove beside each.
export function detailRows(I) {
  const rows = I && I.stmts && Array.isArray(I.stmts.statements) ? I.stmts.statements : null;
  if (!rows) return null;
  const docs = (I && I.docs) || {};
  return rows.map((r) => {
    const k = lc(r.contentHash);
    const t = D.typeOf(r.type);
    const got = docs[k];
    const shown = got === undefined ? { state: "reading" } : D.checkStored(r, got);
    return { ...r, t, group: t ? t.group : null, shown };
  });
}
// What a detail shows in place of its words when it can't show them.
export const DETAIL_MISSING = "This computer doesn't have the words for this one. They may have been set on another computer.";
export const DETAIL_MISMATCH = "The words this computer has don't match what the chain holds, so they aren't shown.";
// The words, a link where they are one (an https address, checked again
// here: another app may have written them).
function detailValue(row) {
  const v = row.shown;
  if (v.state === "reading") return h("span.cap", tr("Checking…"));
  if (v.state === "missing") return h("span.cap", DETAIL_MISSING);
  if (v.state === "mismatch") return h("span.fnote.bad.idstmis", icon("alert", "g"), h("span", DETAIL_MISMATCH));
  const t = row.t;
  if (t && (t.kind === "link" || t.kind === "web")) {
    const ok = D.valueOf(t, v.value);
    if (ok && ok.value === v.value) return h("a.idstlink", { href: v.value, target: "_blank", rel: "noopener noreferrer nofollow" }, v.value);
  }
  return h("span.idsttext", v.value);
}
function detailsSection(S, A, id, can) {
  const rows = detailRows(S.idv);
  const go = (path, r) => { const F = flow(S); Object.assign(F, { target: r || null, msg: null, phase: "idle", draft: null, form: {} }); A.go(path); };
  const full = rows && D.freeSlot(rows, pendingSlots(S, id.principalId, nodeNow(S))) === null;
  const add = can && rows && !full ? btn(tr("Add a detail"), { cls: "btn-sm btn-ghost", icon: "plus", on: () => go(DETAIL_PATH, null) }) : null;
  const item = (r) => h("li.idstrow",
    h("div.idsttop", h("b", D.detailName(r.t, r.shown.label, r.type)), r.setBy === "device" ? h("span.tag", tr("Set by a signed-in device")) : null,
      can ? h("span.idstacts",
        r.t && !r.walletOnly ? h("button.idwact.quiet", { type: "button", "aria-label": tr`Change ${D.detailName(r.t, r.shown.label, r.type)}`, onclick: () => go(DETAIL_PATH, r) }, tr("Change")) : null,
        h("button.idwact.quiet", { type: "button", "aria-label": tr`Remove ${D.detailName(r.t, r.shown.label, r.type)}`, onclick: () => go(DETAIL_REMOVE_PATH, r) }, tr("Remove"))) : null),
    h("div.idstval", detailValue(r)));
  const groups = rows ? [...D.GROUPS, { key: null, label: tr("Other") }].map((g) => ({ g, list: rows.filter((r) => r.group === g.key) })).filter((x) => x.list.length) : [];
  const body = rows === null ? h("p.cap.m0", tr("Reading…"))
    : rows.length ? groups.map(({ g, list }) => [h("h3.idgrouph", g.label), h("ul.idstlist", list.map(item))])
      : h("p.cap.m0", tr("No details yet. Add your links, accounts and a few words about you."));
  return h("section.section.idsec.idstsec",
    h("div.idsechead", h("h2.sechead", tr("Details")), full ? h("span.cap", tr("64 of 64, the most an identity holds.")) : null, add),
    h("div.card.idcard", body, rows && rows.length ? h("p.cap.idnote", `${DETAIL_KEPT} ${DETAIL_SWEPT}`) : null));
}
const removeWallet = (S, A, w) => {
  // a wallet only the waiting change of the signing rules names can't
  // start its own removal: a member of the rules removes it (rules.js)
  if (leavesOnlyByOthers(S, w)) return removeUnderRules(S, A, w);
  // with the identity extras a wallet leaves as itself and pays its own
  // fee (IDENTITY_EXIT), unless the signing rules list it (idextras.js)
  const F = flow(S); Object.assign(F, { target: lc(w), msg: null, phase: "idle", draft: null }); A.go(opsOpen(S, EXTRAS_OP) ? EXIT_PATH : "/identity/wallets/remove");
};

// The group, drawn: the identity in the middle, its handle and level, each
// wallet around it, the primary filled, this validator's wallet in blue.
// Wide windows only; a narrow one gets the tree (treeFigure). `o`: { handle,
// pending (a joining wallet, dashed), hub (words in place of the level: an
// empty or closed identity, faded), sub, progress (0 to 1: an arc around the
// hub), failed (a wallet marked red), runs ({ wallet, count, mark, name }:
// the wallet that stands for the identity, when it runs validators, carries
// the validator mark, `mark(cx, cy, size)` its drawing and `name` its words,
// with one small dot beside it for each validator) }.
export function ringFigure(id, me, lvl, o = {}) {
  const extra = o.pending || o.adding || o.added || null;
  const ws = [...(id.wallets || []), ...(extra && !inIdentity(id, extra) ? [extra] : [])].filter(Boolean);
  const n = ws.length;
  const faded = !!o.hub;
  // a large group's roles go to a legend under it, so no label crowds
  // the next bead
  const tags = n <= 6;
  // a change's page draws it in the form's column (o.W 560): a tighter orbit
  const W = o.W || 760, R = 74, tight = W < 700;
  const H = (n > 8 ? 470 : n > 4 ? 300 : 236) + (o.note ? 40 : 0), cy = n > 8 ? 214 : (H - (o.note ? 40 : 0)) / 2;
  // a side bead keeps room for its label (an address, 100 units, 16 from the
  // bead, 4 from the edge) inside a narrower drawing (the identity page's
  // header column, 520)
  const rx = n === 1 ? (tight ? 150 : 180) : Math.min(tight ? 160 : 236, W / 2 - 120), ry = n > 8 ? 178 : n > 4 ? 112 : 84;
  // a lone wallet and its hub as one unit in the middle of the card
  const cx = n === 1 ? W / 2 - (rx + 111 - R) / 2 : W / 2;
  // the group, one shape: a soft disc the wallets sit on the edge of; a
  // lone wallet and its hub in one rounded band (none for an empty or
  // closed identity)
  const kids = n === 0 ? [] : faded ? (n > 1 ? [s("ellipse", { class: "idr-orbit", cx, cy, rx, ry })] : []) : n === 1
    ? [s("rect", { class: "idr-group", x: cx - R - 12, y: cy - R - 12, width: rx + R + 12 + 14, height: 2 * (R + 12), rx: R + 12, ry: R + 12 })]
    : [s("ellipse", { class: "idr-group", cx, cy, rx, ry })];
  // where each wallet, its spoke and its words go, worked out before any
  // is drawn, so the validator dots can keep clear of all of them
  const beads = ws.map((w, i) => {
    const a = n === 1 ? 0 : n === 2 ? (i === 0 ? Math.PI : 0) : -Math.PI / 2 + (2 * Math.PI * i) / n + (n % 2 ? 0 : Math.PI / n);
    const x = cx + rx * Math.cos(a), y = cy + ry * Math.sin(a);
    const dx = x - cx, dy = y - cy, d = Math.hypot(dx, dy) || 1;
    const prim = same(w, id.primary), mine = same(w, me), bad = !!o.failed && same(w, o.failed);
    const wait = !bad && !!o.pending && same(w, o.pending), adding = !!o.adding && same(w, o.adding);
    const spoke = [cx + (dx / d) * R, cy + (dy / d) * R, x, y];
    const cos = Math.cos(a);
    // a label beside its bead, outward; above or below only for a bead at
    // the very top or bottom of a small group, where nothing sits beside it
    let anchor = n <= 3 && Math.abs(cos) <= 0.25 ? "middle" : cos >= 0 ? "start" : "end";
    const tag = [prim ? "Primary" : null, mine ? "This validator" : null, wait ? NEEDS : null, adding ? "Being added" : null, bad ? "Not added" : null].filter(Boolean).join(" · ");
    // every label inside the drawing: its width estimated from its letters
    const wide = Math.max(short(w).length * 9.1, tag && (tags || wait || bad || adding) ? tag.length * 6.6 : 0);
    // the wallet that runs the identity's validators: its bead is the mark,
    // its label clear of the mark's halo; with no room for that beside the
    // bead, the label goes under it
    const runsHere = !!(o.runs && o.runs.count > 0 && same(w, o.runs.wallet) && !faded && !wait && !bad);
    let under = null;
    if (runsHere && ((anchor === "end" && x - RUNS_LABEL < wide + 4) || (anchor === "start" && x + RUNS_LABEL > W - wide - 4))) { anchor = "middle"; under = true; }
    const below = anchor === "middle" && (under === null ? Math.sin(a) > 0 : under);
    const off = runsHere ? RUNS_LABEL : 16, more = off - 16;
    const lx = anchor === "start" ? x + off : anchor === "end" ? x - off : x;
    const ly = anchor === "middle" ? (below ? y + 28 + more : y - 30 - more) : y + 5;
    const tx = anchor === "end" ? Math.max(lx, wide + 4) : anchor === "start" ? Math.min(lx, W - wide - 4) : lx;
    const showTag = !!tag && (tags || wait || bad || adding);
    // the words' boxes, from the same letter widths: the address (15 px
    // mono) and the role line under it
    const boxes = [textBox(tx, ly, anchor, short(w).length * 9.1, 12, 4), ...(showTag ? [textBox(tx, ly + 17, anchor, tag.length * 6.6, 10, 3)] : [])];
    return { w, a, x, y, prim, mine, bad, wait, adding, spoke, anchor, below, runsHere, tx, ly, tag, showTag, boxes };
  });
  // a large group's legend, under it
  const legend = tags ? [] : [[cx - 120, "Primary", "idr-node prim", "idr-tag"], [cx + 10, "This validator", "idr-node mine", "idr-tag mine"]];
  // everything the validator dots must keep clear of: every bead but its
  // own, every spoke, every word, the hub (and its arc) and the legend
  const room = { W, H, boxes: [...beads.flatMap((b) => b.boxes), ...legend.map(([lx, t]) => textBox(lx + 14, H - 12, "start", t.length * 6.6, 10, 3))],
    circles: [...beads.filter((b) => !b.runsHere).map((b) => [b.x, b.y, 8]), [cx, cy, o.progress != null ? R + 9 : R], ...legend.map(([lx]) => [lx, H - 16, 6])],
    segs: beads.map((b) => b.spoke) };
  if (o.note) room.boxes.push(textBox(cx, cy + R + 34, "middle", String(o.note).length * 6.6, 11, 3));
  for (const b of beads) {
    kids.push(s("line", { class: `idr-spoke${faded || b.wait || b.bad ? " empty" : ""}${b.bad ? " bad" : ""}`, x1: b.spoke[0].toFixed(1), y1: b.spoke[1].toFixed(1), x2: b.x.toFixed(1), y2: b.y.toFixed(1) }));
    if (b.runsHere) kids.push(...runsMarks(b, o.runs, room));
    else kids.push(s("circle", { class: `idr-node${b.prim ? " prim" : ""}${b.mine ? " mine" : ""}${b.wait || b.adding ? " wait" : ""}${b.bad ? " bad" : ""}`, cx: b.x.toFixed(1), cy: b.y.toFixed(1), r: 8 }));
    kids.push(s("text", { class: "idr-addr", x: b.tx.toFixed(1), y: b.ly.toFixed(1), "text-anchor": b.anchor }, short(b.w)));
    if (b.showTag) kids.push(s("text", { class: `idr-tag${b.mine && !b.bad ? " mine" : ""}${b.bad ? " bad" : ""}`, x: b.tx.toFixed(1), y: (b.ly + 17).toFixed(1), "text-anchor": b.anchor }, b.tag));
  }
  for (const [lx, t, node, cls] of legend) kids.push(s("circle", { class: node, cx: lx, cy: H - 16, r: 6 }), s("text", { class: cls, x: lx + 14, y: H - 12 }, t));
  kids.push(s("circle", { class: `idr-hub${faded ? " empty" : ""}`, cx, cy, r: R }));
  if (o.progress != null) {
    // the import's share as an arc around the hub, from the top
    const C = 2 * Math.PI * (R + 7);
    kids.push(s("circle", { class: "idr-track", cx, cy, r: R + 7 }));
    if (o.progress > 0) kids.push(s("circle", { class: "idr-arc", cx, cy, r: R + 7, "stroke-dasharray": `${(C * Math.min(1, o.progress)).toFixed(1)} ${C.toFixed(1)}`, transform: `rotate(-90 ${cx} ${cy})` }));
  }
  if (o.note) kids.push(s("text", { class: "idr-note", x: cx, y: cy + R + 34, "text-anchor": "middle" }, o.note));
  if (faded) {
    kids.push(s("text", { class: o.sub ? "idr-level" : "idr-hublabel", x: cx, y: o.sub ? cy + 8 : cy + 5, "text-anchor": "middle" }, o.hub));
    if (o.sub) kids.push(s("text", { class: "idr-hublabel", x: cx, y: cy + 30, "text-anchor": "middle" }, o.sub));
  } else {
    if (o.handle) kids.push(s("text", { class: "idr-handle", x: cx, y: cy - 24, "text-anchor": "middle" }, displayHandle(o.handle)));
    kids.push(s("text", { class: "idr-level", x: cx, y: cy + (o.handle ? 18 : 12), "text-anchor": "middle" }, lvl == null ? "–" : String(lvl)));
    kids.push(s("text", { class: "idr-hublabel", x: cx, y: cy + (o.handle ? 40 : 34), "text-anchor": "middle" }, "Level"));
  }
  const runs = o.runs && o.runs.count > 0 && ws.some((w) => same(w, o.runs.wallet)) && !faded ? `; ${short(o.runs.wallet)} runs ${o.runs.count === 1 ? "a validator" : `${o.runs.count} validators`}` : "";
  const label = faded ? `${o.hub}${o.sub ? ` ${o.sub}` : ""}${ws[0] ? `: ${short(ws[0])}` : ""}` : `${displayHandle(id.handle) || "This identity"}: level ${lvl == null ? "not known yet" : lvl}, ${n} wallet${n === 1 ? "" : "s"}${runs}`;
  return s("svg", { class: "idring", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label }, kids);
}
// The bead of the wallet that runs the identity's validators, drawn as the
// validator mark on a soft halo, and one dot per validator (at most 8) on a
// short arc beside it, linked to it. The arc goes where nothing else is
// (`room`: every other bead, every spoke, every word, the hub, the legend
// and the drawing's edge, each kept 2 units clear): on the side away from
// its spoke and its label, upward where both sides are free, as long as
// that side is clear; else at the next best angle; else farther out (34)
// or with the dots closer together. Where no arc is clear, the dots sit in
// a row under its address, unlinked (above it where the row under isn't
// clear). The halo and the dots make that wallet the one the eye finds.
const RUNS_DOTS = 8;
// how far the runs mark's label sits from its bead: past the halo (17)
export const RUNS_LABEL = 26;
// a dot's radius, and the room it keeps from anything else
export const DOT_R = 4.6;
const CLEAR = 2;
// a text's box from its anchor point, its width and its height above and
// below the baseline
export const textBox = (x, y, anchor, width, up, down) => { const x0 = anchor === "end" ? x - width : anchor === "middle" ? x - width / 2 : x; return [x0, y - up, x0 + width, y + down]; };
const toBox = ([x0, y0, x1, y1], px, py) => Math.hypot(Math.max(x0 - px, 0, px - x1), Math.max(y0 - py, 0, py - y1));
const toSeg = ([x1, y1, x2, y2], px, py) => {
  const vx = x2 - x1, vy = y2 - y1, L = vx * vx + vy * vy;
  const t = L ? Math.max(0, Math.min(1, ((px - x1) * vx + (py - y1) * vy) / L)) : 0;
  return Math.hypot(px - x1 - t * vx, py - y1 - t * vy);
};
// whether a dot of radius rr at (px, py) is clear of everything in `room`
export const dotFits = (room, px, py, rr = DOT_R) => px - rr >= 0 && px + rr <= room.W && py - rr >= 0 && py + rr <= room.H
  && room.boxes.every((b) => toBox(b, px, py) >= rr + CLEAR)
  && room.circles.every(([qx, qy, qr]) => Math.hypot(px - qx, py - qy) >= rr + qr + CLEAR)
  && room.segs.every((g) => toSeg(g, px, py) >= rr + CLEAR);
function runsMarks(b, runs, room) {
  const { x, y, a, anchor, below } = b;
  const deg = (r) => (r * 180) / Math.PI;
  const label = anchor === "start" ? [0, 55] : anchor === "end" ? [180, 125] : below ? [90] : [-90];
  const away = [deg(a + Math.PI), ...label];
  const gap = (p, q) => Math.abs((((p - q) % 360) + 540) % 360 - 180);
  const score = (t) => Math.min(...away.map((q) => gap(t, q))) + (t < 0 ? 20 : 0);
  // the angles to try, best first: every 15 degrees, then the 5s between
  const coarse = [], fine = [];
  for (let t = -180; t < 180; t += 5) (t % 15 === 0 ? coarse : fine).push(t);
  const rank = (ts) => ts.map((t, i) => [t, score(t), i]).sort((p, q) => q[1] - p[1] || p[2] - q[2]).map(([t]) => t);
  const order = [...rank(coarse), ...rank(fine)];
  // 30 degrees apart, closer where there are many, so the arc never spans
  // more than 150 degrees; at the closest, the dots still don't touch
  const k = Math.min(runs.count, RUNS_DOTS), R0 = 17, r = DOT_R;
  const base = Math.min(30, 150 / Math.max(1, k - 1));
  const arc = (t0, R1, step) => Array.from({ length: k }, (_, i) => { const t = ((t0 + (i - (k - 1) / 2) * step) * Math.PI) / 180; return { c: Math.cos(t), sn: Math.sin(t), R1 }; });
  // each dot clear, and its link (from the halo's edge to the dot) too
  const clear = (dots) => dots.every(({ c, sn, R1 }) => dotFits(room, x + R1 * c, y + R1 * sn) && [R0, (R0 + R1 - r) / 2, R1 - r].every((q) => dotFits(room, x + q * c, y + q * sn, 0.8)));
  let dots = null;
  search: for (const R1 of [29, 34]) {
    const tight = Math.ceil(deg(2 * Math.asin((r + 0.5) / R1)));
    for (const step of k > 1 && base > tight ? [base, tight] : [base]) for (const t of order) { const d = arc(t, R1, step); if (clear(d)) { dots = d; break search; } }
  }
  const out = [];
  if (dots) {
    for (const { c, sn, R1 } of dots) {
      out.push(s("line", { class: "idr-satlink", x1: (x + R0 * c).toFixed(1), y1: (y + R0 * sn).toFixed(1), x2: (x + (R1 - r) * c).toFixed(1), y2: (y + (R1 - r) * sn).toFixed(1) }));
      out.push(s("circle", { class: "idr-sat", cx: (x + R1 * c).toFixed(1), cy: (y + R1 * sn).toFixed(1), r }));
    }
  } else {
    // a row under its words (above its address where that isn't clear),
    // lined up with them
    const top = b.boxes[0], bottom = b.boxes[b.boxes.length - 1], gapX = 3, span = k * 2 * r + (k - 1) * gapX;
    const x0 = anchor === "start" ? top[0] + r : anchor === "end" ? top[2] - span + r : b.tx - span / 2 + r;
    const rowAt = (ry) => Array.from({ length: k }, (_, i) => [x0 + i * (2 * r + gapX), ry]);
    const under = rowAt(bottom[3] + CLEAR + 1 + r), over = rowAt(top[1] - CLEAR - 1 - r);
    const row = under.every(([px, py]) => dotFits(room, px, py)) || !over.every(([px, py]) => dotFits(room, px, py)) ? under : over;
    for (const [px, py] of row) out.push(s("circle", { class: "idr-sat", cx: px.toFixed(1), cy: py.toFixed(1), r }));
  }
  const name = runs.name || "Runs a validator";
  const mark = typeof runs.mark === "function" ? runs.mark(x, y, 22) : [s("circle", { class: "idr-node mine", cx: x.toFixed(1), cy: y.toFixed(1), r: 8 })];
  return [s("circle", { class: "idr-runhalo", cx: x.toFixed(1), cy: y.toFixed(1), r: 17 }), s("g", { class: "idr-sats" }, s("title", `${runs.count === 1 ? "1 validator" : `${runs.count} validators`}`), out), s("g", { class: "vmark-g" }, s("title", name), mark)];
}
// How many wallets an identity holds, of the most the chain allows where
// the node gives it (lib.js walletCap): "3 of 16", else "3" alone; and the
// line at the most (lib.js walletStop), with that number only where the
// node gives it. No number of the page's own.
export const capWords = (n, cap) => (cap != null && n <= cap ? tr`${n} of ${cap}` : String(n));
export const walletsWords = (n, cap) => `${capWords(n, cap)} ${cap == null && n === 1 ? "wallet" : "wallets"}`;
export const FULL_NO_CAP = "No more wallets can join this identity.";
export const overLimit = (n, cap) => `This identity has ${n} wallets. The limit is now ${cap}. No more wallets can join.`;
export function fullWords(cap, n = cap) {
  if (cap == null) return FULL_NO_CAP;
  return n > cap ? overLimit(n, cap) : tr`${cap} of ${cap}, the most an identity holds.`;
}
// The refusal before Sign, where a join or a merge would pass the most
export const overWords = (cap) => (cap != null ? tr`An identity holds at most ${cap} wallets.` : WORDS.IDENTITY_FULL);
// The same group as a tree, for a narrow window: the identity and its
// level on top, each wallet a branch. On the identity's own page it is the
// list of wallets there (the wide window's list hides): Leave on the
// signing wallet's row, Finish on a joining one, Add a wallet under them
// (`o.actions`).
function treeFigure(id, me, lvl, o = {}) {
  const extra = o.pending || o.adding || o.added || null;
  const ws = [...(id.wallets || []), ...(extra && !inIdentity(id, extra) ? [extra] : [])].filter(Boolean);
  const faded = !!o.hub;
  const act = o.actions || null;
  const many = (id.wallets || []).length > 1;
  const rows = ws.map((w) => {
    const prim = same(w, id.primary), mine = same(w, me), bad = !!o.failed && same(w, o.failed);
    const wait = !bad && !!o.pending && same(w, o.pending), adding = !!o.adding && same(w, o.adding);
    const tags = [prim ? h("span.idt-tag", tr("Primary")) : null, mine ? h("span.idt-tag.mine", tr("This validator")) : null, wait ? h("span.idt-tag", NEEDS) : null, adding ? h("span.idt-tag", tr("Being added")) : null, bad ? h("span.idt-tag.bad", tr("Not added")) : null].filter(Boolean);
    const node = h("i", { class: `idt-node${prim ? " prim" : ""}${mine ? " mine" : ""}${wait || adding ? " wait" : ""}${bad ? " bad" : ""}` });
    const main = h("span.idt-main", h("span.mono", short(w)), tags.length ? h("span.idt-tags", tags) : null);
    const cls = wait ? "li.wait" : bad ? "li.bad" : "li";
    // a joining wallet: Finish where Leave would be
    if (act && wait) return h(cls, node, main, h("a.idwact", { href: "/identity/wallets/add", "data-nav": "" }, tr("Finish")));
    // the identity's own page: each wallet opens to Copy, and the signing wallet's to Leave too
    if (act) {
      return h(cls, node, h("details.idt-row", { "data-key": `idrow:${lc(w)}` },
        h("summary", main, h("span.idt-more", { "aria-hidden": "true" })),
        h("div.idt-acts",
          h("button.idwact.quiet", { type: "button", onclick: () => copyText(w).then((ok) => act.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok)) }, tr("Copy address")),
          act.can && many && same(w, act.leaver) ? h("button.idwact.quiet", { type: "button", "aria-label": `${LEAVE}: ${short(w)}`, onclick: () => act.remove(w) }, LEAVE) : null)));
    }
    return h(cls, node, main);
  });
  // a hub that holds words (no identity, not open) takes the small size;
  // the import's share draws its arc
  const arc = o.progress != null ? s("svg", { class: "idt-arc", viewBox: "0 0 104 104", "aria-hidden": "true" },
    s("circle", { class: "idr-track", cx: 52, cy: 52, r: 48 }),
    o.progress > 0 ? s("circle", { class: "idr-arc", cx: 52, cy: 52, r: 48, "stroke-dasharray": `${(2 * Math.PI * 48 * Math.min(1, o.progress)).toFixed(1)} ${(2 * Math.PI * 48).toFixed(1)}`, transform: "rotate(-90 52 52)" }) : null) : null;
  const hub = faded
    ? h(`div.idt-hub.empty${o.progress != null ? ".prog" : ""}`, arc, o.sub ? h("b", o.hub) : h("span.idt-word", o.hub), o.sub ? h("span", o.sub) : null)
    : h("div.idt-hub", { "aria-label": `${o.handle ? `${displayHandle(o.handle)}, ` : ""}level ${lvl == null ? "not known yet" : lvl}` }, o.handle ? h("span.idt-handle", displayHandle(o.handle)) : null, h("b", lvl == null ? "–" : String(lvl)), h("span", tr("Level")));
  // beside the hub: the identity's figures (its own page) or the import's start
  // the hub's own column carries the line down to the wallets, past the figures beside it
  const top = h("div.idt-top", h("div.idt-hubcol", hub, rows.length ? h("span.idt-stem") : null), o.side || null);
  // "3 of 16" only where the node gives the chain's most (lib.js walletCap);
  // full at it, else at 16 with no number said (lib.js walletStop)
  const cap = act ? act.cap : null, n = (id.wallets || []).length;
  const full = !!act && act.stop != null && n >= act.stop;
  const count = act ? h("p.idt-count", h("b", tr("Wallets")), ` ${capWords(n, cap)}`) : null;
  const foot = act ? h("div.idwfoot.idt-foot",
    full ? h("p.cap.m0", fullWords(cap, n)) : act.can ? btn(tr("Add a wallet"), { href: act.add || "/identity/wallets/add", cls: "btn-sm btn-ghost", icon: "plus" }) : null,
    !many ? h("p.cap.m0", LAST) : act.can ? (act.ruled ? underRulesLine() : h("p.cap.m0", LATER)) : null) : null;
  return h("div.idtree", top, rows.length ? h("div.idt-branch", count, h("ul", { "aria-label": tr("Wallets") }, rows)) : null, foot, o.note ? h("p.cap.idt-note", o.note) : null);
}

function holdBanner(S, held) {
  const next = held.next || held.joining;
  return h("div.card.you.idhold", { role: "status" }, icon("info", "g you"),
    h("div.grow", h("b", `${short(next)} ${needsWords(held.until).replace(/^N/, "n")}.`)),
    btn(tr("Finish adding"), { href: "/identity/wallets/add", cls: "btn-sm btn-primary" }));
}

// The wallets, one row each: the address with its roles right after it,
// and Leave on the signing wallet's; a wallet still joining as its own
// row; Add a wallet under them, at every width.
function walletsSection(S, A, id, me, can, held) {
  const ws = id.wallets || [];
  const one = ws.length < 2;
  const out = leaver(S, id);
  const cap = walletCap(S), full = ws.length >= walletStop(S);
  const copy = (w) => h("button.idcopy", { type: "button", "aria-label": tr`Copy ${w}`, title: tr("Copy the address"), onclick: () => copyText(w).then((ok) => A.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok)) }, icon("copy", ""));
  const row = (w, o = {}) => {
    const prim = same(w, id.primary), mine = same(w, me);
    const tags = o.wait ? [h("span.tag.partial", NEEDS)] : [prim ? h("span.tag", tr("Primary")) : null, mine ? h("span.tag.you", tr("This validator")) : null].filter(Boolean);
    return h(o.wait ? "li.idwrow.wait" : "li.idwrow",
      h("span.idwaddr", h("span.mono.full", w), h("span.mono.part", short(w))), copy(w),
      tags.length ? h("span.idwtags", tags) : null,
      o.wait ? h("a.idwact", { href: "/identity/wallets/add", "data-nav": "" }, tr("Finish"))
        : can && !one && same(w, out) ? h("button.idwact.quiet", { type: "button", "aria-label": `${LEAVE}: ${short(w)}`, onclick: () => removeWallet(S, A, w) }, LEAVE) : null);
  };
  return h("section.section.idsec.idwsec",
    h("div.idsechead", h("h2.sechead", tr("Wallets")), h("span.cap", full ? fullWords(cap, ws.length) : capWords(ws.length, cap)),
      can && !full ? btn(tr("Add a wallet"), { href: addHref(S), cls: "btn-sm btn-ghost", icon: "plus" }) : null),
    h("div.card.idcard", h("ul.idwlist", ws.map((w) => row(w)), held ? row(held.joining, { wait: true }) : null),
      one ? h("div.idwfoot", h("p.cap.m0", LAST)) : can ? h("div.idwfoot", rulesInForce(S) ? underRulesLine() : h("p.cap.m0", LATER)) : null));
}

function ratingsSection(S, A, R, rate) {
  const all = !!S.idRepAll;
  const shown = all ? R.rep : R.rep.slice(0, 8);
  const rep = R.rep.length
    ? h("table.table.idtable.idrep", h("thead", h("tr", h("th", tr("Category")), h("th.num", tr("Raters")), h("th.num", "REP"))),
      h("tbody", shown.map((r) => h("tr", h("td", r.name), h("td.num", String(r.raters)), h("td.num", whole(r.total)))),
        h("tr.idtot", h("td", tr("All categories")), h("td.num", "–"), h("td.num", whole(R.all.total)))))
    : h("p.cap.m0", tr("No REP yet."));
  return h("section.section.idsec",
    h("div.idsechead", h("h2.sechead", tr("REP by category")), rate ? btn(tr("Give REP or NIC"), { href: RATE_PATH, cls: "btn-sm btn-ghost", icon: "plus" }) : null),
    h("div.card.idcard", rep,
      R.rep.length > 8 ? h("button.linkbtn.showall", { type: "button", "aria-expanded": all ? "true" : "false", onclick: () => { S.idRepAll = !all; A.rerender(); } }, all ? tr("Show the top 8") : tr`Show all ${R.rep.length}`) : null,
      R.rep.length ? h("p.cap.idnote", allRatingsNote(R.all.raters)) : null));
}

// A delegation's collection, with its token when it names one: the same
// words at every width.
const collectionWords = (r) => `${collectionName(r.collection)}${r.allTokens ? "" : `, token ${tokenText(r.tokenId)}`}`;
const coversWords = (r) => (r.scope === "identity" ? tr("Every wallet") : [tr("Only "), mono(r.holder)]);
const IMPORTED = "Imported from NFTDelegation";
// a delegation the import brought: a small tag, its whole words in its title
const importedTag = () => h("span.tag.idimp", { title: IMPORTED }, tr("Imported"), h("span.vh", tr(" from NFTDelegation")));

// One table for the delegations in force and the ended ones, so their
// columns line up; the ended ones under their own heading, with no Revoke.
function delegationsSection(S, A, id, can) {
  const rows = delegationRows(S.idv).filter((r) => !(opsOpen(S, EXTRAS_OP) && Number(r.useCase) === MANAGER));
  const live = rows.filter((r) => !r.expired), ended = rows.filter((r) => r.expired);
  // the same quiet action as a wallet's Leave
  const revoke = (r) => h("button.idwact.quiet.idrevoke", { type: "button", "aria-label": tr`Revoke ${useCaseName(r.useCase)} to ${short(r.delegate)}`, onclick: () => { const F = flow(S); Object.assign(F, { target: r, msg: null, phase: "idle", draft: null }); A.go("/identity/delegations/revoke"); } }, tr("Revoke"));
  const row = (r, act) => h(act ? "tr" : "tr.ended",
    h("td", h("b", useCaseName(r.useCase)), r.source === "imported" ? [" ", importedTag()] : null),
    h("td", collectionWords(r)),
    h("td", h("span.mono", short(r.delegate))),
    h("td.nowrap", expiryWords(r)),
    h("td", coversWords(r)),
    h("td.idact", act && can ? revoke(r) : null));
  // a phone: the use and Revoke, the delegate, then one line of the rest
  const item = (r, act) => h(act ? "li.iddi" : "li.iddi.ended",
    h("div.iddtop", h("span", h("b", useCaseName(r.useCase)), r.source === "imported" ? [" ", importedTag()] : null), act && can ? revoke(r) : null),
    h("div.mono.iddto", short(r.delegate)),
    h("div.iddmeta", [collectionWords(r), r.expired || hasNoExpiry(r) ? expiryWords(r) : tr`Until ${expiryWords(r)}`, r.scope === "identity" ? "Every wallet" : `Only ${short(r.holder)}`].map((x, i) => [i ? " · " : "", h("span.nowrap", x)])));
  const groupHead = (title) => h("tr.idgroup", h("th", { colspan: "6", scope: "colgroup" }, title));
  const add = (cls) => (can ? btn(tr("Add a delegation"), { href: "/identity/delegations/add", cls: `btn-sm btn-ghost ${cls}`, icon: "plus", on: () => resetIdentityFlow(S) }) : null);
  const table = rows.length
    ? h("table.table.idtable.iddeleg",
      h("thead", h("tr", h("th", tr("Use")), h("th", tr("Collection")), h("th", tr("Delegate")), h("th", tr("Until")), h("th", tr("Covers")), h("th.idact", h("span.vh", tr("Revoke"))))),
      live.length ? h("tbody", live.map((r) => row(r, true))) : h("tbody", h("tr", h("td", { colspan: "6" }, h("span.cap", tr("None in force."))))),
      ended.length ? h("tbody.idendedgroup", groupHead("Ended"), ended.map((r) => row(r, false))) : null)
    : h("p.cap.m0", tr("No delegations."));
  const list = rows.length ? h("div.iddlist", h("ul", live.map((r) => item(r, true))), ended.length ? [h("h3.idgrouph", tr("Ended")), h("ul", ended.map((r) => item(r, false)))] : null) : null;
  // on a phone, Add a delegation sits in the card, as Add a wallet does
  return h("section.section.idsec",
    h("div.idsechead", h("h2.sechead", tr("Delegations")), add("idwideadd")),
    h("div.card.idcard.iddcard", rows.length ? [h("div.idwideonly", table), h("div.idnarrowonly", list)] : table,
      can ? h("div.idwfoot.idnarrowonly.iddfoot", add("")) : null));
}
const tokenText = (w) => { const b = big(w); return b === null ? short(w) : b.toString(); };

// A balance that may not cover a change's fee: under one $fake6529 (a
// change's most is under one at today's fees).
export const lowBalance = (b) => { try { return units(b.available) < 10n ** 18n; } catch (_) { return false; } };
const curOf = (S) => (S.chain && S.chain.currency ? S.chain.currency.symbol : "");
const inIdentity = (id, a) => !!(id && a && (id.wallets || []).some((w) => same(w, a)));
// The last four digits of an address or ID, as the wallet's card says it.
const tail4 = (a) => `…${String(a || "").slice(-4).toLowerCase()}`;

// ---------------------------------------------------------------- who may change it
// Changes need the validator's one-time link (an admin session), as Send's.
const mayChange = (S) => !(S.session && S.session.admin === false);
const readOnlyNote = (S) => h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."));

// ---------------------------------------------------------------- a change
// Each change's page: its headline (a name, no full stop), one line under
// it, its form, the fee, the wallet and what to check in it, then Sign.
const KINDS = {
  "/identity/create": { title: () => tr("Create an identity."), lede: ({ S }) => (rulesV8(S.chain) ? tr`It starts without a handle. ${LATER_HANDLE}` : tr("The identity's balance starts at 0.")) },
  "/identity/handle": { title: ({ id }) => (id && id.handle ? tr("Change your handle.") : tr("Claim a handle.")), lede: ({ S, hc }) => hasLevelRules(hc) ? handleOptions(hc) : levelHandles(S.chain) ? "" : (hc && hc.shortNamesOpen === false ? tr`5 to 15 lowercase letters, digits or underscores. ${SHORT_HANDLES}` : "3 to 15 lowercase letters, digits or underscores.") },
  "/identity/wallets/add": {
    title: ({ id }) => (id ? tr("Add a wallet.") : tr("Add this wallet.")),
    // under the rules of the identity it joins, which may need more than
    // one of its wallets, the rules decide: their need is the form's note
    lede: ({ S, id, acct, f }) => (id ? tr("Two wallets sign the same change: one already in this identity, and the new one, in either order.")
      : joinRulesKnown(S, acct, f) ? JOIN_RULED_LEDE : tr("Two wallets sign the same change: one already in your identity, and this one, in either order.")),
  },
  "/identity/wallets/remove": { title: () => `${LEAVE}.`, lede: () => tr("The wallet leaving signs this itself.") },
  "/identity/delegations/add": { title: () => tr("Add a delegation."), lede: (ctx) => delegationSentence(ctx) },
  "/identity/delegations/revoke": { title: () => tr("Revoke a delegation."), lede: () => tr("It ends as soon as the change is in a block, and is final a few minutes later.") },
  // rule version 7: nothing goes into an identity; its wallets hold its $fake6529
  "/identity/fund": { title: ({ cur, v7 }) => (v7 ? INTO_IDENTITY_WORDS : tr`Add ${cur} to the identity.`), lede: ({ v7 }) => (v7 ? null : tr("Changes to an identity are paid from its own balance.")) },
  [MOVE_PATH]: { title: () => tr("Move to a wallet."), lede: () => LEFTOVER_LINE },
  [RATE_PATH]: { title: () => tr("Give REP or NIC."), lede: () => tr("A new amount replaces what you gave that identity before, in that category.") },
  // rule version 10
  [DETAIL_PATH]: { title: ({ S }) => (editing(S) ? tr("Change a detail.") : tr("Add a detail.")), lede: () => DETAIL_KEPT },
  [DETAIL_REMOVE_PATH]: { title: () => tr("Remove a detail."), lede: () => tr("It comes off your identity once the chain has it.") },
  [MERGE_PATH]: { title: () => tr("Merge two identities."), lede: () => tr("One identity stays. The other one ends, and its wallets and ratings move to the one that stays.") },
  [MERGE_STEP_PATH]: { title: () => tr("Finish a merge."), lede: () => tr("Runs more of a merge that has started. Anyone can send it.") },
  // the identity extras: their forms are idextras.js's
  [RELEASE_PATH]: { title: () => tr("Release your handle."), lede: (c) => tr`Your identity gives up its handle. For ${coolWords(cooldownMs(c.S))} only your identity can take it back.` },
  [HANDLE_BACK_PATH]: { title: () => tr("Take your handle back."), lede: (c) => tr`A handle you released or renamed away from stays yours for ${coolWords(cooldownMs(c.S))}.` },
  [EXIT_PATH]: { title: () => `${LEAVE}.`, lede: () => tr("The wallet leaving signs this itself and pays its own fee.") },
  [MANAGER_PATH]: { title: () => tr("Appoint a delegation manager."), lede: () => tr("One wallet that sets delegations such as minting for you, until a date you choose.") },
  [MANAGED_SET_PATH]: { title: () => tr("Set a delegation as a manager."), lede: () => tr("For someone who made a wallet of yours their delegation manager. It shows as set by you.") },
  [MANAGED_REVOKE_PATH]: { title: () => tr("Remove a delegation as a manager."), lede: () => tr("For someone who made a wallet of yours their delegation manager.") },
  [REFUSE_PATH]: { title: () => tr("Refuse a delegation."), lede: () => tr("A delegation that names a wallet of yours ends. That wallet signs.") },
  // proxy TDH (the pTDH row): its forms are ptdh.js's
  [LEND_PATH]: { title: () => tr("Grant proxy TDH."), lede: () => tr("Someone else votes or rates with part of your TDH until a date you choose. You can end it at any time.") },
  [TAKE_BACK_PATH]: {
    title: () => tr("End a proxy."),
    // when votes come back is said under the proxies picked, only for proxies of votes
    lede: ({ S, f }) => (lendSide(S, f.back) === "held" ? tr("You stop using it at once.") : tr("The proxy loses it at once.")),
  },
  [END_PATH]: { title: () => tr("Change when a proxy ends."), lede: () => tr("Earlier or later, up to a year ahead. Only the identity that granted it can make it later.") },
  [RATE_LENT_PATH]: { title: () => tr("Rate with proxy TDH."), lede: () => tr("Give REP or NIC with proxy TDH you hold. The rating counts as one by the identity that granted it.") },
};
// The detail being changed, chosen on Identity; null when one is added.
const editing = (S) => { const t = S.idf && S.idf.target; return t && typeof t === "object" && Number(t.slot) > 0 && t.contentHash ? t : null; };
// Which side's proxies End a proxy shows: the one picked there, else the one
// chosen on Identity, else the giver's.
const lendSide = (S, st) => (st && (st.side || st.auto)) || (S.idf && S.idf.target && S.idf.target.side) || "lent";

function flowView(S, A, id, path) {
  const K = KINDS[path];
  const F = flow(S), f = F.form || (F.form = {});
  const ctx = { S, id, f, cur: curOf(S), acct: F.account, v7: rulesV7(S.chain), hc: path === "/identity/handle" ? claimOf(S, A, id) : null };
  const head = [h("h1.h1", K.title(ctx)), K.lede(ctx) ? h("p.lede", K.lede(ctx)) : null];
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (!mayChange(S)) return lay([readOnlyNote(S)], []);
  // under signing rules a new wallet is the rules' to approve (rules.js)
  if (path === "/identity/wallets/add" && id && rulesInForce(S)) return lay([h("p.cap", tr("Your signing rules decide which wallets approve a new one.")), h("div.btns.mt16", btn(tr("Add a wallet"), { href: "/identity/rules/add" }))], []);
  if (path === "/identity/fund" && ctx.v7) return lay([h("div.btns", btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" }))], []);
  // the change's own subject first: a removal or a revoke needs its target
  if (path === "/identity/wallets/remove" && !(F.target && typeof F.target === "string" && inIdentity(id, F.target))) return lay([h("p.cap", tr("Choose the wallet on Identity.")), h("div.btns.mt16", btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" }))], []);
  if (path === "/identity/delegations/revoke" && !(F.target && typeof F.target === "object")) return lay([h("p.cap", tr("Choose the delegation on Identity.")), h("div.btns.mt16", btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" }))], []);
  if (path === DETAIL_REMOVE_PATH && !editing(S)) return lay([h("p.cap", tr("Choose the detail on Identity.")), h("div.btns.mt16", btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" }))], []);
  if (path === "/identity/wallets/remove" && leavesOnlyByOthers(S, F.target)) return lay([h("p.cap", leavingWords(S, F.target)), h("div.btns.mt16", btn(tr("Remove a wallet"), { on: () => removeUnderRules(S, A, F.target) }))], []);
  if (appTalks(S)) return lay(appWindow(S, A, path), []);
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A), otherWays(S, A, path));
  listen(S, A, F.wallet);
  const form = formFor(S, A, id, path);
  const busy = isBusy(F);
  // a complete change is drafted in the background, so the check table
  // shows the draft's own maxFee before anything is signed
  // a change its signing rules govern is drafted as Sign drafts it, with
  // room for the co-signers, so the fee shown is the one signed (rules.js)
  const spec0 =
    form.ready && (!form.who || form.who.ok) && !form.blocked && !form.second && !form.collect && !form.noPre && form.spec
      ? form.spec()
      : null;
  const ruled = spec0 ? underRules(S, spec0) : null;
  if (!busy) preDraft(S, A, spec0 ? previewReq(S, spec0, F.account) : null, !!ruled);
  const ruledNote = ruled ? rulesNote(S, form, F) : null;
  form.ruled = !!ruled;
  const fee = form.payer && !form.blocked ? feeLine(S, A, form) : null;
  // the check table's fee row: the draft's figure, else the fee line's
  F.probeMost = fee && fee.most ? fee.most : null;
  F.heldFee = form.maxFee || null;
  // a draft the whole check refused: its sentence, the reason under Details
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg)), F.why && F.whyOf === F.msg ? whyFold(F.why) : null, waitChoices(A, F)) : null;
  const action = () => actionRow(S, A, id, path, form, fee);
  // the wallet and what to check in it: beside the form on a wide window;
  // on a phone right above Sign, so "the card" is in view
  const cards = () => [walletCard(S, A, form), ((form.ready && !(fee && fee.short) && !form.blocked) || busy || form.second || form.collect) && form.check ? form.check() : null];
  const check = () => (((form.ready && !(fee && fee.short) && !form.blocked) || busy || form.second || form.collect) && form.check ? form.check() : null);
  // what the change does, in one sentence, right above its fee: once the
  // input is valid, so it never says something that won't be signed
  const what = form.what && ((form.ready && !form.blocked) || form.second || form.collect) ? h("p.idfee.idwhat", { "data-what": "" }, form.what) : null;
  const body = busy
    ? [h("div.phone-only.waitfirst", action(), check()), form.fields, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, A, form)), h("div.wide-only", action())]
    : [form.fields, what, fee && fee.node, ruledNote, msg, h("div.phone-only.idcards", cards()), action()];
  return lay(body, [h("div.wide-only.idcards", cards())]);
}
const isBusy = (F) => ["connecting", "drafting", "signing", "signing2", "signingM", "sending"].includes(F.phase);
// Under signing rules (rules.js): who signs besides this wallet, from the
// node's reading of the background draft, and how long the request stays
// open; a reason this wallet shouldn't sign it turns Sign off
// (form.rulesStop).
function rulesNote(S, form, F) {
  if (!F.pre || F.pre.state === "wait") return h("p.cap.mt12", tr("Reading who else signs this under your signing rules…"));
  const d = F.pre.state === "ok" ? F.pre.desc : null;
  // no reading: Sign reads it again before any wallet signs
  if (!d) return null;
  const stop = signWords(d, F.account);
  const need = signersWords(S, d);
  form.rulesStop = !!stop;
  return h("div.rulepreview.mt12",
    need ? h("p.small.m0", need) : null,
    d.rule && Number(d.rule.fewestMore) > 1 ? h("p.small.m0", tr`It becomes a request that stays open for ${waitText(REQUEST_VALID_MS)}, so the others can sign, here or in their own app.`) : null,
    stop ? h("div.fnote.bad.mt8", icon("alert", "g"), h("span", stop)) : null);
}

// A wallet that switches accounts tells the page (EIP-1193's
// accountsChanged): the page follows it, once per wallet. The wallets
// listened to are kept here, by provider, never marked on the wallet: an
// EIP-6963 announcement is frozen (MetaMask freezes it, as the standard
// says), so writing to it, its info or its provider throws ("Cannot add
// property __idListens, object is not extensible" on the identity screen).
// Every read of the wallet is inside the try: a provider whose getter
// throws leaves the screen as it was.
const LISTENING = new WeakSet();
function listen(S, A, w) {
  try {
    const provider = w && w.provider;
    if (!provider || (typeof provider !== "object" && typeof provider !== "function") || LISTENING.has(provider) || typeof provider.on !== "function") return;
    LISTENING.add(provider);
    provider.on("accountsChanged", (accounts) => {
      const F = flow(S);
      if (!F.wallet || F.wallet.provider !== provider) return;
      const a = accounts && accounts[0] ? String(accounts[0]) : "";
      if (isAddress(a)) { F.account = a; F.msg = null; A.rerender(); }
    });
  } catch (_) { /* a wallet without events: the next press asks again */ }
}

// The connected wallet's card: whether it can sign this change, and how.
function walletCard(S, A, form) {
  const F = flow(S), name = F.wallet.info.name || "Your wallet";
  const who = form.who || { ok: true, words: "" };
  // the words may hold nodes, and the card is drawn twice (wide and phone): each gets its own copy
  const words = [who.words].flat(Infinity).map((x) => (x && typeof x === "object" && typeof x.cloneNode === "function" ? x.cloneNode(true) : x));
  const line = h(who.ok ? (who.next ? "div.wline.next" : "div.wline") : "div.wline.bad", icon(who.ok ? (who.next ? "info" : "checkc") : "alert", "g"), h("span", words));
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (name || "?").slice(0, 1)), name), h("div.waddr", short(F.account)), line,
    !who.ok ? h("div.btns.mt16", btn(tr("Connect again"), { cls: "btn-sm btn-ghost", on: () => connect(S, A, F.wallet) })) : null);
}
const listOf = (ws) => ws.map((w, i) => [i ? ", " : "", mono(w)]);
function chooseWallet(S, A) {
  const F = flow(S), wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
      w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()),
      h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
  F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  h("div.btns.mt20", btn(tr("Cancel"), { href: "/identity", cls: "btn-quiet" }))];
}

function otherWays(S, A, path) {
  return h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser. ")), tr("Open this step there with a one-time link."), deviceLinks(S, A, path))),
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
    if (!isAddress(acct)) throw Object.assign(new Error("no wallet"), { code: -1 });
    Object.assign(F, { account: acct, phase: "idle" });
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { wallet: null, phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  }
  A.rerender();
}

// ---------------------------------------------------------------- what the node is asked on the way
// Small reads a form needs, asked once and kept a minute: a wallet's
// identity, where it left one, an account's balance, a change's fee.
function asked(S, A, key, load, ttl = 60000) {
  const F = flow(S), now = Date.now();
  const v = F.ask[key];
  if (v && typeof v === "object" && "at" in v && now - v.at < ttl) return v.value;
  if (v && typeof v === "object" && v.busy) return v.value;
  F.ask[key] = { busy: true, value: v && "value" in v ? v.value : undefined };
  load().then((value) => { F.ask[key] = { at: Date.now(), value }; A.rerender(); }, () => { F.ask[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return v && "value" in v ? v.value : undefined;
}
const answerOf = (path) => fetch(path, { credentials: "same-origin", cache: "no-store" }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
// The identity a wallet belongs to: its JSON, false for none, undefined
// while asked, "?" when the node didn't say.
function identityOf(S, A, a) {
  return asked(S, A, `i:${lc(a)}`, () => answerOf(`${ID_API}/identities/by-wallet/${lc(a)}${HEAD}`).then((r) => (r.status === 404 ? false : r.status === 200 && r.body ? r.body.data : "?")));
}
// Where a wallet left an identity: { leftMs, from }, null, or undefined
// while asked (GET membership/wallets/{a}'s leftAt).
function leftOf(S, A, a) {
  return asked(S, A, `l:${lc(a)}`, () => answerOf(`${ID_API}/membership/wallets/${lc(a)}${HEAD}`).then((r) => (r.status === 200 && r.body && r.body.data && r.body.data.leftAt ? r.body.data.leftAt : null)));
}
// The first moment a wallet that left `from` can join another identity:
// LeftAt's time plus the chain's rejoin wait (rejoinMs), in ms; null when
// it never left.
export const joinsFrom = (left, waitMs = REJOIN_DEFAULT_MS) => (left && Number(left.leftMs) > 0 ? Number(left.leftMs) + waitMs : null);
// An account's balance, base units: an identity's own or an address's,
// 0 when the chain holds none (404).
// An identity's is its own leftover (leftoverOf), never its wallets' sum.
function balanceOf(S, A, account) {
  const I = S.idv || {};
  if (I.mine && same(account, I.mine.principalId) && I.balance !== undefined) return I.balance ? leftoverOf(I.balance) || "0" : "0";
  const principal = /^0x[0-9a-fA-F]{64}$/.test(String(account));
  return asked(S, A, `b:${lc(account)}`, () => answerOf(`/api/v1/chain/account/${lc(account)}`).then((r) => (r.status === 404 ? "0" : r.status === 200 && r.body ? (principal ? leftoverOf(r.body) : r.body.available) || "?" : "?")), 15000);
}
// Who pays a change's fee, as the draft says from rule version 7
// (`feePayer`: { kind: "identity" | "wallet", account }): the identity's
// leftover when it covers the whole fee, else the signing wallet (the
// anchor wallet for a session key). Null when the draft doesn't say.
export const payerFrom = (d) => {
  const p = d && d.feePayer;
  return p && typeof p === "object" && (p.kind === "identity" || p.kind === "wallet") && typeof p.account === "string" ? { kind: p.kind, account: lc(p.account) } : null;
};
// What the payer must hold for a change (chain-exec fees.rs `cover`, tip 0):
// its reservation, min(maxFee, worst) at the draft's terms; maxFee alone
// when the draft gives no worst case. Null when neither is a number.
export function reserveOf(maxFee, worst) {
  const m = /^\d+$/.test(String(maxFee)) ? BigInt(String(maxFee)) : null;
  const w = /^\d+$/.test(String(worst)) ? BigInt(String(worst)) : null;
  if (m === null) return null;
  return w !== null && w < m ? w : m;
}
// The draft a form's figures come from: the one being signed, the one made
// in the background, else the probe: { maxFee, worst, feePayer } or null.
function draftInfo(S, A, form) {
  const F = flow(S);
  if (F.draft && F.draft.fee) return { maxFee: String(F.draft.fee.maxFee), worst: F.draft.fee.worst != null ? String(F.draft.fee.worst) : null, feePayer: payerFrom(F.draft) };
  if (F.pre && F.pre.state === "ok") return { maxFee: F.pre.maxFee, worst: F.pre.worst || null, feePayer: F.pre.feePayer || null };
  const pr = form && form.probe ? probeOf(S, A, form.probe()) : null;
  return pr && typeof pr === "object" ? pr : null;
}
// The most a change can cost now, and who pays it: a draft of it, asked of
// the node and kept a minute (nothing is signed or kept by the node).
function probeOf(S, A, req) {
  const key = `f:${req.opType}:${lc(req.principal)}:${lc(req.signer)}`;
  return asked(S, A, key, () => postJson(DRAFT, req).then((r) => (r && r.data && r.data.fee ? { maxFee: String(r.data.fee.maxFee), worst: r.data.fee.worst != null ? String(r.data.fee.worst) : null, feePayer: payerFrom(r.data) } : "?")));
}
function feeOf(S, A, req) {
  const v = probeOf(S, A, req);
  return v && typeof v === "object" ? v.maxFee : v;
}
// The background draft of a change: under signing rules the one rules.js
// signs (its co-signers' stand-ins and window), else the plain draft.
const previewReq = (S, spec, account) => { const ruled = spec ? underRules(S, spec) : null; return ruled ? ruledDraftReq(ruled) : draftReq(spec, account); };
// The draft request for a change, as Sign sends it.
const draftReq = (spec, account) => (spec ? { opType: spec.op, principal: spec.principal, signer: spec.signer || lc(account), body: spec.request || spec.body, ...(spec.validMs ? { validForMs: spec.validMs } : {}), ...(spec.cosigners ? { cosigners: spec.cosigners } : {}), ...(spec.mergeSources ? { mergeSources: spec.mergeSources } : {}), ...(spec.nonce != null ? { nonce: String(spec.nonce), nonceLane: Number(spec.nonceLane || 0) } : {}) } : null);
// A complete change, drafted in the background once the holder stops
// typing (600 ms), and again when a field changes. A draft changes nothing
// on the chain; Sign drafts again. F.pre: { key, state: "wait" | "ok" |
// "fail", maxFee }.
const PRE_MS = 600;
function preDraft(S, A, req, withDesc = false) {
  const F = flow(S);
  let key = null;
  try { key = req ? JSON.stringify(req) : null; } catch (_) { key = null; }
  if (!key) { if (F.preT) clearTimeout(F.preT); F.preT = null; F.pre = null; return null; }
  if (F.pre && F.pre.key === key) return F.pre;
  if (F.preT) clearTimeout(F.preT);
  F.pre = { key, state: "wait" };
  F.preT = setTimeout(() => {
    F.preT = null;
    if (!F.pre || F.pre.key !== key) return;
    postJson(DRAFT, req).then((r) => {
      if (!F.pre || F.pre.key !== key) return;
      const m = r && r.data && r.data.fee && r.data.fee.maxFee != null ? String(r.data.fee.maxFee) : "";
      const wc = r && r.data && r.data.fee && r.data.fee.worst != null ? String(r.data.fee.worst) : null;
      // rule version 8: TDH the node can't check now is checked when the claim runs
      const claimTdh = r && r.data && typeof r.data.handleClaimTdh === "string" && r.data.handleClaimTdh ? r.data.handleClaimTdh : null;
      // a change its signing rules govern: the node's reading of the
      // draft too, for who else signs (rules.js)
      const done = (desc) => { if (!F.pre || F.pre.key !== key) return; F.pre = digits(m) ? { key, state: "ok", maxFee: m, worst: digits(wc) ? wc : null, feePayer: payerFrom(r.data), claimTdh, desc } : { key, state: "fail" }; A.rerender(); };
      if (withDesc && digits(m) && r.data.unsigned) return postJson(`${ID_API}/describe`, { unsigned: r.data.unsigned, signatures: [] }).then((x) => done(x && x.data), () => done(null));
      done(null);
    }, () => { if (F.pre && F.pre.key === key) { F.pre = { key, state: "fail" }; A.rerender(); } });
  }, S.idPreMs != null ? S.idPreMs : PRE_MS);
  return F.pre;
}
const preMost = (F) => (F.pre && F.pre.state === "ok" ? F.pre.maxFee : null);
// A removed wallet's wait before it joins or starts another identity: the
// chain's (GET ops' rejoinWaitMs), else row 6's, a day (22 Nov).
export const REJOIN_DEFAULT_MS = 86_400_000;
export const rejoinMs = (S) => {
  const v = Number(S && S.idv && S.idv.ops && S.idv.ops.rejoinWaitMs);
  return Number.isFinite(v) && v > 0 ? v : REJOIN_DEFAULT_MS;
};
// A wait in words: "a day", "3 days", "an hour", "6 hours", "90 minutes".
export function waitWords(ms) {
  const HOUR = 3_600_000, DAY = 24 * HOUR;
  const unit = (n, one, many) => (n === 1 ? one : `${n} ${many}`);
  if (ms >= DAY && ms % DAY === 0) return unit(ms / DAY, "a day", "days");
  if (ms >= HOUR && ms % HOUR === 0) return unit(ms / HOUR, "an hour", "hours");
  return unit(Math.ceil(ms / 60_000), "a minute", "minutes");
}
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);

// The fee line under a form: the most it can cost, and from whose
// balance; when that balance can't pay it, the way to add to it.
function feeLine(S, A, form) {
  const F = flow(S), cur = curOf(S), P = form.payer;
  const drafted = form.maxFee || (F.draft && F.draft.fee ? F.draft.fee.maxFee : null) || preMost(F);
  const most = drafted || feeOf(S, A, form.probe());
  if (rulesV7(S.chain) && P.kind === "identity") return feeLine7(S, A, form, most);
  const bal = balanceOf(S, A, P.account);
  const from = P.kind === "identity" ? "the identity's balance" : "this wallet's balance";
  if (!digits(most)) return { node: most === "?" ? null : h("p.idfee", tr("Fee: working it out…")), short: false, most: null, bal };
  // a transfer pays its amount from the same balance as its fee
  const need = BigInt(most) + (form.amount || 0n);
  const short = digits(bal) && BigInt(bal) < need && !form.amount;
  const line = h("p.idfee", tr`Fee: up to ${feeAmount(most, true)} ${cur}, from ${from}${digits(bal) && !short ? ` (${amount(bal)})` : ""}.`);
  if (!short) return { node: line, short: false, most, bal };
  const add = P.kind === "identity"
    ? h("div.fnote.bad", icon("alert", "g"), h("span", tr`The identity's balance is ${amount(bal)}. `, h("a.idfeeadd", { href: "/identity/fund", "data-nav": "", onclick: () => { F.fundFor = P.account; } }, tr`Add ${cur}`)))
    : h("div.fnote.bad", icon("alert", "g"), h("span", tr`This wallet's balance is ${amount(bal)} ${cur}, less than the fee. ${getSome(cur)}`));
  return { node: h("div.idfeewrap", line, add), short: true, most, bal };
}

// A wallet short of the fee: how to get some, from what a person has (the
// node never asks anyone else for it, and the page links nowhere outside).
const getSome = (cur) => `Send it a little ${cur} from another wallet.`;

// Rule version 7's fee line for a change of the identity's: the most it can
// cost and who pays it, as the draft says (feePayer): "Paid from your
// identity's leftover" or "Paid by wallet 0x1234…abcd". Before a draft
// says, the fee alone. When the payer can't cover it, Sign stays off.
function feeLine7(S, A, form, most) {
  const F = flow(S), cur = curOf(S);
  if (!digits(most)) return { node: most === "?" ? null : h("p.idfee", tr("Fee: working it out…")), short: false, most: null, bal: null };
  const info = draftInfo(S, A, form);
  const fp = (info && info.feePayer) || (form.held ? payerFrom(form.held) : null) || null;
  const fee = `Fee: up to ${feeAmount(most, true)} ${cur}.`;
  if (!fp) return { node: h("p.idfee", fee), short: false, most, bal: null };
  const bal = balanceOf(S, A, fp.account);
  // the payer holds the reservation (fees.rs cover); the identity pays a
  // transfer's amount from the same leftover, a wallet the fee alone
  const reserve = reserveOf(most, info ? info.worst : null) || BigInt(most);
  const need = reserve + (fp.kind === "identity" ? form.amount || 0n : 0n);
  const short = digits(bal) && BigInt(bal) < need;
  const who = fp.kind === "identity" ? ["Paid from what's left in your identity"] : ["Paid by wallet ", mono(fp.account)];
  const line = h("p.idfee", `${fee} `, who, digits(bal) && !short ? ` (${amount(bal)})` : "", ".");
  if (!short) return { node: line, short: false, most, bal, payer: fp };
  const why = fp.kind === "identity" ? tr`Your identity has ${amount(bal)} ${cur} left, less than this needs.` : [mono(fp.account), tr` holds ${amount(bal)} ${cur}, less than the fee. ${getSome(cur)}`];
  return { node: h("div.idfeewrap", line, h("div.fnote.bad", icon("alert", "g"), h("span", why))), short: true, most, bal, payer: fp };
}

// ---------------------------------------------------------------- the forms
// Each form: { fields, ready, blocked (nothing can be signed: no fee, no
// card), spec() (the change: op, principal, signer, body, validMs; a
// join's roles), check() (what to check in the wallet), who (the
// connected wallet's line), payer ({ kind, account }: whose balance pays
// the fee), probe() (a draft request for the fee) }.
function formFor(S, A, id, path) {
  const F = flow(S), f = F.form || (F.form = {});
  const busy = isBusy(F) || F.phase === "second";
  const acct = lc(F.account), name = F.wallet.info.name || "your wallet";
  const field = (label, extra, input, ...notes) => h("label.fld", h("span.fl", h("span.flname", label, busy ? icon("lock", "g lockmark") : null), extra || null), input, notes.map((n) => n || null));
  const note = (n) => (n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "ok" ? "checkc" : n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1])) : null);
  // one line: the address never breaks, its letters sized to the field (CSS)
  const addrInput = (key, label) => h("span", { class: `inp addr${busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", inputmode: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "0x…", value: f[key] || "", disabled: busy, "aria-label": label, oninput: (e) => { f[key] = e.target.value.replace(/\s+/g, ""); A.rerender(); } }));
  const C = { S, A, F, f, busy, acct, name, field, note, addrInput };
  const p = id ? id.principalId : null;
  const member = (ok) => ({ ok, words: ok ? tr("A wallet in this identity, so it can sign.") : [tr("It isn't in this identity. Switch in "), name, " to one of its wallets: ", listOf(id.wallets), "."] });
  if (path === "/identity/create" || path === "/identity/handle") {
    const create = path === "/identity/create";
    // rule version 8: an identity starts without a handle (the chain refuses
    // one at creation), and claims one after, when the chain allows it
    const bare = create && rulesV8(S.chain);
    const hc = create ? null : claimOf(S, A, id);
    if (!create && hc === undefined) {
      return { fields: h("div.card.sendcard", note(["dim", tr("Checking whether this identity can claim a handle now…")])), ready: false, blocked: true, who: member(inIdentity(id, acct)), spec: () => null };
    }
    const why = claimWhy(hc);
    if (why) {
      return { fields: h("div.card.sendcard", note(["bad", why]), h("div.btns.mt16", btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" }))), ready: false, blocked: true, who: member(inIdentity(id, acct)), spec: () => null };
    }
    const typed = String(f.handle || "");
    // Keep legacy case-insensitive regular names. Only the initial T of a
    // test claim may be uppercase. Never strip a malformed suffix or prefix.
    const hd = bare ? "" : typed.includes("-") ? typed.replace(/^T-/, "t-") : typed.trim().toLowerCase();
    const test = isTestHandle(hd);
    const st = hd ? handleState(S, A, hd, id, hc) : null;
    // the draft's word on TDH the node can't check now: the chain checks it
    // when the claim runs (handleClaimTdh), or the claim's own field says so
    const atRun = !create && !test && ((F.draft && typeof F.draft.handleClaimTdh === "string" && F.draft.handleClaimTdh) || (F.pre && F.pre.claimTdh) || (hc && hc.reason === "tdh_unchecked" ? TDH_AT_RUN : hc?.reason === "level_unchecked" ? LEVEL_AT_RUN : null));
    // bare: nothing to fill in; the lede says it starts without a handle
    const fields = bare ? null : h("div.card.sendcard",
      hasLevelRules(hc) ? h("p.cap.m0", handleWait(hc.claimWaitDays)) : null,
      atRun ? note(["dim", atRun]) : null,
      field(create ? tr("Handle") : tr("New handle"), create ? h("span", tr("Optional")) : id && id.handle ? h("span", tr`Current: ${displayHandle(id.handle)}`) : null,
        h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v", { type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: hasLevelRules(hc) && !hc.eligible ? "T-your_handle" : "your_handle", dir: "ltr", maxlength: hasLevelRules(hc) ? null : "15", value: f.handle || "", disabled: busy, "aria-label": create ? tr("Handle") : tr("New handle"), oninput: (e) => { f.handle = e.target.value; A.rerender(); } })),
        note(st)),
      !create && id && id.handle ? h("p.cap.m0", opsOpen(S, EXTRAS_OP) ? giveUpWords(id.handle, id, nodeNow(S), cooldownMs(S), whenHere) : tr("The old handle becomes available to others.")) : null);
    const me = lc(myWallet(S));
    const ready = create ? (!hd || (st && st[0] === "ok")) : !!(st && st[0] === "ok");
    const spec = () => (create
      ? { op: "IDENTITY_CREATE", principal: null, signer: acct, body: createBody(hd), request: { legacyId: null, handle: hd, profileDocCid: "0x" } }
      : { op: "HANDLE_CLAIM", principal: p, signer: acct, body: { handle: hd, expectedCurrent: (id && id.handle) || "" } });
    const what = create
      ? [hd ? tr`A new identity, ${hd}, with ` : tr("A new identity with "), mono(me), " as its first wallet."]
      : id && id.handle ? tr`${displayHandle(id.handle)} becomes ${displayHandle(hd)}.` : tr`This identity takes the handle ${displayHandle(hd)}.`;
    return {
      fields, ready, spec, what,
      who: create ? { ok: acct === me, words: acct === me ? tr("This validator's wallet. It becomes the identity's first wallet.") : [tr("Only this validator's wallet, "), mono(me), ", can create its identity here. Switch to it in ", name, "."] } : member(inIdentity(id, acct)),
      payer: create ? { kind: "wallet", account: acct } : { kind: "identity", account: p },
      probe: () => (create ? { opType: "IDENTITY_CREATE", principal: null, signer: acct, body: { legacyId: null, handle: "", profileDocCid: "0x" } } : { opType: "HANDLE_CLAIM", principal: p, signer: acct, body: { handle: feeHandle(hd, hc), expectedCurrent: (id && id.handle) || "" } }),
      check: () => checkCard(S, create ? [["handle", hd || "(empty)", hd ? "the identity's handle" : "no handle yet"]] : [["handle", hd, "the new handle"], ["expectedCurrent", (id && id.handle) || "(empty)", "the handle now"]]),
    };
  }
  if (path === "/identity/wallets/add") return addWalletForm(C, id);
  if (path === "/identity/wallets/remove") {
    const w = F.target;
    const R = removalWords(S, id, w);
    // the leaving wallet's own managers; the identity's and the other
    // wallets' are in managersNote's list below
    const fr = freedCard(S, A, w, busy, { ownOnly: true });
    // another wallet of the identity connected: it can leave in this one's place
    const instead = !busy && !!acct && !same(acct, w) && inIdentity(id, acct);
    const fields = h("div.card.sendcard",
      h("div.idtarget", h("span.label", tr("Leaving")), h("div.idfull", fullAddr(w)),
        instead ? h("p.small", tr("The connected wallet, "), mono(acct), ", is in this identity too. ",
          h("button.linkbtn", { type: "button", onclick: () => { Object.assign(F, { target: lc(acct), draft: null, msg: null }); A.rerender(); } }, tr("Leave with it instead"))) : null),
      h("div.idwarn", h("p.statehead", icon("alert", "g"), h("span", tr`It can't join or create another identity until ${whenHere(sec(nodeNow(S) + rejoinMs(S)))}.`)),
        h("p.small", tr("It can come back to this identity at any time. Its own balance stays with it.")),
        R.map((x) => h("p.small", x))),
      // removing another wallet isn't offered yet: the page's coming row
      h("div.idp-coming", h("span", tr("Remove a wallet")), h("span.idp-tag", tr("Coming"))),
      fr.node);
    // only the wallet leaving signs: no other is ever drafted (0x2112 REMOVE_NOT_SELF)
    const self = !!w && same(acct, w);
    // the identity's last wallet never leaves (0x2110 LAST_WALLET): nothing to sign
    const last = (id.wallets || []).length < 2;
    // its leaving ends the signing rules: the managers it would free first
    const M = managersNote(S, A, F, id, w, "then the wallet leaves");
    return {
      fields: last ? h("div.card.sendcard", h("div.idtarget", h("span.label", tr("Leaving")), h("div.idfull", fullAddr(w))), note(["bad", LAST])) : [fields, M.node],
      ready: !last && M.ready && !fr.pending, blocked: last, payer: { kind: "identity", account: p },
      before: () => (M.rows.length ? revokeManagers(S, A, F, p, acct, M.rows) : true),
      what: [mono(w), ` leaves ${displayHandle(id.handle) || "this identity"}.`],
      who: { ok: self, words: self ? tr("The wallet leaving, so it can sign.") : [tr("Only the wallet leaving, "), mono(w), ", can sign this. Switch to it in ", name, "."] },
      spec: () => ({ op: "IDENTITY_REMOVE", principal: p, signer: acct, body: { wallet: lc(w) } }),
      // the fee of the leaving wallet's own removal, whichever wallet is connected
      probe: () => ({ opType: "IDENTITY_REMOVE", principal: p, signer: lc(w), body: { wallet: lc(w) } }),
      check: () => checkCard(S, [["wallet", tail4(w), "the wallet leaving", true]]),
    };
  }
  if (path === "/identity/delegations/add") return delegationForm(C, id, member);
  if (path === "/identity/delegations/revoke") {
    const r = F.target;
    const fields = h("div.card.sendcard", h("dl.kv",
      h("dt", tr("Use")), h("dd", useCaseName(r.useCase)),
      h("dt", tr("Collection")), h("dd", collectionWords(r)),
      h("dt", tr("Delegate")), h("dd", mono(r.delegate)),
      h("dt", tr("Until")), h("dd", expiryWords(r)),
      h("dt", tr("Covers")), h("dd", coversWords(r)),
      r.source === "imported" ? [h("dt", tr("From")), h("dd", tr("NFTDelegation"))] : null));
    return {
      fields, ready: true, who: member(inIdentity(id, acct)), payer: { kind: "identity", account: p },
      what: [tr`The ${useCaseName(r.useCase)} delegation to `, mono(r.delegate), tr` ends for ${r.scope === "identity" ? "every wallet in this identity" : short(r.holder)}.`],
      spec: () => ({ op: "DELEGATION_REVOKE", principal: p, signer: acct, body: revokeBody(r) }),
      probe: () => ({ opType: "DELEGATION_REVOKE", principal: p, signer: acct, body: revokeBody(r) }),
      check: () => checkCard(S, [["useCase", String(r.useCase), useCaseName(r.useCase)], ["collection", tail4(r.collection), collectionName(r.collection), true], ["delegate", tail4(r.delegate), "the delegate", true]]),
    };
  }
  if (path === "/identity/fund") return fundForm(C, id);
  if (path === RATE_PATH) return rateForm(C, id, member);
  if (path === MOVE_PATH) return moveForm(C, id, member);
  if (path === DETAIL_PATH) return detailForm(C, id, member);
  if (path === DETAIL_REMOVE_PATH) return detailRemoveForm(C, id, member);
  if (path === MERGE_PATH) return mergeForm(C, id);
  if (path === MERGE_STEP_PATH) return mergeStepForm(C, id);
  if (EXTRAS_PATHS.includes(path)) {
    const E = { ...C, X: extrasHelpers(S, A, member) };
    const forms = { [RELEASE_PATH]: releaseForm, [HANDLE_BACK_PATH]: handleBackForm, [EXIT_PATH]: exitForm, [MANAGER_PATH]: managerForm, [MANAGED_SET_PATH]: managedSetForm, [MANAGED_REVOKE_PATH]: managedRevokeForm, [REFUSE_PATH]: refuseForm };
    return forms[path](E, id);
  }
  if (PTDH_PATHS.includes(path)) {
    const P = { ...C, X: ptdhHelpers(S, A, member) };
    return path === LEND_PATH ? lendForm(P, id) : path === TAKE_BACK_PATH ? takeBackForm(P, id) : path === END_PATH ? endForm(P, id) : rateLentForm(P, id);
  }
  return { fields: null, ready: false, spec: () => null };
}

// ---------------------------------------------------------------- details (rule version 10)
// A screen that can't be used: one line, and the way back.
const shutForm = (C, words, who) => ({ fields: h("div.card.sendcard", C.note(["dim", words]), h("div.btns.mt16", btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" }))), ready: false, blocked: true, who, spec: () => null });

// A detail added, or one chosen on Identity changed: its kind (fixed when
// it is changed), its words and, for another link, its label. The words
// go to this computer's store with a fresh nonce when Sign is pressed; the
// change carries their code, the slot and the slot's version.
function detailForm(C, id, member) {
  const { S, A, f, busy, acct, field, note } = C;
  const p = id.principalId;
  const who = member(inIdentity(id, acct));
  if (!detailsOpen(S.idv.ops)) return shutForm(C, tr("Details open with a chain update."), who);
  const rows = detailRows(S.idv);
  if (!rows) return shutForm(C, tr("Reading your details…"), who);
  const old = editing(S);
  const row = old ? rows.find((r) => Number(r.slot) === Number(old.slot)) : null;
  if (old && !row) return shutForm(C, tr("That detail isn't there any more."), who);
  const slot = row ? Number(row.slot) : D.freeSlot(rows, pendingSlots(S, p, nodeNow(S)));
  if (slot === null) return shutForm(C, tr("An identity holds at most 64 details. Remove one first."), who);
  const version = row ? Number(row.version) : 0;
  // its kind: the row's when it is changed, else the one chosen
  const t = row ? row.t : D.typeOf(f.type);
  if (row && !t) return shutForm(C, tr("This page can't change that kind of detail. You can remove it on Identity."), who);
  // a changed one starts from its words, when this computer has them
  if (row && f.value === undefined && row.shown.state === "ok") { f.value = row.shown.value; if (row.shown.label) f.label = row.shown.label; }
  const val = t ? D.valueOf(t, f.value) : null;
  const lab = t && t.label ? D.labelOf(f.label) : null;
  const value = val && val.value != null ? val.value : null;
  const label = t && t.label ? (lab && lab.value != null ? lab.value : null) : null;
  const same_ = row && row.shown.state === "ok" && value === row.shown.value && (label || null) === (row.shown.label || null);
  const vn = val && val.problem ? ["bad", val.problem] : same_ ? ["bad", "That's what it says now."] : null;
  const ln = lab && lab.problem ? ["bad", lab.problem] : null;
  // a fresh nonce for every document: a new one whenever the words change
  const key = t && value != null ? JSON.stringify([t.code, value, label]) : null;
  if (key && f.nonceFor !== key) { f.nonce = D.freshNonce(); f.nonceFor = key; }
  const bytes = key ? D.docBytes(t.code, value, label) : null;
  const hash = bytes ? D.commitment(f.nonce, bytes) : null;
  const options = D.GROUPS.map((g) => h("optgroup", { label: g.label }, D.TYPES.filter((x) => x.group === g.key).map((x) => h("option", { value: String(x.code), selected: t && t.code === x.code }, x.name))));
  const kind = row
    ? h("div.idtarget", h("span.label", tr("Kind")), h("div.idfull", t.name))
    : field(tr("Kind"), null, h("span", { class: `inp idsel${busy ? " locked" : ""}` }, h("select.v", { disabled: busy, "aria-label": tr("Kind"), onchange: (e) => { f.type = e.target.value; A.rerender(); } },
      h("option", { value: "", selected: !t }, "Choose what to add"), options)));
  const input = !t ? null : t.kind === "about"
    ? h("span", { class: `inp${busy ? " locked" : ""}` }, h("textarea.v", { rows: "5", maxlength: String(D.MOST.about), placeholder: t.hint, disabled: busy, "aria-label": t.name, oninput: (e) => { f.value = e.target.value; A.rerender(); } }, f.value || ""))
    : h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v", { type: t.kind === "email" ? "email" : t.kind === "phone" ? "tel" : "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: t.hint, value: f.value || "", disabled: busy, "aria-label": t.name, oninput: (e) => { f.value = e.target.value; A.rerender(); } }));
  const fields = h("div.card.sendcard", kind,
    t && t.label ? field(tr("Label"), h("span", tr("Up to 40 characters")), h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v", { type: "text", autocomplete: "off", placeholder: tr("What the link is"), value: f.label || "", disabled: busy, "aria-label": tr("Label"), oninput: (e) => { f.label = e.target.value; A.rerender(); } })), note(ln)) : null,
    t ? field(t.kind === "about" ? tr("Text") : t.kind === "link" || t.kind === "web" ? tr("Address") : t.name, null, input, note(vn)) : null,
    row && row.shown.state !== "ok" ? note(["dim", row.shown.state === "mismatch" ? tr("The words this computer had for it don't match the chain's, so start from empty.") : tr("This computer doesn't have its words, so start from empty.")]) : null,
    h("p.cap.m0", DETAIL_SEEN));
  const ready = !!(t && value != null && !vn && (!t.label || (label && !ln)) && hash);
  const name = t ? D.detailName(t, label) : "";
  const noun = t ? (t.label && label ? `${label} link` : t.noun) : "";
  return {
    fields, ready, who, payer: { kind: "identity", account: p },
    what: ready ? (row ? tr`Your ${noun} changes on your identity.` : tr`Your ${noun} goes on your identity.`) : null,
    spec: () => ({ op: "PROFILE_STATEMENT_SET", principal: p, signer: acct, body: { slot, expectedVersion: version, type: t.code, contentHash: hash }, doc: { nonce: f.nonce, bytes }, detail: { name, old: row ? lc(row.contentHash) : null } }),
    probe: () => ({ opType: "PROFILE_STATEMENT_SET", principal: p, signer: acct, body: { slot, expectedVersion: version, type: t ? t.code : 1, contentHash: hash || "0x" + "11".repeat(32) } }),
    check: () => checkCard(S, [
      ["slot", String(slot), "its place on your identity, 1 to 64"],
      ["expectedVersion", String(version), version ? "the version it replaces" : "an empty place"],
      ["type", t ? String(t.code) : "…", t ? name : null],
      ["contentHash", hash ? tail4(hash) : "…", "the code for these words", true],
    ]),
  };
}

// A detail chosen on Identity, taken off: the slot and its version. Once
// that is final, this computer deletes the words (the change's page).
function detailRemoveForm(C, id, member) {
  const { S, acct } = C;
  const p = id.principalId;
  const who = member(inIdentity(id, acct));
  const rows = detailRows(S.idv) || [];
  const old = editing(S);
  const row = rows.find((r) => Number(r.slot) === Number(old.slot) && same(r.contentHash, old.contentHash));
  if (!row) return shutForm(C, tr("That detail isn't there any more."), who);
  const name = D.detailName(row.t, row.shown.label, row.type);
  const fields = h("div.card.sendcard", h("dl.kv", h("dt", tr("Detail")), h("dd", name), h("dt", tr("Says")), h("dd", detailValue(row))),
    h("p.cap.m0", tr("Once the chain has it for good, this computer deletes its words.")));
  return {
    fields, ready: true, who, payer: { kind: "identity", account: p },
    what: tr`${name} comes off your identity.`,
    spec: () => ({ op: "PROFILE_STATEMENT_REMOVE", principal: p, signer: acct, body: { slot: Number(row.slot), expectedVersion: Number(row.version) }, detail: { name, old: lc(row.contentHash) } }),
    probe: () => ({ opType: "PROFILE_STATEMENT_REMOVE", principal: p, signer: acct, body: { slot: Number(row.slot), expectedVersion: Number(row.version) } }),
    check: () => checkCard(S, [["slot", String(row.slot), "its place on your identity"], ["expectedVersion", String(row.version), "its version now"]]),
  };
}

// A slot a new detail from any tab of this browser is on its way to: not
// free until the chain shows it there or the change can no longer go out.
// { slot: until (ms) } per identity in localStorage, so every tab sees it
// (this tab's memory when storage is off); a hold past its time is dropped.
const SLOTS_KEY = "validator.identity.slots.";
const live = (until, now) => Number(until) + 180000 > now;
function slotsHeld(S, p) {
  try { return JSON.parse(window.localStorage.getItem(SLOTS_KEY + p) || "{}") || {}; } catch (_) { return { ...((S.idSlots || {})[p] || {}) }; }
}
function setSlots(S, p, held) {
  for (const k of Object.keys(held)) if (!live(held[k], nodeNow(S))) delete held[k];
  (S.idSlots || (S.idSlots = {}))[p] = held;
  try { if (Object.keys(held).length) window.localStorage.setItem(SLOTS_KEY + p, JSON.stringify(held)); else window.localStorage.removeItem(SLOTS_KEY + p); } catch (_) { /* storage off: this tab's memory only */ }
}
const holdSlot = (S, principal, slot, until) => setSlots(S, lc(principal), { ...slotsHeld(S, lc(principal)), [String(slot)]: Number(until) });
function dropSlot(S, principal, slot) {
  const held = slotsHeld(S, lc(principal));
  delete held[String(slot)];
  setSlots(S, lc(principal), held);
}
// The slots of identity `principal` a new detail from this browser is on its way to.
export const pendingSlots = (S, principal, now) => Object.entries(slotsHeld(S, lc(principal))).filter(([, until]) => live(until, now)).map(([slot]) => Number(slot));

// The store's own reason for a refusal (its error's message), in place of
// "try again": a full store says how many it keeps and what to remove.
const storeWords = (e) => {
  const m = e && e.data && e.data.error && typeof e.data.error.message === "string" ? e.data.error.message : "";
  return m && !/^0x[0-9a-fA-F]{4} /.test(m) ? m : null;
};

// ---------------------------------------------------------------- merges (rule version 10)
// A merge's draft, held while every wallet of both identities signs it,
// in this tab: { txId, principal, from, keepHandle, unsigned, typedData,
// rows ([{ role, signer }], the draft's signature list), sigs ({ wallet:
// signature }), until (ms), feePayer, merge (the draft's reserve figures),
// names ({ p, q }), warn (the lines it was started with) }. Kept in
// sessionStorage under the txId.
export function holdMerge(S, rec) {
  flow(S).mergeHold = rec;
  try { window.sessionStorage.setItem(`${MERGE_KEY}.${lc(rec.txId)}`, JSON.stringify(rec)); window.sessionStorage.setItem(MERGE_KEY, lc(rec.txId)); } catch (_) { /* storage off: this tab's memory only */ }
}
// The held merge of identity `principal` (either side), until it expires.
export function heldMergeOf(S, principal, now) {
  const F = flow(S);
  let rec = F.mergeHold;
  if (!rec) {
    try { const k = window.sessionStorage.getItem(MERGE_KEY); rec = k ? JSON.parse(window.sessionStorage.getItem(`${MERGE_KEY}.${k}`) || "null") : null; } catch (_) { rec = null; }
  }
  if (!rec || typeof rec !== "object" || !rec.typedData || !Array.isArray(rec.rows) || !rec.sigs || !(Number(rec.until) > now)) return null;
  if (principal && !same(rec.principal, principal) && !same(rec.from, principal)) return null;
  F.mergeHold = rec;
  return rec;
}
export function dropMerge(S) {
  const F = flow(S), rec = F.mergeHold;
  F.mergeHold = null;
  try {
    const k = window.sessionStorage.getItem(MERGE_KEY) || (rec ? lc(rec.txId) : null);
    if (k) window.sessionStorage.removeItem(`${MERGE_KEY}.${k}`);
    window.sessionStorage.removeItem(MERGE_KEY);
  } catch (_) { /* storage off */ }
}
// The wallets that still have to sign a held merge, in the draft's order.
export const mergeMissing = (rec) => rec.rows.map((r) => lc(r.signer)).filter((w) => !rec.sigs[w]);
// An identity in a sentence: its handle, else the start and end of its ID.
const idName = (x) => (x && x.handle ? `@${displayHandle(x.handle)}` : x ? short(x.principalId) : "");
// What this validator knows of a wallet (GET /api/v1/account/{a}):
// whether it is a contract, such as a Safe. Undefined while asked, null
// when the node can't say.
// A wallet's own signing rules as the wallet screens read them
// (wallet-api.js readWallet: { known, policy, lock, pending, ... }), kept
// a minute; undefined while asked.
function walletRulesOf(S, A, a) {
  return asked(S, A, `wr:${lc(a)}`, () => readWallet(a), 60000);
}
// Whether a merge's later entry, signed by its wallet's own key, passes its
// wallet's own rules in force (P61 rule version 10 under wallet rules, step
// 9's test of a wallet with a policy): its key a member that is no helper
// (else 0x0205), and alone meeting the POLICY part (else 0x2212, both
// refused at no cost); and the wallet not locked, which this page doesn't
// ask to sign a merge, saying where its lock ends: Wallet's lock page when
// it is this computer's wallet (`mine`), else Wallet on the computer that
// holds it. Null when it passes or has no rules; else the words.
function ownKeyStop(r, w, now, mine) {
  const pol = r && r.policy;
  if (!pol || !Array.isArray(pol.members) || !Array.isArray(pol.nodes)) return null;
  const i = pol.members.findIndex((x) => x && wordAddress(x.id) === lc(w));
  if (i < 0 || i >= 16 || isHelper(pol.members[i].kind) || !meets(pol, POLICY, new Set([i]))) return mergeRuleWords(w);
  if (!lockState(r.lock, r.pending && r.pending.kind === "recovery" ? r.pending : null, now).locked) return null;
  return same(w, mine)
    ? [tr`${short(w)} is locked. If this merge is yours, end its lock first on `, h("a", { href: "/wallet/lock", "data-nav": "" }, tr("Wallet's lock page")), ". Nothing was sent."]
    : tr`${short(w)} is locked. If this merge is yours, end its lock first, under Wallet on the computer that holds it. Nothing was sent.`;
}
// This computer's wallet as the wallet screens hold it (Wallet's first,
// wallet-api.js loadMemory), or null.
const myWalletOf = (S) => { const m = (wlIsPicked(S) && S.wl.mem) || loadMemory(S); const w = m && Array.isArray(m.wallets) ? m.wallets[0] : null; return w && w.address ? lc(w.address) : null; };
function walletKind(S, A, a) {
  return asked(S, A, `wk:${lc(a)}`, () => answerOf(`/api/v1/account/${lc(a)}?missing=null`).then((r) => (r.status === 200 && r.body && typeof r.body === "object" ? r.body : null)), 300000);
}
// An amount with every digit it has, at least two decimals: a merge's
// figures are small, and rounding would hide them.
const exactAmount = (x) => amount(String(x), { dp: 18 }).replace(/(\.\d\d\d*?)0+$/, "$1");
// The money a merge holds at the start, in words: the reserve, its steps
// and what one is worth, from the draft's figures ({ units, unitFee,
// reserve, payer }).
export function reserveWords(m, cur) {
  if (!m || !digits(String(m.reserve)) || !digits(String(m.units)) || !digits(String(m.unitFee))) return null;
  const n = Number(m.units);
  return [tr`${exactAmount(m.reserve)} ${cur} is held from `, mono(m.payer),
    tr` at the start: ${n.toLocaleString("en-US")} ${n === 1 ? "step" : "steps"} of work at ${exactAmount(m.unitFee)} each, at most. What the merge doesn't use goes back to that wallet.`];
}
// The merge's own lines, before anything is signed: it can't be undone,
// which identity stays, what moves, which handle is released, and where
// the money left in the one that ends goes (`cur` the chain's currency).
// The handle that doesn't stay is released when the merge ends: the one
// that ends gives up its own, or, when the one that stays takes that
// (keep), the old handle of the one that stays, which it holds from the
// start. After the chain's wait anyone can claim it.
export function mergeWarning(P, Q, keep, cur = "$fake6529") {
  const lines = [tr`A merge can't be undone. ${idName(P)} stays. ${idName(Q)} ends, and its wallets and its ratings move to ${idName(P)}.`];
  if (keep && Q.handle) lines.push(`${idName(P)} takes the handle @${displayHandle(Q.handle)}.`);
  const gone = keep ? (Q.handle ? P.handle : null) : Q.handle;
  if (gone) lines.push(`The handle @${displayHandle(gone)} is released: after a wait, anyone can claim it. You can't get it back.`);
  if (Q.anchor) lines.push(tr`Any ${cur} left in ${idName(Q)} itself goes to its main wallet, ${short(Q.anchor)}.`);
  return lines.join(" ");
}

// A side under an identity policy (from rule version 9) signs a merge by
// its POLICY rule, as the identity read gives it (`policy`: { members,
// signs }): a tree of { wallet }, { all: [..] }, { any: [..] } and
// { atLeast: k, of: [..] }. Its signers are a set of its members the rule
// takes, and needs whole (CHAIN-SPEC 1.9's minimal-set rule).
export const policyOf = (x) => (x && x.policy && x.policy.signs && Array.isArray(x.policy.members) ? x.policy : null);
const kidsOf = (n) => (n && (n.all || n.any || n.of)) || [];
// Whether the wallets in `set` (lowercase) make rule node `n` true.
export function ruleMet(n, set) {
  if (!n || typeof n !== "object") return false;
  if (typeof n.wallet === "string") return set.has(lc(n.wallet));
  const met = kidsOf(n).filter((k) => ruleMet(k, set)).length;
  if (Array.isArray(n.all)) return n.all.length > 0 && met === n.all.length;
  if (Array.isArray(n.any)) return met >= 1;
  if (Array.isArray(n.of)) return Number(n.atLeast) >= 1 && met >= Number(n.atLeast);
  return false;
}
// True with the set, and false without any one wallet of it.
export const ruleNeedsAll = (n, set) => ruleMet(n, set) && [...set].every((w) => !ruleMet(n, new Set([...set].filter((x) => x !== w))));
// A rule that counts wallets: { need, of }; null for any other.
function ruleCount(n) {
  if (n && typeof n.wallet === "string") return { need: 1, of: 1 };
  const k = kidsOf(n);
  if (!k.length || !k.every((x) => x && typeof x.wallet === "string")) return null;
  return { need: Array.isArray(n.all) ? k.length : Array.isArray(n.any) ? 1 : Number(n.atLeast), of: k.length };
}
// The rule in words, after "Its rule:": "2 of 3 wallets", "all 3
// wallets", or its own rule over its wallets.
export function ruleWords(pol) {
  const c = ruleCount(pol.signs);
  const n = pol.members.filter((w) => typeof w === "string").length;
  if (!c) return tr`its own rule over ${n} ${n === 1 ? "wallet" : "wallets"}`;
  return c.need === c.of ? (c.of === 1 ? "1 wallet" : `all ${c.of} wallets`) : tr`${c.need} of ${c.of} wallets`;
}
// A set the rule takes and needs whole, from the wallets in `order`, the
// ones to keep first: all of them, then each from the end left out while
// the rule still holds. A rule only grows with more wallets, so what is
// left is needed whole. Null when even all of them don't meet it.
export function ruleSet(n, order) {
  let set = [...new Set(order.map(lc))];
  if (!ruleMet(n, new Set(set))) return null;
  for (let i = set.length - 1; i >= 0; i--) {
    const less = set.filter((_, j) => j !== i);
    if (ruleMet(n, new Set(less))) set = less;
  }
  return set;
}

function mergeForm(C, id) {
  const { S, A, f, busy, acct, name, field, note } = C;
  const cur = curOf(S);
  const where = inIdentity(id, acct) ? "A wallet of this identity." : "Not a wallet of this identity.";
  if (!mergesOpen(S.idv.ops)) return shutForm(C, tr("Merging opens with a chain update."), { ok: true, words: where });
  if (id.merge) return shutForm(C, tr("A merge into this identity has started. Finish it before you start another."), { ok: true, words: where });
  const held = heldMergeOf(S, id.principalId, nodeNow(S));
  if (held) return mergeCollect(C, held);
  const input = h("span", { class: `inp${f.who && targetOf(f.who) && targetOf(f.who).kind !== "handle" ? " addr" : ""}${busy ? " locked" : ""}` }, h(`input.v${f.who && targetOf(f.who) && targetOf(f.who).kind !== "handle" ? ".mono" : ""}`, { type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: tr("A handle, a wallet or an ID"), value: f.who || "", disabled: busy, "aria-label": tr("The other identity"), oninput: (e) => { f.who = e.target.value; A.rerender(); } }));
  const chip = (key, value, label, dflt) => h("button", { type: "button", class: `idchip${(f[key] || dflt) === value ? " on" : ""}`, "aria-pressed": (f[key] || dflt) === value ? "true" : "false", disabled: busy, onclick: () => { f[key] = value; A.rerender(); } }, label);
  // the other identity
  const t = targetOf(f.who, levelHandles(S.chain));
  let other = null, tn = null;
  if (t && t.problem) tn = ["bad", t.problem];
  else if (t) {
    const v = targetIdentity(S, A, t);
    if (v === undefined) tn = ["dim", "Checking…"];
    else if (v === "?") tn = ["dim", "This validator didn't say whose that is. Try again in a moment."];
    else if (!v) tn = ["bad", t.kind === "handle" ? tr`No identity has the handle ${displayHandle(t.key)}.` : t.kind === "wallet" ? "That wallet isn't in an identity." : "No identity has that ID."];
    else if (same(v.principalId, id.principalId)) tn = ["bad", "That's this identity. Name the other one."];
    else if (v.kind !== "person") tn = ["bad", "That's a shared account. Only a person's identities merge."];
    else if (v.status !== "active") tn = ["bad", "That identity can't merge now."];
    else if (v.merge) tn = ["bad", "A merge into that identity has started. It has to finish first."];
    else { other = v; tn = ["ok", [h("b", idName(v)), `, ${v.wallets.length} ${v.wallets.length === 1 ? "wallet" : "wallets"}.`]]; }
  }
  const stays = f.stays === "other" ? "other" : "mine";
  const P = other ? (stays === "mine" ? id : other) : null, Q = other ? (stays === "mine" ? other : id) : null;
  // the handle: the one that stays keeps its own, or takes the other's
  const keep = P && Q && Q.handle && f.handle === "q" ? 1 : 0;
  const all = P && Q ? [...P.wallets, ...Q.wallets].map(lc) : [];
  // past the node's most, else past 16 with no number said (lib.js walletStop)
  const cap = walletCap(S);
  const full = all.length > walletStop(S) ? `Together they have ${all.length} wallets. ${cap != null ? `An identity holds at most ${cap}.` : WORDS.IDENTITY_FULL}` : null;
  const me = lc(myWallet(S));
  // a side under an identity policy: the wallets that sign for it, as the
  // person picks them (f.sign, by identity), at first a set its rule takes
  // with the connected wallet and this validator's kept first
  const pick = f.sign || (f.sign = {});
  const picked = (x) => {
    const pol = policyOf(x), k = lc(x.principalId);
    if (!pol) return null;
    const ms = pol.members.filter((w) => typeof w === "string").map(lc);
    if (!Array.isArray(pick[k])) pick[k] = ruleSet(pol.signs, [acct, me, ...ms].filter((w) => w && ms.includes(lc(w)))) || [];
    return pick[k].filter((w) => ms.includes(w));
  };
  const signsOk = (x) => !policyOf(x) || ruleNeedsAll(policyOf(x).signs, new Set(picked(x)));
  const pickP = P ? picked(P) : null, pickQ = Q ? picked(Q) : null;
  // entry 0, a wallet of the one that stays: the connected wallet when it
  // is one, else this validator's, else its primary; under a policy, one
  // of the wallets picked for it. It puts down the money held at the start
  // and gets back what isn't used.
  const firstOf = (ok) => (ok(acct) ? lc(acct) : ok(me) ? me : null);
  const first = !P ? null : pickP ? firstOf((w) => w && pickP.includes(lc(w))) || pickP[0] || null
    : firstOf((w) => w && inIdentity(P, w)) || lc(P.primary && inIdentity(P, P.primary) ? P.primary : P.wallets[0]);
  // the wallets that sign: every wallet of a side with no policy, the
  // picked ones of a side with one
  const signing = P && Q ? [...(pickP || P.wallets), ...(pickQ || Q.wallets)].map(lc) : [];
  // a vault (a contract wallet, such as a Safe) can't sign here yet
  const kinds = signing.map((w) => [w, walletKind(S, A, w)]);
  const vaults = kinds.filter(([, k]) => k && k.is_contract).map(([w]) => w);
  const unsure = kinds.some(([, k]) => k === null);
  const checking = kinds.some(([, k]) => k === undefined);
  const vaultWords = vaults.length ? [mono(vaults[0]), vaults.length > 1 ? ` and ${vaults.length - 1} more` : "", " can't sign here: it is a vault, such as a Safe. Vaults can't sign on the 6529 chain yet, so these identities can't merge yet."] : null;
  // under wallet rules each wallet after the first signs with its own key,
  // so one with its own rules in force takes part only when that key alone
  // meets them for this change (ownKeyStop): read for each before any
  // draft, and a merge the chain would refuse is never drafted. The first
  // wallet signs as its own rules say (the draft's reading).
  const walletRules = opsOpen(S, "WALLET_LOCK");
  const owns = walletRules && first ? signing.filter((w) => w !== first).map((w) => [w, walletRulesOf(S, A, w)]) : [];
  const rulesChecking = owns.some(([, r]) => r === undefined);
  const rulesUnread = owns.some(([, r]) => r && r.failed);
  const mine = owns.length ? myWalletOf(S) : null;
  const ruleStop = owns.map(([w, r]) => (r ? ownKeyStop(r, w, nodeNow(S), mine) : null)).find(Boolean) || null;
  // the draft, made in the background once both are known: who signs, and
  // the money held at the start
  const lists = { ...(pickP ? { cosigners: pickP.filter((w) => w !== first).sort() } : {}), ...(pickQ ? { mergeSources: [...pickQ].sort() } : {}) };
  const req = P && Q && !full && first && signsOk(P) && signsOk(Q) ? { opType: "IDENTITY_MERGE", principal: lc(P.principalId), signer: first, body: { from: lc(Q.principalId), keepHandle: keep, maxUnits: "max" }, validForMs: JOIN_VALID_MS, ...lists } : null;
  const d = req && !vaults.length && !ruleStop && !rulesChecking && !rulesUnread ? asked(S, A, `md:${JSON.stringify(req)}`, () => postJson(DRAFT, req).then((r) => (r && r.data ? r.data : "?"))) : null;
  const drafted = d && typeof d === "object" ? d : null;
  const rows = drafted && Array.isArray(drafted.signatures) ? drafted.signatures : null;
  const m = drafted ? drafted.merge : null;
  // the most steps the start runs: the draft's, as many as the wallets
  // that sign leave room for (fewer with passkeys or policies)
  const mergeUnits = m && Number.isInteger(m.maxUnits) ? m.maxUnits : null;
  // the wallet that puts the money down holds it, and the fee too when it pays that
  const bal = m && m.payer ? balanceOf(S, A, m.payer) : null;
  const fp = drafted ? payerFrom(drafted) : null;
  const need = m && digits(String(m.reserve)) ? BigInt(m.reserve) + (fp && fp.kind === "wallet" && same(fp.account, m.payer) && drafted.fee ? reserveOf(drafted.fee.maxFee, drafted.fee.worst) || 0n : 0n) : null;
  const poor = need !== null && digits(bal) && BigInt(bal) < need ? [mono(m.payer), ` holds ${exactAmount(bal)} ${cur}, less than the ${exactAmount(need)} ${cur} this needs at the start.`] : null;
  const side = (x, word) => h("div", h("dt", word), h("dd", h("b", idName(x)), ` · ${x.wallets.length} ${x.wallets.length === 1 ? "wallet" : "wallets"}`));
  const signList = rows ? h("ul.idmsign", rows.map((r) => h("li", mono(r.signer), h("span.cap", ` ${inIdentity(P, r.signer) ? idName(P) : idName(Q)}${vaults.includes(lc(r.signer)) ? ", a vault" : ""}`)))) : null;
  // a side under a policy: its rule, and its wallets to pick from
  const picker = (x) => {
    const pol = policyOf(x);
    if (!pol) return null;
    const k = lc(x.principalId), set = new Set(picked(x)), c = ruleCount(pol.signs);
    const toggle = (w) => { pick[k] = set.has(w) ? [...set].filter((y) => y !== w) : [...set, w]; A.rerender(); };
    const met = ruleMet(pol.signs, set), whole = met && ruleNeedsAll(pol.signs, set);
    const problem = c ? (set.size < c.need ? tr`Pick ${c.need - set.size} more.` : set.size > c.need ? tr`Pick only ${c.need}. Its rule takes no more.` : null)
      : !met ? tr("These wallets don't meet its rule yet. Pick more.") : !whole ? tr("Its rule doesn't need all of these. Leave one out.") : null;
    return field(tr`Who signs for ${idName(x)}`, h("span", tr`Its rule: ${ruleWords(pol)}`),
      h("div.idchips", pol.members.filter((w) => typeof w === "string").map(lc).map((w) => h("button", { type: "button", class: `idchip mono${set.has(w) ? " on" : ""}`, "aria-pressed": set.has(w) ? "true" : "false", disabled: busy, onclick: () => toggle(w) }, short(w)))),
      note(problem ? ["bad", problem] : ["ok", tr`${set.size === 1 ? "This wallet signs" : `These ${set.size} wallets sign`} for ${idName(x)}.`]));
  };
  // who signs, in words: every wallet of a side with no policy, the picked ones of a side with one
  const signsWords = (x) => (policyOf(x) ? tr`The wallets you pick for ${idName(x)} sign, as its rule says.` : tr`Every wallet of ${idName(x)} signs.`);
  const signWords = P && Q ? (policyOf(P) || policyOf(Q)
    ? `${signsWords(P)} ${signsWords(Q)} If one that has to sign is lost, or can't sign in a browser, these identities can't merge yet.`
    : "Every wallet of both identities signs this change. If one is lost, or can't sign in a browser, these identities can't merge yet.") : null;
  const fields = h("div.card.sendcard",
    field(tr("The other identity"), null, input, note(tn), t && t.kind === "wallet" ? lowerNote(t.raw) : null),
    other ? field(tr("Which one stays"), null, h("div.idchips", chip("stays", "mine", tr`${idName(id)} stays`, "mine"), chip("stays", "other", tr`${idName(other)} stays`, "mine"))) : null,
    P && Q && Q.handle ? field(tr("Its handle"), null, h("div.idchips", P.handle ? chip("handle", "p", `Keep @${displayHandle(P.handle)}`, "p") : chip("handle", "p", tr("No handle"), "p"), chip("handle", "q", `Take @${displayHandle(Q.handle)}`, "p"))) : null,
    P && Q ? h("div.idwarn", h("p.statehead", icon("alert", "g"), h("span", mergeWarning(P, Q, keep, cur))),
      h("p.small", signWords)) : null,
    P && Q ? h("dl.kv.idmfacts", side(P, "Stays"), side(Q, "Ends")) : null,
    P && Q ? [picker(P), picker(Q)] : null,
    full ? note(["bad", full]) : vaultWords ? note(["bad", vaultWords]) : ruleStop ? note(["bad", ruleStop]) : null,
    rows ? [h("p.small.m0", tr`${rows.length} wallets sign:`), signList] : req && !vaults.length && !ruleStop ? note(["dim", rulesUnread ? tr("This validator couldn't read every wallet's own signing rules. Try again in a moment.") : d === "?" ? tr("This validator couldn't prepare the merge. Try again in a moment.") : tr("Getting the merge ready…")]) : null,
    m ? h("p.small", reserveWords(m, cur)) : null,
    poor ? note(["bad", poor]) : null,
    unsure && !vaults.length ? note(["dim", tr("This validator couldn't check every wallet. A vault, such as a Safe, can't sign yet.")]) : null);
  // nothing to sign yet: too many wallets, a vault, a wallet whose own
  // rules its key alone doesn't meet or that aren't read yet (nothing is
  // drafted for it, not even for the fee), a payer short of the money, or
  // a policy side whose picked wallets its rule doesn't take
  const blocked = !!(full || vaults.length || ruleStop || rulesChecking || rulesUnread || poor || !signsOk(P) || !signsOk(Q));
  const ready = !!(P && Q && rows && m && mergeUnits !== null && !checking && !blocked);
  return {
    fields, ready, blocked: !!(P && Q && blocked), noPre: true,
    who: { ok: true, words: rows && rows.some((r) => same(r.signer, acct)) ? tr("One of the wallets that sign.") : P ? [tr("Not one of the wallets that sign. After you start, switch in "), name, " to each of them."] : where },
    // the form's account; the fee line names the payer the draft gives (feeLine7)
    payer: P ? { kind: "identity", account: lc(P.principalId) } : null,
    maxFee: drafted && drafted.fee ? String(drafted.fee.maxFee) : null, held: drafted,
    what: ready ? tr`${idName(Q)} merges into ${idName(P)}.` : null,
    spec: () => ({ op: "IDENTITY_MERGE", principal: lc(P.principalId), signer: first, body: { ...req.body, maxUnits: mergeUnits }, validMs: JOIN_VALID_MS, ...lists, names: { p: idName(P), q: idName(Q) }, warn: mergeWarning(P, Q, keep, cur) }),
    probe: () => req,
    check: () => checkCard(S, [["from", Q ? tail4(Q.principalId) : "…", Q ? `${idName(Q)}, the identity that ends` : null, true], ["keepHandle", String(keep), keep ? `the identity that stays takes @${displayHandle(Q.handle)}` : "the identity that stays keeps its own handle"], ["maxUnits", mergeUnits === null ? "…" : String(mergeUnits), "the most steps it runs now"]]),
  };
}
// How many of a merge's steps a Finish runs: the chain's most, 48 (P61,
// "The bound of 48"). The start asks the draft for "max", the most its
// list of wallets leaves room for.
export const MERGE_UNITS = 48;

// A merge whose draft is held: each wallet signs the same draft, in any
// order; the change goes out once every one has.
function mergeCollect(C, held) {
  const { S, acct, name } = C;
  const missing = mergeMissing(held);
  const now = missing.includes(lc(acct));
  const cur = curOf(S);
  const rows = held.rows.map((r) => {
    const done = !!held.sigs[lc(r.signer)];
    return h(done ? "li.done" : "li", h("i", { class: `idt-node${done ? " prim" : " wait"}` }), mono(r.signer), h("span.cap", ` ${same(r.signer, acct) && !done ? "Connected. " : ""}${done ? "Signed" : NEEDS}`));
  });
  const fields = h("div.card.sendcard",
    h("p.statehead", icon("alert", "g"), h("span", held.warn || tr`A merge can't be undone. ${held.names.q} ends, and its wallets and ratings move to ${held.names.p}.`)),
    h("p.small.m0", tr`${held.rows.length - missing.length} of ${held.rows.length} wallets have signed. ${holdWords(held.until).replace("The other wallet", "Every wallet")}`),
    h("ul.idmsign", rows),
    held.merge ? h("p.small", reserveWords(held.merge, cur)) : null);
  return {
    fields, ready: true, collect: true, held, others: foundWallets(),
    what: tr`${held.names.q} merges into ${held.names.p} once every wallet signs.`,
    who: { ok: true, next: !now, words: now ? `${short(acct)}. It still has to sign.` : missing.length ? [tr("Next, switch in "), name, " to ", mono(missing[0]), missing.length > 1 ? tr` or one of the ${missing.length - 1} others` : "", "."] : tr("Every wallet has signed.") },
    payer: { kind: "identity", account: held.principal }, maxFee: String(held.typedData.message.header.maxFee),
    check: () => checkCard(S, [["from", tail4(held.from), `${held.names.q}, the identity that ends`, true], ["keepHandle", String(held.keepHandle), held.keepHandle ? "the identity that stays takes the other's handle" : "the identity that stays keeps its own handle"]]),
  };
}

// More of the merge into this identity run now (IDENTITY_MERGE_STEP): any
// wallet sends it, at principal zero, and pays its fee; each step it runs
// returns its share of the money held at the start to the wallet that
// started the merge.
function mergeStepForm(C, id) {
  const { S, A, acct } = C;
  const cur = curOf(S);
  // a Finish sent from this wallet and not yet in a block: a second one
  // would only run what the first leaves, or fail and pay its fee, so it
  // waits (pending.js sameStepWait); other changes stack after it
  const wait = acct ? sameStepWait(S, { op: "IDENTITY_MERGE_STEP", principal: null, signer: acct, now: nodeNow(S), changed: () => A.rerender() }) : null;
  const who = wait ? { ok: false, words: wait } : { ok: true, words: tr("Any wallet can send this. It pays the fee.") };
  if (!mergesOpen(S.idv.ops)) return shutForm(C, tr("Merging opens with a chain update."), who);
  const m = id.merge;
  if (!m) return shutForm(C, tr("No merge into this identity is under way."), who);
  const q = targetIdentity(S, A, { kind: "id", key: lc(m.from) });
  const qn = q && typeof q === "object" ? idName(q) : short(m.from);
  const left = digits(String(m.unitsLeft)) ? Number(m.unitsLeft) : MERGE_UNITS;
  const units = Math.max(1, Math.min(MERGE_UNITS, left));
  const back = digits(String(m.unitFee)) ? `${exactAmount(m.unitFee)} ${cur}` : "a share";
  const fields = h("div.card.sendcard",
    h("dl.kv", h("dt", tr("Merge")), h("dd", tr`${qn} into ${idName(id)}`), h("dt", tr("Steps left")), h("dd", tr`At most ${left.toLocaleString("en-US")}`)),
    h("p.small.m0", [tr("Anyone can send this. It costs the sender a fee. For each step it runs, "), back, tr(" of the money held at the start goes back to "), mono(m.payer), ", the wallet that started the merge."]));
  const body = { into: lc(id.principalId), maxUnits: units };
  return {
    fields, ready: true, who, payer: { kind: "wallet", account: lc(acct) },
    what: tr`Up to ${units} more steps of the merge run now.`,
    spec: () => ({ op: "IDENTITY_MERGE_STEP", principal: null, signer: lc(acct), body, names: { p: idName(id), q: qn } }),
    probe: () => ({ opType: "IDENTITY_MERGE_STEP", principal: null, signer: lc(acct), body }),
    check: () => checkCard(S, [["into", tail4(id.principalId), "your identity, the one that stays", true], ["maxUnits", String(units), "the most steps it runs"]]),
  };
}

// The merge into this identity, under way: on Identity, with the way to
// finish it.
function mergeBanner(S, id, can) {
  return h("div.card.you.idhold", { role: "status" }, icon("info", "g you"),
    h("div.grow", h("b", tr("A merge into this identity has started.")), h("p.small.m0", tr("Some of its steps are still to run. Anyone can run them, for a fee."))),
    can ? btn(tr("Finish the merge"), { href: MERGE_STEP_PATH, cls: "btn-sm btn-primary" }) : null);
}


// What idextras.js's screens and section use of this page: its reads,
// checks and words (idextras.js "the screens" lists them).
function extrasHelpers(S, A, member) {
  return {
    ID_API, short, mono, fullAddr, listOf, tail4, inIdentity, member, answerOf, addressProblem, lowerNote,
    COLLECTIONS, ALL_COLLECTIONS, collectionName, useCaseName, USE_CASES, expiryWords, tokenWord, delegationBody, rejoinMs, nodeNow, whenHere,
    removalWords: (S2, id, w) => removalWords(S2, id, w),
    lookup: (t) => targetIdentity(S, A, t),
    asked: (key, load, ttl) => asked(S, A, key, load, ttl),
    checkCard: (lines) => checkCard(S, lines),
    // a wallet the signing rules list leaves by their signers (rules.js)
    listed: (w) => (!rulesOpen(S) ? "none" : rulesReadFailed(S) ? "failed" : listedIn(identityRules(S), w)),
    removeWithSigners: (w) => removeUnderRules(S, A, w),
    leaveWithSigners: (w) => { Object.assign(flow(S), { target: lc(w), msg: null, phase: "idle", draft: null }); A.go("/identity/wallets/remove"); },
    // a manager can't act for a holder with signing rules
    ownRules: () => ownRules(S),
    holderRules: (r) => holderRules(S, A, r),
    // the managers who can act for a wallet again once it leaves
    freed: (w, busy) => freedCard(S, A, w, busy),
  };
}
// The managers who can act again once wallet `w` leaves, each with Cancel
// (idextras.js freedManagers), as { node, pending }: on Leave this
// identity, Remove a wallet and the signing rules' Remove a wallet
// (rules.js setRemovalExtra), each holding Sign while pending. Only while
// the chain runs the identity extras and this identity has signing rules;
// its leaving ends them when it is their last member, and then the
// identity's other wallets count too.
function freedCard(S, A, w, busy, o = {}) {
  if (!w || !opsOpen(S, EXTRAS_OP) || !rulesOpen(S)) return { node: null, pending: null };
  const identity = ownRules(S);
  const ownOf = (x) => walletRulesState(S, A, x);
  const R = identityRules(S);
  const ends = identity === "ruled" && !!(R && R.policy && (R.policy.members || []).length && R.policy.members.every((m) => same(m.address, w)));
  const mine = S.idv && S.idv.mine;
  const others = ends ? Object.fromEntries(((mine && mine.wallets) || []).filter((x) => !same(x, w)).map((x) => [lc(x), ownOf(x)])) : {};
  const F = flow(S);
  const fr = freedManagers(S, w, { identity, own: identity === "ruled" ? ownOf(w) : "none", ends, others }, nodeNow(S));
  return { node: freedManagersCard(fr, collectionName, (r) => { Object.assign(F, { target: r, msg: null, phase: "idle", draft: null }); A.go("/identity/delegations/revoke"); }, busy, o), pending: fr.pending };
}
setRemovalExtra((S, A, w, busy, o) => freedCard(S, A, w, busy, o));
// A wallet's own wallet rules as idextras.js rulesState reads them
// ("ruled", "none", "reading", "failed"), asked once and kept 30 seconds.
export const walletRulesState = (S, A, x) => rulesState(asked(S, A, `hr:${lc(x)}`, () => answerOf(`${ID_API}/wallets/${lc(x)}${HEAD}`).then(dataOr404), 30000));
// This identity's signing rules for its managers (idextras.js rulesState):
// "ruled" with rules in force or a change waiting, as Identity reads them.
function ownRules(S) {
  if (!rulesOpen(S)) return "none";
  const R = identityRules(S);
  if (R === undefined) return rulesReadFailed(S) ? "failed" : "reading";
  return rulesState(R || (S.rv && S.rv.id) || null);
}
// A manager's holder's signing rules: this identity's as Identity reads
// them, another identity's asked of the node (GET policy/{p}); a wallet's
// own (GET wallets/{w}), else "identity" when the identity it is in (GET
// policy/wallet/{w}'s boundTo) has rules. A 404 is none.
const dataOr404 = (x) => (x.status === 404 ? null : x.status === 200 && x.body ? x.body.data : "?");
function holderRules(S, A, r) {
  if (!rulesOpen(S)) return "none";
  const mine = S.idv && S.idv.mine;
  const ofIdentity = (p) => (mine && lc(p) === lc(mine.principalId) ? ownRules(S)
    : rulesState(asked(S, A, `hr:${lc(p)}`, () => answerOf(`${ID_API}/policy/${lc(p)}${HEAD}`).then(dataOr404), 30000)));
  if (!isWalletHolder(r)) return ofIdentity(r.holder);
  const w = holderAddress(r);
  const own = rulesState(asked(S, A, `hr:${w}`, () => answerOf(`${ID_API}/wallets/${w}${HEAD}`).then(dataOr404), 30000));
  if (own === "ruled") return "ruled";
  const b = asked(S, A, `hb:${w}`, () => answerOf(`${ID_API}/policy/wallet/${w}${HEAD}`).then(dataOr404), 30000);
  const inId = b === undefined ? "reading" : b === "?" ? "failed" : b && b.boundTo ? ofIdentity(b.boundTo) : "none";
  if (inId === "ruled") return "identity";
  return [own, inId].includes("reading") ? "reading" : [own, inId].includes("failed") ? "failed" : "none";
}

// What ptdh.js's screens and section use of this page: its reads, checks
// and words (ptdh.js "the screens" lists them).
function ptdhHelpers(S, A, member) {
  return {
    ID_API, short, mono, tail4, inIdentity, member, targetOf, categoryId, isCategoryName, CATEGORY_RULE, parseRating, lowerNote, tdhCap, MAX_VOTE_ABS, MAX_RATINGS, answerOf,
    lookup: (t) => targetIdentity(S, A, t),
    asked: (key, load, ttl) => asked(S, A, key, load, ttl),
    raterBook: (p, matter) => raterBook(S, A, p, matter),
    categoriesOf: (p) => categoriesOf(S, A, p),
    checkCard: (lines) => checkCard(S, lines),
    lendSigners: (acct) => lendSigners(S, A, acct),
    lentStop: (acct, op) => lentTdhStop(S, op, acct),
  };
}
// Who signs proxy TDH from wallet `acct` (ptdh.js `lendSetOf`):
// `ruleVersion`, undefined until the chain's is read (chain.js ruleKnown),
// so the form waits; from rule version 12, `cosigners`, the most the
// identity's money rule needs beside it (rules.js standIns), and
// `readFailed`, the words when those rules couldn't be read; at every rule
// version that has wallet rules (1.29), `ownRules`, whether the wallet has
// its own, read as the wallet screens read them, kept when the read failed,
// and `ownStop`, the words when they need more than the wallet's own key to
// give proxy TDH (PTDH_GRANT is POLICY there at every version), which this page can't
// gather. undefined while still read.
function lendSigners(S, A, acct) {
  if (!ruleKnown(S.chain)) return { ruleVersion: undefined };
  const rv = Number(S.chain.rule_version);
  const R = rv < 12 ? null : rulesOpen(S) ? identityRules(S) : null;
  // a wallet the money rule doesn't name is stopped before Sign
  // (rules.js `lentTdhStop`); any other signs first, its co-signers after,
  // and one that meets the rule alone signs alone (rules.js underRules)
  const ruleStop = rv < 12 ? null : lentTdhStop(S, "PTDH_GRANT", acct);
  const cosigners = rv < 12 ? 0 : R === undefined ? undefined : R && R.policy && !meetsAlone(R.policy, "money", acct) ? standIns(R.policy, "money", acct).length : 0;
  const readFailed = rv >= 12 && R === undefined && rulesReadFailed(S) ? "This page couldn't read your signing rules, so it can't tell how many names one send takes. It asks again in a moment." : null;
  if (!opsOpen(S, "WALLET_LOCK") || !isAddress(String(acct || ""))) return { ruleVersion: rv, cosigners, readFailed, ruleStop, ownRules: false };
  const r = walletRulesOf(S, A, acct);
  if (r === undefined) return { ruleVersion: rv, cosigners, readFailed, ruleStop, ownRules: undefined };
  const pol = r && r.policy;
  if (!pol || !Array.isArray(pol.members) || !Array.isArray(pol.nodes)) return { ruleVersion: rv, cosigners, readFailed, ruleStop, ownRules: !!(r && r.failed) };
  const i = pol.members.findIndex((x) => x && wordAddress(x.id) === lc(acct));
  const alone = i >= 0 && i < 16 && !isHelper(pol.members[i].kind) && ptdhWalletClass("PTDH_GRANT", rv) === POLICY && meets(pol, POLICY, new Set([i]));
  return { ruleVersion: rv, cosigners, readFailed, ruleStop, ownRules: true, ownStop: alone ? null : `${short(acct)} has its own signing rules, and they need more than its own key to grant proxy TDH. This page can't gather those signatures yet. Grant it from another wallet of your identity.` };
}

// ---------------------------------------------------------------- moving the leftover (rule version 7)
// BALANCE_TRANSFER's body from the identity to one of its wallets: an
// ADDRESS recipient, the only kind rule version 7 takes.
export const moveBody = (assetId, amountUnits, wallet) => ({ assetId: lc(assetId), amount: amountUnits.toString(), recipientKind: 2, recipient: addressWord(lc(wallet)), memo: ZERO32 });
// The identity's leftover to one of its wallets: never more than the
// leftover less the most fee, never anywhere but its own wallets.
function moveForm(C, id, member) {
  const { S, A, F, f, busy, acct, field, note } = C;
  const cur = curOf(S);
  const p = id.principalId;
  const asset = S.idv && S.idv.ops && S.idv.ops.currencyAsset;
  const left = leftoverOf((S.idv || {}).balance);
  const who = member(inIdentity(id, acct));
  if (!rulesV7(S.chain) || left === null || BigInt(left) === 0n) {
    const why = !rulesV7(S.chain) ? tr("Moving to a wallet opens with the chain's next rules.") : left === null ? tr("This validator didn't say what your identity holds. Try again in a moment.") : tr("Nothing is left in your identity to move.");
    return { fields: h("div.card.sendcard", note(["dim", why]), h("div.btns.mt16", btn(tr("Back to Identity"), { href: "/identity", cls: "btn-ghost" }))), ready: false, blocked: true, who, spec: () => null };
  }
  const to = lc(f.to || (inIdentity(id, acct) ? acct : id.primary || (id.wallets || [])[0] || ""));
  const toOk = isAddress(to) && inIdentity(id, to);
  const parsed = String(f.amt || "").trim() ? parseAmount(f.amt) : null;
  const shown = parsed && !parsed.problem ? parsed.units : null;
  const probe = () => ({ opType: "BALANCE_TRANSFER", principal: p, signer: acct, body: moveBody(asset || ZERO32, shown || 1n, toOk ? to : id.wallets[0]) });
  // Who pays is the chain's rule (chain-exec fees.rs wallet_payer, which
  // the draft's feePayer follows): the identity when its leftover covers
  // the whole reservation, and then what moves is at most the leftover less
  // it; else the signing wallet pays all of the fee, and the whole leftover
  // can move, with that wallet holding the reservation (the fee line says
  // so, and Sign stays off when it doesn't).
  const info = draftInfo(S, A, { probe });
  const reserve = info ? reserveOf(info.maxFee, info.worst) : null;
  const payer = info && info.feePayer ? info.feePayer.kind : reserve !== null ? (BigInt(left) >= reserve ? "identity" : "wallet") : null;
  // What can move when the identity pays (29 Nov): fees can rise
  // before the move is in a block, and the chain then reserves more, up to
  // the draft's maxFee, the most it can ever reserve. So the most is the
  // leftover less maxFee, which a rise can't fail. A leftover between the
  // reservation and maxFee would leave that much behind for good, so there
  // the most stays the leftover less the reservation, and the form says a
  // rise can stop it (`risky`). When the wallet pays, all of it can move.
  const cap = info && /^\d+$/.test(String(info.maxFee)) ? BigInt(String(info.maxFee)) : reserve;
  const room = reserve === null || payer === null ? null : payer === "identity" ? (BigInt(left) >= cap ? BigInt(left) - cap : BigInt(left) - reserve) : BigInt(left);
  const risky = payer === "identity" && room !== null && BigInt(left) < cap;
  const max = room !== null && room > 0n ? room : 0n;
  const exact = (u) => amount(u.toString(), { dp: 18 }).replace(/\.?0+$/, "");
  const over = shown != null && room !== null && shown > room;
  // two decimals, or every decimal an amount below a cent's step has
  const plain = (u) => (u % 10n ** 16n === 0n ? amount(u.toString()) : exact(u));
  const n = parsed && parsed.problem ? ["bad", parsed.problem] : over ? ["bad", payer === "identity"
    ? `${plain(shown)} plus the fee is more than is left in your identity. The most you can move is ${plain(max)}.`
    : `${plain(shown)} is more than is left in your identity. The most you can move is ${plain(max)}.`] : risky ? ["dim", FEE_RISE_WORDS] : null;
  const chip = (w) => h("button", { type: "button", class: `idchip mono${same(w, to) ? " on" : ""}`, "aria-pressed": same(w, to) ? "true" : "false", disabled: busy, onclick: () => { f.to = lc(w); A.rerender(); } }, short(w));
  const fields = h("div.card.sendcard",
    field(tr("Amount"), h("span", `${LEFT_NAME} ${centsOrUnder(left)}`),
      h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v.big", { type: "text", inputmode: "decimal", autocomplete: "off", placeholder: "0", value: f.amt || "", disabled: busy, "aria-label": tr("Amount"), oninput: (e) => { f.amt = e.target.value; A.rerender(); } }), h("span.unit", cur),
        h("button.chip", { type: "button", disabled: busy || max === 0n, onclick: () => { f.amt = exact(max); A.rerender(); } }, tr("Max"))),
      note(n)),
    field("To", null, h("div.idchips", (id.wallets || []).map(chip)), toOk ? null : note(["bad", tr("Pick one of its wallets.")])),
    h("p.cap.m0", tr("A transfer can't be undone.")));
  const ready = !!(shown && shown > 0n && asset && toOk && !over && room !== null);
  return {
    fields, ready, who, payer: { kind: "identity", account: p }, amount: shown || 0n,
    what: ready ? [tr`${shown % 10n ** 16n === 0n ? amount(shown.toString()) : exact(shown)} ${cur} moves from your identity to its wallet `, mono(to), "."] : null,
    spec: () => ({ op: "BALANCE_TRANSFER", principal: p, signer: acct, body: moveBody(asset, shown, to), record: "MOVE" }),
    probe,
    check: () => checkCard(S, [["amount", shown != null ? shown.toString() : "…", shown != null ? tr`${exact(shown)} ${cur}, written with 18 decimal places` : null], ["recipientKind", "2", "a wallet's address"], ["recipient", tail4(to), "its wallet", true]]),
  };
}

// ---------------------------------------------------------------- giving REP or NIC
// The identity a name points at: its JSON, false for none, undefined while
// asked, "?" when the node didn't say.
function targetIdentity(S, A, t) {
  if (t.kind === "wallet") return identityOf(S, A, t.key);
  if (t.kind === "handle" && isTestHandle(t.key) && !levelHandles(S.chain)) return false;
  const path = t.kind === "handle" ? `${ID_API}/identities/by-handle/${t.key}${HEAD}` : `${ID_API}/identities/${t.key}${HEAD}`;
  return asked(S, A, `t:${t.kind}:${t.key}`, () => answerOf(path).then((r) => (r.status === 404 ? false : r.status === 200 && r.body && matchesHandle(t.key, r.body.data) ? r.body.data : "?")));
}
// Every rating identity p gives in a matter ("rep" or "nic"), page by page
// (at most maxRatingsPerRater of them): bookOf's { spent, count, rows },
// undefined while asked, "?" when the node didn't say. Kept 15 s.
function raterBook(S, A, p, matter) {
  return asked(S, A, `rb:${lc(p)}:${matter}`, async () => {
    const rows = [];
    let after = "";
    for (let i = 0; i < 64; i++) {
      const r = await answerOf(`${ID_API}/ratings/by-rater/${lc(p)}?matter=${matter}&limit=1000&at=head${after ? `&after=${after}` : ""}`);
      if (r.status !== 200 || !r.body || !Array.isArray(r.body.data)) return "?";
      rows.push(...r.body.data);
      if (!r.body.next) return bookOf(rows);
      after = String(r.body.next);
    }
    return "?";
  }, 15000);
}
// Whose credit a rating of identity `v` lands on, as the chain follows
// mergedInto, at most two steps (bindings/merge.rs credit_holder): the
// identity JSON, undefined while asked, "?" when the node didn't say.
function creditHolder(S, A, v) {
  let q = v;
  for (let step = 0; step < 2; step++) {
    if (!q || !q.mergedInto) return q;
    const next = asked(S, A, `t:id:${lc(q.mergedInto)}`, () => answerOf(`${ID_API}/identities/${lc(q.mergedInto)}${HEAD}`).then((r) => (r.status === 200 && r.body ? r.body.data : "?")));
    if (next === undefined || next === "?" || !next) return next === undefined ? undefined : "?";
    q = next;
  }
  return q;
}
// The REP categories an identity has, most REP first: [{ id, name }].
function categoriesOf(S, A, p) {
  const v = asked(S, A, `tc:${lc(p)}`, () => answerOf(`${ID_API}/ratings/totals/${lc(p)}?matter=rep&at=head`).then((r) => (r.status === 200 && r.body && Array.isArray(r.body.data) ? r.body.data : [])));
  return ratingTables(Array.isArray(v) ? v : [], null).rep.map((r) => r.name);
}
// An identity's TDH at the head's day, its cap(p) for check 5 (the level's
// `tdh`, the same sum over its bound wallets: chain-exec levels.rs): a
// BigInt, or null when the node can't say.
export const tdhCap = (id) => { const t = id && id.level ? big(id.level.tdh) : null; return t !== null && t >= 0n ? t : null; };

function rateForm(C, id, member) {
  const { S, A, f, busy, acct, field, note } = C;
  const p = id.principalId;
  const nic = f.matter === "nic";
  const word = nic ? "NIC" : "REP";
  const input = (key, label, o = {}) => h("span", { class: `inp${o.mono ? " addr" : ""}${busy ? " locked" : ""}` }, h(`input.v${o.mono ? ".mono" : ""}${o.big ? ".big" : ""}`, { type: "text", inputmode: o.mode || "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: o.placeholder || "", value: f[key] || "", disabled: busy, "aria-label": label, oninput: (e) => { f[key] = e.target.value; A.rerender(); } }), o.unit ? h("span.unit", o.unit) : null);
  const chip = (key, value, label, dflt) => h("button", { type: "button", class: `idchip${(f[key] || dflt) === value ? " on" : ""}`, "aria-pressed": (f[key] || dflt) === value ? "true" : "false", disabled: busy, onclick: () => { f[key] = value; A.rerender(); } }, label);
  // the chain's rules run RATING_SET, and this identity can rate: not while
  // it is merging into another. The handler also refuses (0x2705, its fee
  // paid) while a merge names it as the one merged into, or while a TDH
  // drop's reduction of its ratings runs (MergeWork, RatingReduce); the
  // local API reads neither record yet, so the page says the chain's words
  // if it comes to that (a proposed field on GET identities/{p})
  // the rate screen opens when the chain's rules run RATING_SET (GET ops)
  const shut = !opsOpen(S, "RATING_SET") ? "Ratings open with a chain update." : id.status === "merging" || id.status === "merged" ? "This identity is joining another, so it can't rate now." : null;
  if (shut) return { fields: h("div.card.sendcard", note(["bad", shut])), ready: false, blocked: true, who: member(inIdentity(id, acct)), spec: () => null };
  // whom: a handle, a wallet or an identity's ID, and the identity it names
  const t = targetOf(f.who, levelHandles(S.chain));
  let target = null, tn = null, holder = null;
  if (t && t.problem) tn = ["bad", t.problem];
  else if (t) {
    const v = targetIdentity(S, A, t);
    holder = v && typeof v === "object" ? creditHolder(S, A, v) : null;
    if (v === undefined) tn = ["dim", "Checking…"];
    else if (v === "?") tn = ["dim", "This validator didn't say whose that is. Try again in a moment."];
    else if (!v) tn = ["bad", t.kind === "handle" ? tr`No identity has the handle ${displayHandle(t.key)}.` : t.kind === "wallet" ? "That wallet isn't in an identity." : "No identity has that ID."];
    else if (same(v.principalId, p)) tn = ["bad", "That's your own identity. You can rate other identities."];
    // one that joined this identity, directly or through one more, counts as
    // this identity (0x2701 SELF_RATING): merges followed as the chain does
    else if (holder === undefined) tn = ["dim", "Checking…"];
    else if (holder === "?") tn = ["dim", "This validator didn't say whose that is. Try again in a moment."];
    else if (same(holder.principalId, p)) tn = ["bad", "That identity joined yours, so it counts as your own."];
    else if (v.kind !== "person") tn = ["bad", "That's a shared wallet. Only a person's identity takes REP and NIC."];
    else if (!["active", "held", "merging", "merged"].includes(v.status)) tn = ["bad", WORDS.TARGET_INACTIVE];
    else { target = v; tn = ["ok", [v.handle ? h("b", displayHandle(v.handle)) : mono(v.principalId), v.level && v.level.level != null ? `, level ${v.level.level}` : "", "."]]; }
  }
  const name = target ? displayHandle(target.handle) || short(target.principalId) : null;
  const merged = !!target && (target.status === "merging" || target.status === "merged");
  // the identity a merged one joined: offered in its place (the handler's note, rating.rs)
  const joined = merged && holder && typeof holder === "object" && !same(holder.principalId, target.principalId) ? holder : null;
  // the category: REP's, by name; NIC has none
  const typed = nic ? "" : String(f.cat || "").trim();
  const cn = !nic && typed && !isCategoryName(typed) ? ["bad", CATEGORY_RULE] : null;
  const catId = nic ? ZERO32 : typed && !cn ? categoryId(typed) : null;
  const known = target && !nic ? categoriesOf(S, A, target.principalId) : [];
  // what this identity gives now, and what it gave this one before
  const book = raterBook(S, A, p, nic ? "nic" : "rep");
  const hasBook = !!book && book !== "?";
  // a category that exists keeps its own name ("art" is Art): said and sent as the chain has it
  const named = catId && !nic ? [...known, ...(hasBook ? book.rows.map((r) => r.category && r.category.name) : [])].find((n) => typeof n === "string" && isCategoryName(n) && same(categoryId(n), catId)) : null;
  const cat = named || typed;
  const old = hasBook && target && catId ? oldRating(book, target.principalId, catId) : null;
  const oldV = old ? BigInt(old.value) : 0n;
  const ptdh = opsOpen(S, PTDH_OP);
  // under the pTDH row the room also counts what this identity gives there
  // and what ratings through its proxies hold (P65 6, ptdh.js ownRoom), from
  // its summary; until that is read, only a fall or a repeat is sure
  const P = S.idv.ptdh || {};
  const row = hasBook && target && catId ? book.rows.find((x) => Number(x.targetKind || 1) === 1 && same(x.target, target.principalId) && same(x.category && x.category.id, catId)) || null : null;
  const own = ptdh && hasBook ? ownRoom({ cap: tdhCap(id), holder: P.holder, matter: nic ? "nic" : "rep", spent: book.spent, row, lent: P.lent, maxAbs: MAX_VOTE_ABS }) : null;
  const cap = ptdh ? null : tdhCap(id);
  const most = own ? own.most : hasBook ? ratingMost(book.spent, oldV, cap) : null;
  // the amount, against the chain's rules
  const pr = String(f.value || "").trim() ? parseRating(f.value) : null;
  const v = pr && !pr.problem ? pr.value : null;
  const ab = (x) => (x < 0n ? -x : x);
  let vn = null;
  if (pr && pr.problem) vn = ["bad", pr.problem];
  else if (v !== null && target && catId) {
    if (book === undefined) vn = ["dim", "Checking what you give now…"];
    else if (!hasBook) vn = ["bad", "This validator didn't say what you give now, so nothing can be signed. Try again in a moment."];
    else if (v === oldV) vn = ["bad", old ? `That's what you give ${name} now.` : "Nothing would change."];
    else if (merged && ab(v) >= ab(oldV)) vn = ["bad", oldV === 0n ? `${name} joined another identity, so it takes no new rating.` : `${name} joined another identity, so what you give it can only go down from ${whole(oldV)}.`];
    else if (oldV === 0n && book.count >= MAX_RATINGS) vn = ["bad", `You have ${whole(MAX_RATINGS)} ${word} ratings, the most the chain allows. Take one back first.`];
    else if (ab(v) > most && !(own && own.trims(v))) {
      vn = ptdh && !own && P.holder === undefined ? ["dim", "Checking the proxy TDH you have granted…"] : ["bad", ptdh
        ? own
          ? `The most you can give here is ${whole(most)}, above or below 0. Your TDH is ${whole(tdhCap(id))}. You give ${whole(own.own)} ${word} yourself and grant ${whole(own.out)} as proxy TDH for ${word}.`
          : `This validator didn't say how much proxy TDH you have granted, so you can only lower what you give, to at most ${whole(most)}, above or below 0.`
        : cap === null
          ? `This validator can't read your TDH now, so you can only lower what you give, to at most ${whole(most)}, above or below 0.`
          : `The most you can give here is ${whole(most)}, above or below 0. Your TDH is ${whole(cap)}, and you give ${whole(book.spent)} ${word} now.`];
    }
  }
  // what is given now, beside the field
  const now = target && catId && hasBook ? h("span", tr`Now: ${whole(oldV)}`) : null;
  const room = target && catId && hasBook && !vn && most !== null ? ["dim", `At most ${whole(most)}, above or below 0.`] : null;
  // a merged identity with no rating from you: the one it joined instead
  const instead = joined && oldV === 0n && !busy ? h("div.fnote.dim", icon("info", "g"), h("span", tr`${name} joined ${displayHandle(joined.handle) || short(joined.principalId)}. `,
    h("button.linkbtn", { type: "button", onclick: () => { f.who = displayHandle(joined.handle) || joined.principalId; A.rerender(); } }, tr`Rate ${displayHandle(joined.handle) || "it"} instead`))) : null;
  const fields = h("div.card.sendcard",
    field(tr("Identity"), null, input("who", "Identity", { mono: !!(t && t.kind && t.kind !== "handle"), placeholder: tr("A handle, a wallet or an ID") }), note(tn), t && t.kind === "wallet" ? lowerNote(t.raw) : null, instead),
    field(tr("Give"), null, h("div.idchips", chip("matter", "rep", "REP", "rep"), chip("matter", "nic", "NIC", "rep"))),
    nic ? null : field(tr("Category"), null, input("cat", "Category", { placeholder: tr("A category") }),
      known.length ? h("div.idchips.mt8", known.slice(0, 8).map((n) => h("button", { type: "button", class: `idchip${same(lc(n), lc(typed)) ? " on" : ""}`, "aria-pressed": same(lc(n), lc(typed)) ? "true" : "false", disabled: busy, onclick: () => { f.cat = n; A.rerender(); } }, n))) : null,
      note(cn)),
    field(tr("Amount"), now, input("value", "Amount", { mode: "numeric", big: true, unit: word, placeholder: "0" }), note(vn || room)),
    h("p.cap.m0", tr`Your TDH is the most ${word} you can give in all.`));
  const ready = !!(target && catId && v !== null && hasBook && !vn);
  const body = () => ({ matter: nic ? 2 : 1, targetKind: 1, target: lc(target.principalId), category: catId, categoryName: cat, value: v.toString(), priorVersion: old ? old.updatedHeight : "0" });
  const sample = { matter: nic ? 2 : 1, targetKind: 1, target: target ? lc(target.principalId) : "0x" + "11".repeat(32), category: catId || categoryId("a"), categoryName: nic ? "" : catId ? cat : "a", value: "1", priorVersion: "0" };
  return {
    fields, ready, who: member(inIdentity(id, acct)),
    payer: { kind: "identity", account: p },
    what: ready ? ratingSentence({ name, nic, cat, value: v, old: old ? oldV : null }) : null,
    spec: () => ({ op: "RATING_SET", principal: p, signer: acct, body: body(), name }),
    probe: () => ({ opType: "RATING_SET", principal: p, signer: acct, body: sample }),
    check: () => checkCard(S, [
      ["matter", String(nic ? 2 : 1), word],
      ["target", target ? tail4(target.principalId) : "…", name ? `${name}'s identity` : null, true],
      nic ? null : ["categoryName", cat || "…", "the category"],
      ["value", v !== null ? v.toString() : "…", v !== null ? `the ${word} you give, ${whole(v)}` : null],
    ].filter(Boolean)),
  };
}

// Adding to an identity's balance: an amount from the wallet's own
// balance, which also pays the fee; never more than it holds.
function fundForm(C, id) {
  const { S, A, F, f, busy, acct, field, note } = C;
  const cur = curOf(S);
  const target = F.fundFor || (id ? id.principalId : null);
  const asset = S.idv && S.idv.ops && S.idv.ops.currencyAsset;
  const parsed = String(f.amt || "").trim() ? parseAmount(f.amt) : null;
  const shown = parsed && !parsed.problem ? parsed.units : null;
  const probe = () => ({ opType: "BALANCE_TRANSFER", principal: null, signer: acct, body: transferBody(asset || ZERO32, shown || 1n, target || ZERO32) });
  // the wallet's balance and the most fee, for Max and the check
  const mine = balanceOf(S, A, acct);
  const most = F.draft && F.draft.fee ? F.draft.fee.maxFee : feeOf(S, A, probe());
  const room = digits(mine) && digits(most) ? BigInt(mine) - BigInt(most) : null;
  const max = room !== null && room > 0n ? room : 0n;
  const exact = (u) => amount(u.toString(), { dp: 18 }).replace(/\.?0+$/, "");
  const over = shown != null && room !== null && shown > room;
  const n = parsed && parsed.problem ? ["bad", parsed.problem] : over ? ["bad", `${amount(shown.toString())} plus the fee is more than this wallet holds. The most you can add is ${amount(max.toString())}.`] : null;
  const fields = h("div.card.sendcard",
    // Max draws from the wallet: its balance said right above it
    field(tr("Amount"), digits(mine) ? h("span", tr`Your wallet holds ${amount(mine)}`) : null,
      h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v.big", { type: "text", inputmode: "decimal", autocomplete: "off", placeholder: "0", value: f.amt || "", disabled: busy, "aria-label": tr("Amount"), oninput: (e) => { f.amt = e.target.value; A.rerender(); } }), h("span.unit", cur),
        h("button.chip", { type: "button", disabled: busy || max === 0n, onclick: () => { f.amt = exact(max); A.rerender(); } }, tr("Max"))),
      note(n)),
    h("p.cap.m0", tr("A transfer can't be undone.")),
    oneWallet(rulesOfIdentity(S, A, target)));
  const toName = id && same(target, id.principalId) ? displayHandle(id.handle) || "this identity" : short(target);
  return {
    fields, ready: !!(shown && shown > 0n && asset && target && !over && room !== null), who: { ok: true, words: tr("This wallet pays the amount and the fee.") },
    payer: { kind: "wallet", account: acct }, amount: shown || 0n,
    // two decimals, or every decimal an amount below a cent's step has
    what: shown != null ? [tr`${shown % 10n ** 16n === 0n ? amount(shown.toString()) : exact(shown)} ${cur} goes from `, mono(acct), ` to ${toName}'s balance.`] : null,
    spec: () => ({ op: "BALANCE_TRANSFER", principal: null, signer: acct, body: transferBody(asset, shown, target) }),
    probe,
    check: () => checkCard(S, [["amount", shown != null ? shown.toString() : "…", shown != null ? tr`${exact(shown)} ${cur}, written with 18 decimal places` : null], ["recipient", tail4(target), "this identity", true]]),
  };
}

// What a removal does beyond the wallet itself: which wallet becomes
// primary, and a Primary Address delegation that names it stops applying.
export function removalWords(S, id, w) {
  const deleg = Array.isArray((S.idv || {}).deleg) ? S.idv.deleg : [];
  const named = deleg.some((r) => r.scope === "identity" && Number(r.useCase) === 997 && same(r.delegate, w) && !r.expired);
  const np = nextPrimary(id, w, deleg);
  const out = [];
  // the Primary Address record stays: it applies again if the wallet rejoins
  if (named && np) out.push([tr("While this wallet is out, "), mono(np), " is the primary wallet."]);
  else if (np) out.push([mono(np), " becomes the primary wallet."]);
  // a member of the identity's signing rules leaving (rules.js)
  const ruled = leavingWords(S, w);
  if (ruled) out.push(ruled);
  return out;
}

// ---------------------------------------------------------------- rule version 8's handles
// From rule version 8 an identity is created without a handle and claims
// one after, when the chain allows it (30 Nov): enough
// TDH from eligible wallets, one change per 30 days, and short handles
// later. The node says so (GET identities/{p} handleClaim: eligible,
// seasonedTdh, minTdh, nextClaimAt, shortNamesOpen, reason); with no such
// field every screen behaves as before.
export const SHORT_HANDLES = "Short handles open later.";
export const LATER_HANDLE = "You can claim a handle later.";
export const TDH_AT_RUN = "This validator can't check TDH now. The chain checks it when the claim runs, and the fee is paid either way.";
const LEVEL_AT_RUN = "This validator can't check Level now. The chain checks it when the claim runs, and the fee is paid either way.";
const hasLevelRules = (hc) => hc?.testPrefix === "t-";
const levelWords = (min) => `${tr("Handle")} · ${tr`Level ${min}`}+ (REP + TDH). T- · ${tr`Level ${0}`}+.`;
const tdhWords = (x) => whole(String(x == null ? "" : x).split(".")[0] || "0");
// The chain's word on whether this identity may claim a handle now: the
// identity read's own field, else, from rule version 8, asked once. null
// for no word (a node before it: as before); undefined while asked.
export function claimOf(S, A, id) {
  if (!id) return null;
  // The identity and chain polls can straddle activation. Require a fresh
  // agreement before offering the new namespace or using the old limits.
  const level = levelHandles(S.chain);
  if (id.handleClaim && typeof id.handleClaim === "object" && hasLevelRules(id.handleClaim) === level) return id.handleClaim;
  if (!rulesV8(S.chain) || !id.principalId) return null;
  const key = level ? `hc:level:${lc(id.principalId)}` : `hc:${lc(id.principalId)}`;
  const v = asked(S, A, key, () => getJson(`${ID_API}/identities/${lc(id.principalId)}${HEAD}`).then((r) => (r && r.data && r.data.handleClaim && typeof r.data.handleClaim === "object" ? r.data.handleClaim : null)));
  if (level !== hasLevelRules(v)) return v === undefined ? undefined : { eligible: false };
  return v === "?" ? null : v;
}
// Why this identity can't claim a handle now, in plain words; null when it
// can (or nothing says it can't).
export function claimWhy(hc, name = null) {
  if (!hc || hc.eligible !== false) return null;
  // On the identity page, keep the link and the form open when only
  // regular names are unavailable. A named lookup answers for that name.
  if (hasLevelRules(hc) && hc.reason === "level") {
    if (!name && hc.testEligible === true) return null;
    return levelWords(hc.minLevel);
  }
  if (hc.reason === "wait") {
    const at = Number(hc.nextClaimAt);
    if (hasLevelRules(hc)) return `${handleWait(hc.claimWaitDays)}${at > 0 ? ` · ${whenHere(sec(at))}` : ""}`;
    return `One handle change per 30 days.${at > 0 ? ` Your wait ends on ${dayDate(Math.floor(at / 86400000))}.` : ""} You still need enough TDH.`;
  }
  if (hc.reason === "tdh") return `You need ${tdhWords(hc.minTdh || "1000")} eligible TDH for a handle.${hc.seasonedTdh != null ? ` You have ${tdhWords(hc.seasonedTdh)} eligible TDH.` : ""} A newly linked wallet counts after 30 daily TDH updates. Wallets imported with your identity count immediately. ${LATER_HANDLE}`;
  if (hc.reason === "short") return SHORT_HANDLES;
  return tr`This identity can't claim a handle now. ${LATER_HANDLE}`;
}
// The handle a claim's fee is asked with while the field holds none the
// chain takes: valid at every rule version (5 to 15 characters, so never
// rule version 8's short ones), and no one's handle.
export const FEE_HANDLE = "fee_check";
const shortShut = (hc, hd) => !!hc && hc.shortNamesOpen === false && String(hd).length < 5;

function feeHandle(hd, hc) {
  const tests = hasLevelRules(hc);
  if (isHandle(hd, tests) && !shortShut(hc, hd) && (!tests || hc.eligible || isTestHandle(hd))) return hd;
  return tests && hc.testEligible ? "t-fee_check" : FEE_HANDLE;
}

// A handle's state as the holder types it: its rule here, then the chain's
// answer (GET handles/{h}; from rule version 8 asked for this identity,
// `claimable` being available and allowed to it).
function handleState(S, A, hd, id, hc = null) {
  const tests = hasLevelRules(hc);
  if (!isHandle(hd, tests)) return ["bad", tests ? handleOptions(hc) : "3 to 15 lowercase letters, digits or underscores."];
  if (shortShut(hc, hd)) return ["bad", `${SHORT_HANDLES} Use 5 to 15 characters for now.`];
  if (id && id.handle === hd) return ["bad", "That's this identity's handle now."];
  const forP = hc && id && id.principalId ? `&for=${lc(id.principalId)}` : "";
  const back = opsOpen(S, EXTRAS_OP) ? takeBackOf(id, nodeNow(S)) : null;
  if (tests && back?.handle !== hd && (isTestHandle(hd) ? hc.testEligible : hc.eligible) !== true) return ["bad", claimWhy(hc, hd) || LATER_HANDLE];
  const key = tests ? `h:level:${lc(id.principalId)}:${hd}` : `h:${hd}`;
  const v = asked(S, A, key, () => getJson(`${ID_API}/handles/${hd}${HEAD}${forP}`).then((r) => r.data || "?"));
  if (v === undefined) return ["dim", "Checking…"];
  if (v === "?" || !v) return ["dim", "This validator didn't say whether it's free."];
  if (tests && ((v.handle != null && v.handle !== hd) || v.valid === false)) return ["bad", tr("This validator didn't say whether it's free.")];
  if (v.handleClaim && v.handleClaim.reason === "short") return ["bad", `${SHORT_HANDLES} Use 5 to 15 characters for now.`];
  if ((v.available || (tests && back?.handle === hd)) && (tests ? v.claimable !== true || v.handleClaim?.eligible === false : v.claimable === false)) {
    return ["bad", claimWhy(v.handleClaim, hd) || tr`This identity can't claim a handle now. ${LATER_HANDLE}`];
  }
  if (v.available) return ["ok", tr`${displayHandle(hd)} is available.`];
  // the identity extras (E7, E15): the one name this identity can take back
  if (back && back.handle === hd) return ["ok", takeBackWords(hd, back.until, whenHere)];
  if (v.status === "reserved") return ["bad", `${displayHandle(hd)} is reserved.`];
  return ["bad", `${displayHandle(hd)} is taken.`];
}

// ---------------------------------------------------------------- adding a wallet
// A join takes two signatures over one draft, in either order: a wallet
// already in the identity (the header's signer, role 0) and the joining
// wallet (role 4). With this validator's identity known, the connected
// wallet is either one of its wallets (it signs first, and the holder
// names the new one) or the new one (it signs first, and the holder picks
// which of the identity's wallets signs second). With no identity, this
// validator's wallet joins another: the connected wallet is one of that
// identity's, or this validator's wallet itself with the holder naming a
// wallet of the identity.
function joinSteps(at, joinerFirst) {
  const step = (i, title) => h("div", { class: `step ${i < at ? "done" : i === at ? "now" : ""}` }, h("span.dot", i < at ? icon("check", "") : null), h("b", title), h("span", ""));
  const a = "Identity wallet signs", b = "New wallet signs";
  return h("div.steps.idsteps", step(0, joinerFirst ? b : a), step(1, joinerFirst ? a : b), step(2, tr("Sent")));
}
// Whether `w` can join `target` now: null when it can, undefined while the
// node is asked, else [the words, the day it can join or null].
function joinProblem(S, A, target, w, now) {
  if (!w) return null;
  if (!isAddress(w)) return [tr("An address is 0x and 40 characters, digits and a to f."), null];
  if (isZeroAddress(w)) return [tr("That's the zero address."), null];
  if (target && inIdentity(target, w)) return [tr("That wallet is already in this identity."), null];
  const F = flow(S);
  if (F.ask[`bound:${lc(w)}`]) return [tr("That wallet already belongs to an identity."), null];
  const other = identityOf(S, A, w);
  if (other === undefined) return undefined;
  if (other && other !== "?") return [tr("That wallet already belongs to an identity."), null];
  const left = leftOf(S, A, w);
  const wait = rejoinMs(S);
  const from = joinsFrom(left, wait);
  const waits = left && from && from > now && !(target && same(left.from, target.principalId));
  if (waits || F.ask[`rejoin:${lc(w)}`]) {
    if (from && from > now) return [leftWords(w, left, "That wallet", wait), from];
    return [WORDS.REJOIN_WAIT, null];
  }
  return null;
}
// When a wallet left another identity and the day it can join this one.
export const leftWords = (w, left, who, waitMs = REJOIN_DEFAULT_MS) => tr`${who || short(w)} left another identity on ${dayWords(left.leftMs)}. It can join another identity after ${whenHere(sec(joinsFrom(left, waitMs)))}.`;
// The hold's words, before the first signature and after it.
const holdWords = (until) => tr`The other wallet can sign until ${whenHere(sec(until))}. This browser keeps the first signature until then.`;
const needsWords = (until) => tr`Needs to sign by ${whenHere(sec(until))}`;
const NEEDS = "Needs to sign";
// Without signing rules any one wallet of an identity signs most of its
// changes (safety audit A17): from rule version 11 the long-standing
// wallets add or remove another wallet and set the first rules, but a
// wallet still leaves alone, and its handle, details, delegations, keys
// and balance go by one signature (chain-exec control.rs:1-28). Said where
// a wallet joins and where money goes in.
export const ONE_WALLET = "Without signing rules, any one wallet in an identity can make most changes for it, so losing one wallet puts the identity at risk. Add only wallets no one else can sign with.";
// Said only where it holds: the identity concerned known to have no signing
// rules (`pol` null). Under rules in force one wallet acts alone only where
// they let it (step 9, chain-tx envelope.rs:1178-1198); while the rules are
// read it says nothing.
const oneWallet = (pol) => (pol === null ? h("div.fnote", icon("info", "g"), h("span", ONE_WALLET)) : null);
// The rules of the identity this validator's wallet joins, as the form has
// read them (rulesOfIdentity's answer, never a new read): the policy, or
// null for none or not known yet.
export const JOIN_RULED_LEDE = "Your identity's signing rules decide which of its wallets sign, and this wallet signs too.";
function joinRulesKnown(S, acct, f) {
  const F = flow(S), got = (k) => { const v = F.ask && F.ask[k]; return v && typeof v === "object" ? v.value : undefined; };
  const me = lc(myWallet(S));
  const a = acct && !same(acct, me) ? lc(acct) : lc(String((f && f.member) || "").trim());
  const t = a ? got(`i:${a}`) : undefined;
  const pol = t && typeof t === "object" && t.principalId ? got(`p:${lc(t.principalId)}`) : undefined;
  return pol && typeof pol === "object" ? pol : null;
}
// The signing rules in force for identity `p` (GET policy/{p}, chain-api
// api_mode/policy.rs account_rules: 200 with `policy` null for none): the
// policy, null for none, "?" when the node didn't say, undefined while
// asked. This identity's own are the page's rules read (rules.js
// identityRules).
function rulesOfIdentity(S, A, p) {
  if (!p) return undefined;
  const mine = S.idv && S.idv.mine;
  if (mine && same(mine.principalId, p)) {
    const R = identityRules(S);
    return R === undefined ? (rulesReadFailed(S) ? "?" : undefined) : R ? R.policy : null;
  }
  return asked(S, A, `p:${lc(p)}`, () => answerOf(`${ID_API}/policy/${lc(p)}${HEAD}`).then((r) => (r.status === 200 && r.body && r.body.data && typeof r.body.data === "object" && !Array.isArray(r.body.data) ? r.body.data.policy || null : "?")));
}
// The identity control rule's view of identity p (GET
// identities/{p}/control, the node's own route; chain-api
// reads.rs:998-1062): its data, "?" when the node didn't say, undefined
// while asked.
function controlOfIdentity(S, A, p) {
  if (!p) return undefined;
  return asked(S, A, `ctl:${lc(p)}`, () => answerOf(`${ID_API}/identities/${lc(p)}/control${HEAD}`).then((r) => (r.status === 200 && r.body && r.body.data && typeof r.body.data === "object" && !Array.isArray(r.body.data) ? r.body.data : "?")), 30000);
}
// A join this form sends with no signing rules in force, under the
// identity control rule (chain-exec control.rs:10-27; 6529.io's
// joinStart): its one signer of the identity must be long-standing, else
// 0x2116; it applies at once when that one signature is more than half of
// the long-standing wallets; otherwise it waits memberChangeDelayMs, and
// a CONTROL_DUE item applies it from 00:00 UTC after that day ends, if it
// still can (lapse_reason). A waiting change counts against 0x2117
// CHANGE_LIMIT: 2 per proposing wallet, 32 per identity, its lapsed ones
// not counted. { stop: [tone, words] } when Sign stays off, { waits: {
// delay, fromMs } } when it waits, {} when it applies at once.
export const MAX_WAITING_PER_WALLET = 2;
export const MAX_WAITING_PER_IDENTITY = 32;
export function joinUnderControl(ctl, signer, nowMs) {
  if (ctl === undefined) return { stop: ["dim", CONTROL_READING] };
  if (!ctl || typeof ctl !== "object") return { stop: ["dim", CONTROL_UNREAD] };
  if (!signer || !isAddress(signer)) return {};
  if (!longStanding(ctl, signer)) return { stop: ["bad", `Only a long-standing wallet of your identity can approve a new wallet, and ${short(signer)} isn't one yet.`] };
  if (ctl.atOnceSigners != null && Number(ctl.atOnceSigners) <= 1) return {};
  const pending = Array.isArray(ctl.pending) ? ctl.pending : [];
  if (pending.filter((c) => c && same(c.proposer, signer)).length >= MAX_WAITING_PER_WALLET) return { stop: ["bad", `${short(signer)} already has ${MAX_WAITING_PER_WALLET} changes waiting, the most one wallet can have. Add a wallet from another long-standing wallet, or once one of these changes has ended.`] };
  if (pending.length >= MAX_WAITING_PER_IDENTITY) return { stop: ["bad", `Your identity already has ${MAX_WAITING_PER_IDENTITY} changes waiting, the most it can have. Add a wallet once one of them has ended.`] };
  const delay = Number(ctl.memberChangeDelayMs) || 0;
  return { waits: { delay: waitWords(delay), fromMs: (Math.floor((nowMs + delay) / 86400000) + 1) * 86400000 } };
}
// A wallet joining an identity under its signing rules, from this form,
// which signs with one wallet of the identity and the joining wallet.
// IDENTITY_JOIN is a POLICY change: step 9 checks entry 0 and its
// co-signers against the POLICY rule, each a member bound to the identity,
// by the minimal-set rule; the joiner signs besides and doesn't count
// (chain-tx envelope.rs:1178-1198, chain-exec handlers/membership.rs:39-43).
// { ok, words }: ok when `signer` meets the rule alone; null with no rules
// in force (`pol` null) or while they are read.
export function joinUnderRules(pol, signer, names = () => null) {
  if (!pol || typeof pol !== "object") return null;
  const r = (pol.rules || []).find((x) => x && x.class === "policy");
  if (!r) return { ok: false, words: tr("Your identity's signing rules don't say which wallets approve a new one, so no wallet can join it now.") };
  if (signer && meetsAlone(pol, "policy", signer)) return { ok: true, words: tr`Your identity's signing rules let ${short(signer)} approve a new wallet by itself.` };
  return { ok: false, words: tr`Your identity's signing rules need ${treeWords(r.tree, pol.members, names)} to approve a new wallet, and this validator's wallet signs too. This form signs with one wallet of your identity, so add this validator's wallet from Signing rules on the validator of a wallet already in your identity.` };
}

function addWalletForm(C, id) {
  const { S, A, F, f, busy, acct, name, field, note, addrInput } = C;
  const me = lc(myWallet(S)), now = nodeNow(S);
  const held = heldJoin(S, id ? id.principalId : null, now);
  if (held && (id || same(held.joining, me))) return joinSecond(C, held);
  // who signs what
  let target = id, signer = null, joining = null, joinerFirst = false, targetNote = null;
  if (id) {
    if (inIdentity(id, acct)) { signer = acct; joining = lc(String(f.wallet || "").trim()); }
    else { joinerFirst = true; joining = acct; signer = lc(f.signer || (inIdentity(id, me) ? me : id.wallets[0])); }
  } else {
    joining = me;
    if (acct && acct !== me) {
      const t = identityOf(S, A, acct);
      target = t && t !== "?" ? t : null;
      signer = acct;
      if (t === undefined) targetNote = ["dim", "Checking this wallet's identity…"];
      else if (!target) targetNote = ["bad", "This wallet isn't in an identity. Connect a wallet of your identity, or this validator's wallet."];
    } else {
      joinerFirst = true;
      const m = lc(String(f.member || "").trim());
      if (m && isAddress(m) && !checksumOk(String(f.member).trim())) targetNote = ["bad", CASE_WRONG];
      else if (m && isAddress(m)) {
        const t = identityOf(S, A, m);
        target = t && t !== "?" ? t : null;
        signer = m;
        targetNote = t === undefined ? ["dim", "Checking…"] : target ? ["ok", ["That wallet is in ", target.handle ? h("b", displayHandle(target.handle)) : "an identity", ` (${walletsWords(target.wallets.length, walletCap(S))}).`]] : ["bad", "That wallet isn't in an identity."];
      } else if (m) targetNote = ["bad", "An address is 0x and 40 characters, digits and a to f."];
    }
  }
  // the new wallet as typed: a mixed case that fails its checksum is refused, not lowered
  const typed = id && !joinerFirst ? String(f.wallet || "").trim() : "";
  const problem = typed && addressProblem(typed) === CASE_WRONG ? [CASE_WRONG, null] : joinProblem(S, A, target, joining, now);
  // at the node's most, else at 16 with no number said (lib.js walletStop)
  const cap = walletCap(S), full = !!target && target.wallets.length >= walletStop(S);
  // the signing rules of the identity concerned: this one's (its form is
  // drawn only with none in force, identityPage), or, where this
  // validator's wallet joins another, that one's, read from the node
  const pol = rulesOfIdentity(S, A, id ? id.principalId : target ? target.principalId : null);
  const ruled = !id && target ? joinUnderRules(pol, signer) : null;
  const ruleStop = !!(ruled && !ruled.ok);
  // with no rules in force, the identity control rule for the identity
  // joined, from its control read: Sign waits for that read whatever the
  // rule version says, and only a read saying the rule doesn't run lets
  // the join go without it; the rule version words the signer only
  const ctl = pol === null && target ? controlOfIdentity(S, A, target.principalId) : undefined;
  // adding to this identity from the new wallet: once the read says the
  // control rule decides, only a long-standing wallet can sign next, so
  // the chooser lists those and starts at the first of them
  const seniorsOnly = !!(id && joinerFirst && controlRead(ctl) && ctl.controlRule);
  if (seniorsOnly && !f.signer && !longStanding(ctl, signer)) signer = lc(id.wallets.find((w) => longStanding(ctl, w)) || signer);
  const ctrl = pol === null && target && !(controlRead(ctl) && !ctl.controlRule) ? joinUnderControl(ctl, signer, now) : null;
  const ctlOn = pol === null && target ? controlDecides(S, ctl) : false;
  const ctlStop = !!(ctrl && ctrl.stop);
  const waits = ctrl && ctrl.waits ? ctrl.waits : null;
  // a read the join hangs on is out, 404, 503 or null: the identity's
  // signing rules, or with none in force its control read
  const readsOut = !!(target && (pol === undefined || pol === "?" || (ctrl && ctrl.stop && controlHeld(ctl))));
  // nothing can be signed: no fee line, no window, no order of signing,
  // no chooser of who signs next
  const stop = !!(problem || full || ruleStop);
  const blocked = stop || readsOut || ctlStop;
  const nn = full ? ["bad", overWords(cap)] : problem ? ["bad", problem[0]] : problem === undefined && joining ? ["dim", "Checking that wallet…"] : joining && !F.msg && !ruleStop && !readsOut && !(ctlStop && ctrl.stop[0] === "bad") ? ["ok", "That wallet can join."] : null;
  const by = `by ${whenHere(sec(now + JOIN_VALID_MS))}`;
  // nothing said of who must sign by when while a read it hangs on is out
  const keep = blocked || ctlStop || pol === undefined || pol === "?" ? null : h("p.cap.m0", ruled ? tr`${ruled.words} It and this validator's wallet must sign ${by}.`
    : waits ? tr`Both wallets must sign ${by}. The join then waits ${waits.delay}, and any long-standing wallet of your identity can cancel it.` : tr`Both wallets must sign ${by}.`);
  // the target's rules while read, unread, or not met from this form
  // (this identity's own too: with none in force its control read decides)
  const rulesNote = target && !problem && !full ? (pol === undefined ? ["dim", "Checking your identity's signing rules…"]
    : pol === "?" ? ["dim", ID_RULES_UNREAD]
      : ruleStop ? ["bad", ruled.words] : null) : null;
  // kept on a stop that names the chosen wallet, so another can be chosen
  const pick = id && joinerFirst && !(stop || readsOut) ? field(tr("Which wallet of the identity signs next"), null, h("div.idchips", id.wallets.filter((w) => !seniorsOnly || longStanding(ctl, w)).map((w) => h("button", { type: "button", class: `idchip mono${same(w, signer) ? " on" : ""}`, "aria-pressed": same(w, signer) ? "true" : "false", disabled: busy, onclick: () => { f.signer = lc(w); A.rerender(); } }, short(w))))) : null;
  const fields = h("div.card.sendcard",
    blocked ? null : joinSteps(0, joinerFirst),
    id && !joinerFirst ? field(tr("New wallet"), null, addrInput("wallet", "New wallet"), note(nn), lowerNote(f.wallet)) : null,
    id && joinerFirst ? [h("div.idtarget", h("span.label", tr("New wallet")), h("div.idfull", fullAddr(joining)), note(nn)), pick] : null,
    !id ? h("div.idtarget", h("span.label", tr("Joining")), h("div.idfull", fullAddr(joining)), h("p.cap.m0", tr("This validator's wallet.")), note(nn)) : null,
    !id && acct !== me ? h("div.idtarget", h("span.label", tr("Your identity")), target ? h("div.idfull", displayHandle(target.handle) || short(target.principalId)) : null, note(targetNote)) : null,
    !id && acct === me ? field(tr("A wallet already in your identity"), null, addrInput("member", "A wallet already in your identity"), note(targetNote), lowerNote(f.member)) : null,
    keep, note(rulesNote), note(target && !problem && !full && ctlStop ? ctrl.stop : null), oneWallet(pol));
  const ready = !!(target && signer && joining && problem === null && !full && isAddress(signer) && (pol === null || !!(ruled && ruled.ok)) && !ctlStop);
  // who signs stays said while a read is out (by the rule version)
  const who = stop
    ? { ok: true, words: id && inIdentity(id, acct) ? tr("A wallet in this identity.") : tr("Connected.") }
    : !id && acct !== me
      ? (!target ? { ok: false, words: tr("Connect a wallet of your identity, or this validator's wallet.") }
        : !ctlOn ? { ok: true, words: tr("A wallet in your identity. It signs first, then this validator's wallet.") }
          // the control rule decides: a check only once the read says this
          // wallet is long-standing; while the read is out, who signs, with
          // the info icon; read and not long-standing, the form's stop
          : !controlRead(ctl) ? { ok: true, next: true, words: tr("A long-standing wallet of your identity signs first, then this validator's wallet.") }
            : !longStanding(ctl, signer) ? { ok: false, words: tr`${short(signer)} isn't long-standing yet. Connect a long-standing wallet of your identity.` }
              : { ok: true, words: tr("A long-standing wallet of your identity. It signs first, then this validator's wallet.") })
      : joinerFirst
        ? { ok: !!joining, words: [tr("The new wallet. It signs first, then "), signer ? mono(signer) : "a wallet of the identity", "."] }
        : { ok: true, words: tr("A wallet in this identity. It signs first, then the new wallet.") };
  return {
    fields, ready, who, blocked, join: true,
    what: joining && target ? [mono(joining), waits ? tr` joins ${displayHandle(target.handle) || "the identity"} on ${dayWords(waits.fromMs)} at the earliest, after 00:00 UTC, unless a long-standing wallet cancels it first or it can no longer apply then.` : tr` joins ${displayHandle(target.handle) || "the identity"} once both wallets sign.`] : null,
    payer: target ? { kind: "identity", account: target.principalId } : null,
    spec: () => ({ op: "IDENTITY_JOIN", principal: target.principalId, signer, body: { wallet: joining }, validMs: JOIN_VALID_MS, joining, firstRole: joinerFirst ? 4 : 0, next: joinerFirst ? signer : joining }),
    probe: () => ({ opType: "IDENTITY_JOIN", principal: target.principalId, signer, body: { wallet: joining && isAddress(joining) ? joining : "0x" + "11".repeat(20) }, validForMs: JOIN_VALID_MS }),
    check: () => checkCard(S, [["wallet", tail4(joining), "the wallet joining", true]]),
  };
}

// The join, its first signature held: the other wallet signs the same draft.
function joinSecond(C, held) {
  const { S, name } = C;
  const next = held.next || held.joining, joinerFirst = held.sigRole === 4;
  const first = joinerFirst ? held.joining : held.signer;
  const wallets = foundWallets();
  const fields = h("div.card.sendcard",
    joinSteps(1, joinerFirst),
    h("div.idtarget", h("span.label", tr("New wallet")), h("div.idfull", fullAddr(held.joining))),
    h("p.cap.m0", tr`${short(first)} signed. ${holdWords(held.until)}`),
    wallets.length > 1 ? h("p.cap.mt8", tr`If ${short(next)} is in another wallet app in this browser, choose it below.`) : null);
  const F = flow(S);
  const now = same(F.account, next);
  return {
    fields, ready: true, second: true, held, others: wallets, join: true,
    what: [mono(held.joining), " joins the identity once ", mono(next), " signs."],
    who: { ok: true, next: !now, words: now ? `${short(next)}. It signs second.` : [tr("Next, switch to "), mono(next), ` in ${name}.`] },
    payer: { kind: "identity", account: held.principal }, maxFee: String(held.typedData.message.header.maxFee),
    check: () => checkCard(S, [["wallet", tail4(held.joining), "the wallet joining", true]]),
  };
}

// The delegation's safe starting point (safety audit A2, B1-B9): this
// wallet only, a date a year out, and no collection until the holder picks
// one. Every wallet and any collection stay choices made on purpose; an end
// date is always there, at most a year out (TERM_WORDS).
export const DELEG_DEFAULTS = { covers: "wallet", tokens: "all" };
const YEAR_S = 365 * 86400;
// The first and the last day a delegation can end on, from the node's now
// (yyyy-mm-dd): tomorrow, and a year out.
const dayAfter = (nowSec) => new Date((Math.floor(nowSec / 86400) + 1) * 86400000).toISOString().slice(0, 10);
// A year from the node's now, as the date field writes it (yyyy-mm-dd).
export const yearOut = (nowSec) => new Date((Math.floor(nowSec / 86400) * 86400 + YEAR_S) * 1000).toISOString().slice(0, 10);
const dflt = (f, k) => (f && f[k]) || DELEG_DEFAULTS[k];
// Once the chain runs the identity extras (P61 A2), a primary address
// (997) must name a wallet of this identity, so it covers every wallet in it.
const primaryRule = (S, f) => opsOpen(S, EXTRAS_OP) && Number(f && f.useCase) === 997;
const coversOf = (S, f) => (primaryRule(S, f) ? "identity" : dflt(f, "covers"));

// The delegation as one sentence, as the holder fills it in: who, can do
// what, with which collection, for whom, until when. Use 1 (All) says the
// uses it covers, never "anything".
const VERBS = { 1: "act in every use a delegation covers, minting, airdrops and voting among them, with", 2: "mint", 3: "receive airdrops of", 4: "vote with", 17: "receive mints of" };
export function delegationSentence({ S, id, f, acct }) {
  const to = String((f && f.delegate) || "").trim();
  const u = Number(f && f.useCase);
  if (!isAddress(to) || !u) return tr("Choose a delegate and what it can do.");
  if (!f.collection) return tr("Choose a collection.");
  const d = short(to);
  const who = coversOf(S, f) === "wallet" ? `${short(acct)} only` : `every wallet in ${id && id.handle ? displayHandle(id.handle) : "this identity"}`;
  const coll = f.collection;
  const cname = same(coll, ALL_COLLECTIONS) ? "any collection" : collectionName(coll);
  const what = f.tokens === "one" && f.token ? tr`${cname} token ${f.token}` : cname;
  const exp = expiryOf(dateOf(S, f));
  const until = exp ? `, until ${dayDate(Math.floor(exp / 86400), true)}` : "";
  if (u === 997) return tr`${d} becomes the primary wallet for ${who}${until}.`;
  if (u === 998) return tr`${d} can manage delegations for ${who}${until}.`;
  const verb = u === 2 && same(coll, ALL_COLLECTIONS) && f.tokens !== "one" ? "mint from any collection" : VERBS[u] ? `${VERBS[u]} ${what}` : `use ${what} for ${useCaseName(u).toLowerCase()}`;
  return tr`${d} can ${verb} for ${who}${until}.`;
}
// The form's end date: the holder's, else a year from the node's now.
const dateOf = (S, f) => (f && f.date != null ? f.date : yearOut(Math.floor(nodeNow(S) / 1000)));

// The broad uses, which hand the delegate more than one use or a say over
// the holder's own records: what the delegate can then do, by P61 4.1's
// meaning (1 every use; 17 mints sent to the delegate; 997 the identity's
// primary address; 998 a delegation manager). Sign waits until the holder
// confirms it.
export const BROAD_USES = [1, 17, 997, 998];
export function broadWords(u, d, who, what) {
  switch (Number(u)) {
    case 1: return tr`${d} can then act for ${who} in every use a delegation covers, minting, airdrops and voting among them, with ${what}.`;
    case 17: return tr`Tokens minted for ${who} from ${what} then go to ${d}.`;
    case 997: return tr`${d} then becomes the primary wallet for ${who}.`;
    case 998: return tr`${d} then becomes a delegation manager for ${who}: it can make and change delegations for ${who}.`;
    default: return null;
  }
}

function delegationForm(C, id, member) {
  const { S, A, f, busy, acct, field, note, addrInput } = C;
  // no collection until the holder picks one; "Any collection" is one choice of them
  const coll = f.collection || null;
  const chip = (c) => h("button", { type: "button", class: `idchip${same(c.contract, coll) ? " on" : ""}`, "aria-pressed": same(c.contract, coll) ? "true" : "false", disabled: busy, onclick: () => { f.collection = c.contract; A.rerender(); } }, c.name);
  const sel = h("span", { class: `inp idsel${busy ? " locked" : ""}` }, h("select.v", { disabled: busy, "aria-label": tr("Use"), onchange: (e) => { f.useCase = e.target.value; A.rerender(); } },
    h("option", { value: "", selected: !f.useCase }, "Choose a use"),
    // with the identity extras a manager (998) has its own screen
    USE_CASES.filter(([n]) => !(opsOpen(S, EXTRAS_OP) && n === MANAGER)).map(([n, nm]) => h("option", { value: String(n), selected: String(f.useCase) === String(n) }, nm))));
  const to = String(f.delegate || "").trim();
  let dn = null;
  if (to) {
    if (!isAddress(to)) dn = ["bad", "An address is 0x and 40 characters, digits and a to f."];
    else if (!checksumOk(to)) dn = ["bad", CASE_WRONG];
    else if (isZeroAddress(to)) dn = ["bad", "That's the zero address."];
    else if (primaryRule(S, f) && !inIdentity(id, to)) dn = ["bad", EXTRAS_WORDS.PRIMARY_NOT_BOUND];
  }
  const oneToken = f.tokens === "one";
  const tw = oneToken ? tokenWord(f.token || "") : ZERO32;
  // always a date, after today and at most a year out (TERM_WORDS)
  const date = dateOf(S, f);
  const exp = expiryOf(date);
  const nowSec = Math.floor(nodeNow(S) / 1000);
  const last = yearOut(nowSec), lastExp = expiryOf(last);
  const tooLate = exp !== null && exp > lastExp;
  const expOk = exp !== null && exp > nowSec && !tooLate;
  const expNote = date && (exp === null || exp <= nowSec) ? ["bad", "Pick a day after today."] : tooLate ? ["bad", `${TERM_WORDS} Pick ${dayDate(Math.floor(lastExp / 86400), true)} or earlier.`] : null;
  const wallet = coversOf(S, f) === "wallet";
  const isOn = (key, value) => (key === "covers" ? coversOf(S, f) : dflt(f, key)) === value;
  const radio = (key, value, label) => h("button", { type: "button", class: `idchip${isOn(key, value) ? " on" : ""}`, "aria-pressed": isOn(key, value) ? "true" : "false", disabled: busy, onclick: () => { f[key] = value; A.rerender(); } }, label);
  // the broad uses: what the delegate can then do, confirmed before Sign
  // (the confirm holds for this delegate, use, collection and cover only)
  const u = Number(f.useCase);
  const who = wallet ? `${short(acct)} only` : "every wallet in this identity";
  const cname = !coll ? null : same(coll, ALL_COLLECTIONS) ? "any collection" : collectionName(coll);
  const broad = BROAD_USES.includes(u) && to && !dn && coll ? broadWords(u, short(to), who, oneToken && f.token ? `${cname} token ${f.token}` : cname) : null;
  const broadKey = broad ? [u, lc(to), lc(coll), wallet ? "w" : "i", oneToken ? f.token : ""].join("|") : null;
  const confirmed = !broad || f.broadOk === broadKey;
  const fields = h("div.card.sendcard",
    field(tr("Delegate"), null, addrInput("delegate", "Delegate"), note(dn), lowerNote(to)),
    field(tr("Use"), null, sel),
    field(tr("Collection"), null, h("div.idchips", COLLECTIONS.map(chip)), coll ? null : note(["info", tr("Choose a collection.")])),
    field(tr("Covers"), null, h("div.idchips", primaryRule(S, f) ? null : radio("covers", "wallet", tr`Only ${short(acct)}`), radio("covers", tr("identity"), tr("Every wallet in this identity")))),
    field(tr("Tokens"), null, h("div.idchips", radio("tokens", "all", tr("All tokens")), radio("tokens", "one", tr("One token"))),
      oneToken ? h("span", { class: `inp mt8${busy ? " locked" : ""}` }, h("input.v", { type: "text", inputmode: "numeric", autocomplete: "off", placeholder: tr("Token ID"), "aria-label": tr("Token ID"), value: f.token || "", disabled: busy, oninput: (e) => { f.token = e.target.value.trim(); A.rerender(); } })) : null,
      oneToken && f.token && tw === null ? note(["bad", tr("A token ID is a whole number.")]) : null),
    field(tr("Until"), null,
      h("span", { class: `inp${busy ? " locked" : ""}` }, h("input.v", { type: "date", "aria-label": tr("Until"), value: date || "", min: dayAfter(nowSec), max: last, disabled: busy, oninput: (e) => { f.date = e.target.value; A.rerender(); } })),
      expNote ? note(expNote) : h("p.cap.m0", TERM_LINE)),
    broad ? field(tr("Before you sign"), null, note(["bad", broad]),
      h("div.idchips", h("button", { type: "button", class: `idchip${confirmed ? " on" : ""}`, "aria-pressed": confirmed ? "true" : "false", disabled: busy, onclick: () => { f.broadOk = confirmed ? null : broadKey; A.rerender(); } }, tr("I understand what this lets it do")))) : null);
  const ready = !!(f.useCase && to && !dn && coll && (!oneToken || (f.token && tw)) && expOk && confirmed);
  const body = () => delegationBody({ collection: coll, delegate: to, useCase: Number(f.useCase), token: oneToken ? f.token : null, expiry: expOk ? exp : null });
  const principal = wallet ? null : id.principalId;
  const expiryMeaning = exp == null ? null : `${dayDate(Math.floor(exp / 86400), true)}, 00:00 UTC`;
  return {
    fields, ready, who: member(inIdentity(id, acct)),
    // what it does is the headline's own line (delegationSentence), so it isn't said twice
    payer: wallet ? { kind: "wallet", account: acct } : { kind: "identity", account: id.principalId },
    spec: () => ({ op: "DELEGATION_SET", principal, signer: acct, body: body() }),
    probe: () => ({ opType: "DELEGATION_SET", principal, signer: acct, body: delegationBody({ collection: coll || ALL_COLLECTIONS, delegate: to && isAddress(to) ? to : "0x" + "11".repeat(20), useCase: Number(f.useCase || 2), token: null, expiry: expOk ? exp : lastExp }) }),
    check: () => checkCard(S, [["delegate", to ? tail4(to) : "…", "the delegate", true], ["useCase", String(f.useCase || "…"), f.useCase ? useCaseName(f.useCase) : null], ["collection", coll ? tail4(coll) : "…", coll ? collectionName(coll) : null, true], ["expiry", String(expOk ? exp : "…"), expiryMeaning]]),
  };
}

// What to check in the wallet before it signs: a table of what the
// wallet shows and what it means, the fee limit once the draft is back.
// Each line: [field, value as the wallet shows it, meaning, ends (the value
// is an address's last digits)].
function checkCard(S, lines) {
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet";
  const cur = curOf(S);
  // the draft's own figure (signing, held, or drafted in the background);
  // until then, or when that draft failed, the fee line's without the raw number
  const drafted = F.draft && F.draft.fee ? String(F.draft.fee.maxFee) : F.heldFee || preMost(F);
  const most = drafted || F.probeMost || null;
  if (!isBusy(F)) F.shownMost = most;
  const pretty = (x) => `${amount(x, { dp: 18 }).replace(/\.?0+$/, "")} ${cur}`;
  const fee = drafted ? ["maxFee", drafted, `at most ${pretty(drafted)}, written with 18 decimal places`]
    : most ? ["maxFee", "", `at most ${pretty(most)}`] : null;
  const all = [...lines, ...(fee ? [fee] : [])];
  // what the wallet opens with, so the holder knows the request is this one
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("p.small.idwallet", tr`${name} opens a Signature request from this page. Under Message, find these lines.`),
    h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
      h("tbody", all.map(([k, v, meaning, ends]) => h("tr", h("td", h("span.idfield", k), v ? [" ", ends ? h("span.idends", "ends ", h("span.tail", v)) : h("span.tail", v)] : null), h("td", meaning || "–"))))));
}

function actionRow(S, A, id, path, form, fee) {
  const F = flow(S), name = F.wallet.info.name || "your wallet";
  const busy = isBusy(F);
  if (busy) {
    const signing = F.phase === "signing" || F.phase === "signing2" || F.phase === "signingM";
    const words = signing ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting the change ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words),
      h("p.small.dim.m0", signing ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until you sign."))),
      signing ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; if (F.keptDoc) { dropDoc(F.keptDoc); F.keptDoc = null; } Object.assign(F, { phase: F.phase === "signing2" ? "second" : "idle", draft: null }); A.rerender(); } }) : null);
  }
  const short_ = !!(fee && fee.short);
  // a merge's held draft: each wallet that still has to sign, then it goes out
  if (form.collect) {
    const missing = mergeMissing(form.held);
    const here_ = missing.includes(lc(F.account));
    const others = (form.others || []).filter((w) => w !== F.wallet);
    return h("div.signrow", h("div.btns",
      here_ ? btn(tr`Sign with ${short(F.account)} in ${name}`, { on: () => signMerge(S, A, form.held, F.wallet), disabled: short_ }) : btn(tr`Sign in ${name}`, { on: () => signMerge(S, A, form.held, F.wallet), disabled: short_ || !missing.length }),
      others.map((w) => btn(tr`Sign with ${w.info.name || "another wallet"}`, { cls: "btn-ghost", on: () => signMerge(S, A, form.held, w), disabled: short_ })),
      btn(tr("Start over"), { cls: "btn-quiet", on: () => { dropMerge(S); F.form = {}; F.msg = null; A.rerender(); } })),
    h("p.cap", tr("Nothing changes until every wallet signs.")));
  }
  if (form.second) {
    const next = form.held.next || form.held.joining;
    // the other wallets, by provider: the browser's own wallet comes back as
    // a new object on each look, and is still the one already connected
    const others = (form.others || []).filter((w) => w.provider !== F.wallet.provider);
    return h("div.signrow", h("div.btns", btn(tr`Sign with ${short(next)} in ${name}`, { on: () => signSecond(S, A, form.held, F.wallet), disabled: short_ }),
      others.map((w) => btn(tr`Sign with ${w.info.name || "another wallet"}`, { cls: "btn-ghost", on: () => signSecond(S, A, form.held, w), disabled: short_ })),
      btn(tr("Start over"), { cls: "btn-quiet", on: () => { dropJoin(S); F.form = {}; F.msg = null; A.rerender(); } })),
    h("p.cap", tr("Nothing changes until both wallets sign.")));
  }
  const ok = form.ready && (!form.who || form.who.ok) && !short_ && !form.blocked && !form.rulesStop;
  const merge = path === MERGE_PATH;
  return h("div.signrow", h("div.btns", btn(merge ? tr`Start signing in ${name}` : tr`Sign with ${name}`, { on: () => start(S, A, id, form), disabled: !ok }), btn(tr("Cancel"), { href: "/identity", cls: "btn-quiet" })),
    ok ? h("p.cap", form.join ? tr("Nothing changes until both wallets sign.") : merge ? tr("Nothing changes until every wallet signs.") : form.ruled ? tr("Nothing changes until enough wallets sign.") : tr("Nothing changes until you sign.")) : null);
}

// ---------------------------------------------------------------- signing
// A screen's Sign press with its form (`form.spec()`, `form.ready`, `form.who`); tests
// press it with a form of their own.
export const startChange = (S, A, id, form) => start(S, A, id, form);
async function start(S, A, id, form) {
  const F = flow(S);
  // a second press while the first is under way drafts nothing
  if (isBusy(F)) return;
  let spec = form.spec();
  // a wallet that can't sign this change never gets it, whatever pressed Sign
  if (!spec || !form.ready || (form.who && !form.who.ok) || F.managers || isBusy(F)) return;
  // a change that keeps the wallet or identity safe (the end of an
  // Auto-approve) takes another free safety line when this browser holds
  // a number unsent on its own (pending.js lineFor)
  const line = lineFor(S, { ...spec, principal: spec.principal || null, signer: spec.signer || lc(F.account) });
  if (line.wait) { F.msg = waitNote(F, line); return A.rerender(); }
  if (line.lane !== Number(spec.nonceLane || 0)) spec = { ...spec, nonceLane: line.lane };
  // a change in this one's namespace that holds a number unsent (a held
  // merge or join, a press in any tab): it waits, and nothing is drafted.
  // A request this browser keeps is weighed after the draft, against the
  // node's next number; changes on their way don't hold it up: this one
  // stacks after them (pending.js unsentWait, then starting's choice).
  const wait = unsentWait(S, { op: spec.op, principal: spec.principal || null, signer: spec.signer || lc(F.account), nonceLane: spec.nonceLane || 0 }, null, () => A.rerender());
  if (wait) { F.msg = wait; return A.rerender(); }
  // Under signing rules (rule version 9) a change a rule governs is signed
  // here first, then by the rule's other signers (rules.js, cosign.js).
  const ruled = underRules(S, spec);
  if (ruled === undefined) { F.msg = tr("Reading this identity's signing rules. Sign again in a moment."); return A.rerender(); }
  // proxy TDH from a wallet the money rule doesn't name: stopped, the proxy as it was
  const lentStop = ruled ? lentTdhStop(S, spec.op, spec.signer) : null;
  if (lentStop) { F.msg = lentStop; return A.rerender(); }
  // the fee limit the screen showed when Sign was pressed (the check
  // table's, else the fee line's), kept before any step that must go first
  // redraws the screen: the change is held to it
  const seen = big(F.shownMost) !== null ? String(F.shownMost) : big(F.probeMost) !== null ? String(F.probeMost) : null;
  // a step that must go first (rules.js `managersNote`'s revokes), then
  // this change at the nonce after its own
  const pre = form.before ? await form.before() : true;
  if (!pre) return;
  const at = (x) => ({ ...(pre.nonce != null ? { ...x, nonce: pre.nonce, nonceLane: 0 } : x), ...(pre.nothing ? { nothing: pre.nothing } : {}) });
  // under signing rules a proxy's send is on its way once its first
  // signature is in a request (or the request went straight to the node):
  // the next send waits for it in a block, so its names come back cleanly
  // if it fails or runs out of time (ptdh.js `lendSent`); any stop before
  // leaves the proxy as it was
  if (ruled) {
    const out = await signFirst(S, A, F, at(seen !== null && ruled.shown == null ? { ...ruled, shown: seen } : ruled));
    if (spec.lendNext && out && out.txId) lendSent(spec.lendNext, { txId: out.txId, until: out.until, at: out.at, kind: !out.sent ? "request" : out.lost ? "lost" : "sent" });
    return out;
  }
  // the number this press chooses is held for it until it returns, so no
  // other press in any tab takes it meanwhile (pending.js)
  const token = {};
  try { return await starting(S, A, id, form, at(seen !== null ? { ...spec, shown: seen } : spec), token); } finally { freeNumbers(S, token); }
}
// The change asked for, as the whole draft check reads it (wallet-api.js
// checkedDraft): the request as sent, with the chain's body (a creation's
// request carries the handle the node turns into its body), signed by the
// wallet entry 0 names, with its key, in the line asked (0 unless asked).
const checkAsk = (spec, signer, ask) => ({ ...ask, opType: spec.op, keyType: 1, signer, nonceLane: ask.nonceLane != null ? Number(ask.nonceLane) : 0, body: spec.body });
// A refusal of the whole check, or of a draft's number: its sentence, with
// what already went out when a step before it sent something (`nothing`),
// and the reason under Details (send.js refusalOf).
function refuseDraft(F, A, e, why, nothing) {
  const r = refusalOf(e, why);
  const msg = nothing ? `${r.words} ${nothing}` : r.words;
  Object.assign(F, { phase: "idle", draft: null, msg, why: r.why, whyOf: msg });
  return A.rerender();
}
// The wallet signs a checked draft's own typed data, as account `acct`
// (send.js signChecked), in the chain's form.
const signChecked = async (w, acct, ck) => normalizeSig(await walletSigns(w, acct, ck));
async function starting(S, A, id, form, spec, token) {
  const F = flow(S);
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const signer = spec.signer || lc(F.account);
  // what a stop here says stands: the managers' revokes, once on the
  // chain (start's pre-step, carried as spec.nothing)
  const none = spec.nothing || "Nothing was changed.";
  // a stop's words, with what already went out when a step sent it (as
  // rules.js signing says them)
  const also = (words) => (spec.nothing ? `${words} ${spec.nothing}` : words);
  // the fee limit the screen showed when Sign was pressed: the check
  // table's, else the fee line's (a screen with no table). The draft is held
  // to it, so nothing is signed before one shows.
  const shown = spec.shown != null ? big(spec.shown) : big(F.shownMost) !== null ? big(F.shownMost) : big(F.probeMost);
  // a change asked at a number of its own (a step of a run) asks for it
  let ask = { ...draftReq(spec, F.account), ...(spec.nonce != null ? { nonce: String(spec.nonce), nonceLane: Number(spec.nonceLane || 0) } : spec.nonceLane ? { nonceLane: Number(spec.nonceLane) } : {}) };
  Object.assign(F, { phase: "drafting", msg: null, why: null, draft: null });
  A.rerender();
  // drafted at the node's number, then again at a higher one when this
  // browser's own changes hold it (pending.js reserveNumbers), the number
  // asked for then checked in the draft
  // `since`: the node's own next number, from the first draft
  let d, ck, since = null;
  for (;;) {
    try {
      const r = await postJson(DRAFT, ask);
      d = r && r.data;
    } catch (e) {
      if (F.req !== req) return;
      return refused(S, A, spec, e);
    }
    if (F.req !== req) return;
    // no fee shown yet, or fees rose since the table showed its limit:
    // show this draft's first, and sign at the next press
    const dm = d && d.fee ? big(d.fee.maxFee) : null;
    if (shown === null) {
      if (dm !== null) F.pre = { key: JSON.stringify(draftReq(spec, F.account)), state: "ok", maxFee: dm.toString() };
      Object.assign(F, { phase: "idle", draft: null, msg: also(FEE_NOT_SHOWN) });
      return A.rerender();
    }
    if (dm !== null && dm > shown) {
      F.pre = { key: JSON.stringify(draftReq(spec, F.account)), state: "ok", maxFee: dm.toString() };
      Object.assign(F, { phase: "idle", draft: null, msg: also(`Fees went up while you filled this in. The fee can now be as much as ${feeAmount(dm.toString(), true)} ${curOf(S)}. Check it, then sign again.`) });
      return A.rerender();
    }
    // the one whole draft check: exactly the change asked, its limits at most
    // what the table showed and within the chain's fees; the page's own
    // typed data in place of the node's
    // on a safety line (8 to 15) an identity's change is taken as under no
    // rules of the signing wallet's own, as the signing rules' screens take
    // it; the chain's own check of them holds regardless
    const ownRules = spec.principal && Number(ask.nonceLane || 0) >= 8 ? { walletRules: null } : {};
    try { ck = checkedDraft(d, checkAsk(spec, signer, ask), draftCtx(S, { mostFee: shown.toString(), ...ownRules })); } catch (e) { return refuseDraft(F, A, e, undefined, spec.nothing); }
    const hd = ck.typedData.message.header;
    // the figure the table shows is the limit the wallet signs
    if (d.fee && d.fee.maxFee != null && big(d.fee.maxFee) !== big(hd.maxFee)) return refuseDraft(F, A, null, "its fee limit isn't the one shown", spec.nothing);
    const stale = staleWhy(S, hd);
    if (stale) return refuseDraft(F, A, null, stale, spec.nothing);
    const own = { op: spec.op, principal: spec.principal || null, signer };
    if (ask.nonce != null) {
      // a number asked for: never one another change here holds, and held
      // for this press as one across every tab (pending.js reserveAt)
      const held = await reserveAt(S, own, hd, { token, F, req }, { since });
      if (F.req !== req) return;
      if (held.wait) { Object.assign(F, { phase: "idle", draft: null, msg: waitNote(F, held, also(held.wait)) }); return A.rerender(); }
      break;
    }
    // chosen and held as one across every tab (pending.js reserveNumbers)
    const next = await reserveNumbers(S, own, hd, 1, { token, F, req }, () => A.rerender());
    if (F.req !== req) return;
    if (next.wait) { Object.assign(F, { phase: "idle", draft: null, msg: waitNote(F, next, also(next.wait)) }); return A.rerender(); }
    if (big(next.nonces[0]) === big(hd.nonce)) break;
    ask = { ...ask, nonce: next.nonces[0], nonceLane: Number(hd.nonceLane) };
    since = hd.nonce;
  }
  // the fee comes from the payer's balance: checked again with the draft's own figure
  const short_ = feeShort(S, form, d);
  if (short_) { Object.assign(F, { phase: "idle", msg: also(short_) }); return A.rerender(); }
  // a merge: the draft's own list of wallets, each to sign the same draft;
  // the connected one signs first when it is one of them
  if (spec.op === "IDENTITY_MERGE") {
    const rows = Array.isArray(d.signatures) ? d.signatures.map((r) => ({ role: Number(r.role), signer: lc(r.signer) })) : [];
    // a side under a policy: its rows exactly the wallets picked for it
    const sideIs = (role, list) => !list || JSON.stringify(rows.filter((r) => r.role === role).map((r) => r.signer).sort()) === JSON.stringify(list.map(lc).sort());
    const ok = rows.length >= 2 && rows[0].role === 0 && same(rows[0].signer, signer) && rows.every((r) => isAddress(r.signer) && [0, 2, 5].includes(r.role)) && sideIs(2, spec.cosigners) && sideIs(5, spec.mergeSources);
    if (!ok) return refuseDraft(F, A, null, "its list of wallets isn't the merge's", spec.nothing);
    // held with the whole check's record, so every later signature is
    // checked whole again first (signMerge, wallet-api.js restoreDraft)
    const rec = { txId: lc(ck.txId), principal: lc(spec.principal), from: lc(spec.body.from), keepHandle: Number(spec.body.keepHandle), unsigned: ck.unsigned, typedData: ck.typedData, kept: keepDraft(ck), rows, sigs: {}, until: Number(ck.typedData.message.header.expiresAt), feePayer: payerFrom(d), merge: d.merge || null, names: spec.names || { p: short(spec.principal), q: short(spec.body.from) }, warn: spec.warn || null };
    holdMerge(S, rec);
    Object.assign(F, { phase: "idle", draft: null });
    if (rows.some((r) => same(r.signer, F.account))) return signMerge(S, A, rec, F.wallet, req);
    return A.rerender();
  }
  // a detail: its words go to this computer's store before any wallet
  // signs, and the store's code must be the one the change carries
  if (spec.doc) {
    let kept = null, why = null;
    try { kept = await postJson(`${ID_API}/docs/statement`, { principal: spec.principal, slot: spec.body.slot, nonce: spec.doc.nonce, doc: D.toBase64(spec.doc.bytes), contentHash: spec.body.contentHash }); } catch (e) { kept = null; why = storeWords(e); }
    if (F.req !== req) return;
    if (!kept || !kept.data || !same(kept.data.contentHash, spec.body.contentHash)) {
      Object.assign(F, { phase: "idle", msg: also(why ? `This computer couldn't keep the words, so nothing was signed. ${why}` : "This computer couldn't keep the words, so nothing was signed. Try again in a moment.") });
      return A.rerender();
    }
    F.keptDoc = lc(spec.body.contentHash);
  }
  // a detail's words, kept for a change that won't go out
  const unkeep = () => { if (spec.doc) { dropDoc(spec.body.contentHash); F.keptDoc = null; } };
  F.draft = ck;
  F.phase = "signing";
  A.rerender();
  let sig;
  try {
    sig = await signChecked(F.wallet, F.account, ck);
  } catch (e) {
    if (F.req !== req) return;
    unkeep();
    Object.assign(F, { phase: "idle", draft: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. ${none}` : tr`${name} didn't sign. ${none}` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { unkeep(); Object.assign(F, { phase: "idle", draft: null, msg: tr`${name} gave a signature the chain can't use. ${none}` }); return A.rerender(); }
  if (spec.op === "IDENTITY_JOIN") {
    // held with the whole check's record, so the second signature is
    // checked whole again first (signSecond, wallet-api.js restoreDraft)
    holdJoin(S, { txId: lc(ck.txId), principal: lc(spec.principal), signer: lc(spec.signer), joining: lc(spec.joining), next: lc(spec.next), sigRole: spec.firstRole, unsigned: ck.unsigned, typedData: ck.typedData, kept: keepDraft(ck), sig, until: Number(ck.typedData.message.header.expiresAt), feePayer: payerFrom(d) });
    Object.assign(F, { phase: "idle", draft: null });
    return A.rerender();
  }
  return submit(S, A, req, { txId: ck.txId, unsigned: ck.unsigned, typedData: ck.typedData, feePayer: d.feePayer }, [{ role: 0, keyType: 1, sig }], describe(spec, id, form));
}
// A held join's or merge's draft checked whole again before another wallet
// signs it (wallet-api.js restoreDraft, against the request first checked
// and the fee limit the table showed then, both in its record), and still
// good now: a checked draft, or a throw with the words to show. One held
// before this check was kept has no record to check against, so it is
// never signed.
function restoreHeld(S, held) {
  if (!held || !held.kept) throw Object.assign(new Error("no record"), { words: tr("This was started before an update, so it can't be signed now. Start over.") });
  return restoreDraft(held.kept, draftCtx(S));
}

// A refusal: for a join refused for its wallet, the words go to the
// wallet's field and Sign stays off; anything else to the message, with
// `spec.nothing`, what already went out before this change (the
// managers' revokes), said in place of "Nothing was changed."
function refused(S, A, spec, e) {
  const F = flow(S);
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(String((e && e.data && e.data.error && e.data.error.message) || ""));
  const code = m ? m[1] : null;
  if (spec.op === "IDENTITY_JOIN" && (code === "REJOIN_WAIT" || code === "ADDRESS_BOUND")) {
    F.ask[`${code === "REJOIN_WAIT" ? "rejoin" : "bound"}:${lc(spec.joining)}`] = true;
    Object.assign(F, { phase: "idle", msg: null });
    if (F.hold) dropJoin(S);
    return A.rerender();
  }
  Object.assign(F, { phase: "idle", msg: withStands(refusalWords(e, { ruleVersion: S.chain?.rule_version ?? null }), spec.nothing) });
  return A.rerender();
}
// A refusal's words with what stands in place of "Nothing was changed."
// (or of ", so nothing was changed."), else after them.
function withStands(words, stands) {
  if (!stands) return words;
  if (words.includes("Nothing was changed.")) return words.replace("Nothing was changed.", stands);
  if (/, so nothing was changed\.$/.test(words)) return words.replace(/, so nothing was changed\.$/, `. ${stands}`);
  return `${words} ${stands}`;
}

// When the payer can't cover the draft's most: the words, else null.
function feeShort(S, form, d) {
  const most = d && d.fee ? big(d.fee.maxFee) : null;
  if (most === null || !form.payer) return null;
  const cur = curOf(S);
  const I = S.idv || {};
  const known = (acct) => { const v = flow(S).ask[`b:${lc(acct)}`]; return I.mine && same(acct, I.mine.principalId) && I.balance !== undefined ? (I.balance ? leftoverOf(I.balance) || "0" : "0") : v && v.value; };
  // rule version 7: the payer the draft names, its leftover or the signing wallet
  const fp = rulesV7(S.chain) && form.payer.kind === "identity" ? payerFrom(d) : null;
  if (fp) {
    const raw = known(fp.account);
    const need = (reserveOf(d.fee.maxFee, d.fee.worst) || most) + (fp.kind === "identity" ? form.amount || 0n : 0n);
    if (!digits(raw) || BigInt(raw) >= need) return null;
    return fp.kind === "identity" ? `Your identity has ${amount(raw)} ${cur} left, less than this needs.` : `${short(fp.account)} holds ${amount(raw)} ${cur}, less than the fee. ${getSome(cur)}`;
  }
  const raw = known(form.payer.account);
  const bal = digits(raw) ? BigInt(raw) : null;
  if (bal === null || bal >= most + (form.amount || 0n)) return null;
  return form.payer.kind === "identity" ? `The identity's balance is ${amount(raw)}. Add ${cur} first.` : `This wallet's balance is ${amount(raw)} ${cur}, less than the amount and the fee. ${getSome(cur)}`;
}

// What a held draft that can't be signed shows: the whole check's sentence
// with its reason under Details, or the words it was refused with.
const heldRefusal = (e) => (e && (e.mismatch || e.clock) ? refusalOf(e) : { words: (e && e.words) || refusalOf(null).words, why: null });
async function signSecond(S, A, held, w) {
  const F = flow(S);
  const req = ++F.req;
  const name = w.info.name || "your wallet";
  const next = held.next || held.joining;
  // the held draft, checked whole again before the second wallet sees it
  let ck;
  try { ck = restoreHeld(S, held); } catch (e) {
    const r = heldRefusal(e);
    Object.assign(F, { phase: "second", draft: null, msg: r.words, why: r.why, whyOf: r.why ? r.words : null });
    return A.rerender();
  }
  Object.assign(F, { wallet: w, phase: "signing2", msg: null, why: null });
  A.rerender();
  let sig;
  try {
    // the wallet signs only as its selected account: when that isn't
    // `next`, the holder switches it there and presses again (the page
    // follows accountsChanged)
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (F.req !== req) return;
    if (!(accounts || []).some((a) => same(String(a), next))) {
      Object.assign(F, { phase: "second", msg: tr`${name} is on ${short(String((accounts || [])[0] || ""))}. Switch to ${short(next)} in ${name}, then sign again.` });
      return A.rerender();
    }
    F.account = next;
    F.draft = { fee: { maxFee: ck.typedData.message.header.maxFee } };
    sig = await signChecked(w, next, ck);
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "second", draft: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. The first signature is still kept.` : tr`${name} didn't sign. The first signature is still kept.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "second", draft: null, msg: tr`${name} gave a signature the chain can't use.` }); return A.rerender(); }
  const d = { txId: ck.txId, unsigned: ck.unsigned, typedData: ck.typedData, feePayer: held.feePayer };
  const role0 = held.sigRole === 4 ? sig : held.sig, role4 = held.sigRole === 4 ? held.sig : sig;
  return submit(S, A, req, d, [{ role: 0, keyType: 1, sig: role0 }, { role: 4, keyType: 1, sig: role4 }], { op: "IDENTITY_JOIN", what: held.joining, payer: "identity" }, true);
}

// A detail's words erased from this computer's store (DELETE docs/{code}):
// after a change that won't go out, a removal that is final, or a change
// that replaced them. Best effort: words already gone stay gone.
export function dropDoc(hash) {
  const k = lc(hash);
  if (!/^0x[0-9a-f]{64}$/.test(k)) return Promise.resolve(false);
  return deleteJson(`${ID_API}/docs/${k}`).then(() => true, () => false);
}

// One wallet's signature on a held merge: the wallet app's account that
// still has to sign signs the held draft; once every wallet has, it goes
// out with the signatures in the draft's order.
async function signMerge(S, A, held, w, req0) {
  const F = flow(S);
  const req = req0 || ++F.req;
  const name = (w && w.info && w.info.name) || "your wallet";
  // the held draft, checked whole again before this wallet sees it
  let ck;
  try { ck = restoreHeld(S, held); } catch (e) {
    const r = heldRefusal(e);
    Object.assign(F, { phase: "idle", draft: null, msg: r.words, why: r.why, whyOf: r.why ? r.words : null });
    return A.rerender();
  }
  Object.assign(F, { wallet: w, phase: "signingM", msg: null, why: null });
  A.rerender();
  let who, sig;
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (F.req !== req) return;
    const missing = mergeMissing(held);
    who = (accounts || []).map((a) => lc(String(a))).find((a) => missing.includes(a));
    if (!who) {
      Object.assign(F, { phase: "idle", msg: tr`${name} is on ${short(String((accounts || [])[0] || ""))}, which doesn't need to sign. Switch to ${short(missing[0] || "")} in ${name}, then sign again.` });
      return A.rerender();
    }
    F.account = who;
    sig = await signChecked(w, who, ck);
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${name}. The signatures so far are kept.` : tr`${name} didn't sign. The signatures so far are kept.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", msg: tr`${name} gave a signature the chain can't use.` }); return A.rerender(); }
  held.sigs[who] = sig;
  holdMerge(S, held);
  if (mergeMissing(held).length) { Object.assign(F, { phase: "idle" }); return A.rerender(); }
  const sigs = held.rows.map((r) => ({ role: r.role, keyType: 1, sig: held.sigs[lc(r.signer)] }));
  return submit(S, A, req, { txId: ck.txId, unsigned: ck.unsigned, typedData: ck.typedData, feePayer: held.feePayer, signatures: held.rows }, sigs, { op: "IDENTITY_MERGE", what: tr`${held.names.q} into ${held.names.p}`, payer: "identity" });
}

// A sent change's record without the form a proxy's next send keeps.
const kept = (what) => { const { lendNext, ...rest } = what; return rest; };
async function submit(S, A, req, d, sigs, what0, join) {
  const F = flow(S);
  // who paid the fee, as the draft says (from rule version 7 the signing
  // wallet, unless the identity's leftover covers it): its page names it
  const fp = payerFrom(d);
  const what = fp ? { ...what0, payer: fp.kind, payerAccount: fp.account } : what0;
  F.phase = "sending";
  A.rerender();
  const until = Number(d.typedData.message.header.expiresAt);
  // its namespace and number while it is on its way (pending.js): a later
  // change here never takes a number this one used
  const gate = { space: spaceOfHeader(d.typedData.message.header), nonce: String(d.typedData.message.header.nonce) };
  try {
    // kept and followed by the ID the page computed and the wallets signed,
    // never one the node answers: the number gate and the change's page
    // follow that change, not another
    await postJson(SUBMIT, { unsigned: d.unsigned, signatures: sigs });
    const id = d.txId;
    remember(S, id, { ...kept(what), at: nodeNow(S), until, ...gate });
    noteSent(S, id, { op: what.op, at: nodeNow(S), until, ...gate });
    lendSent(what.lendNext, { txId: id, until, at: nodeNow(S), kind: "sent" });
    if (join) dropJoin(S);
    if (what.op === "IDENTITY_MERGE") dropMerge(S);
    if (what.slot) holdSlot(S, what.principal, what.slot, until);
    F.keptDoc = null;
    // what a rater gives has changed: the next rating reads it again
    for (const k of Object.keys(F.ask)) if (k.startsWith("rb:")) delete F.ask[k];
    Object.assign(F, { phase: "idle", msg: null, form: {}, target: null, draft: null });
    A.go(`/identity/tx/${lc(id)}`);
  } catch (e) {
    if (F.req !== req) return;
    // The answer didn't arrive: it may have gone out. Its page follows it.
    if (lostAnswer(e)) {
      remember(S, d.txId, { ...kept(what), at: nodeNow(S), until, ...gate });
      noteSent(S, d.txId, { op: what.op, at: nodeNow(S), until, ...gate });
      // not "Already sent": its names stay held until it is seen in a block
      lendSent(what.lendNext, { txId: d.txId, until, at: nodeNow(S), kind: "lost" });
      if (what.slot) holdSlot(S, what.principal, what.slot, until);
      if (join) dropJoin(S);
      for (const k of Object.keys(F.ask)) if (k.startsWith("rb:")) delete F.ask[k];
      Object.assign(F, { phase: "idle", msg: null, form: {}, target: null, draft: null });
      return A.go(`/identity/tx/${lc(d.txId)}`);
    }
    F.draft = null;
    // refused before any block: a detail's words it carried are no use
    if (what.doc) { dropDoc(what.doc); F.keptDoc = null; }
    if (join) {
      const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(String((e && e.data && e.data.error && e.data.error.message) || ""));
      if (m && (m[1] === "REJOIN_WAIT" || m[1] === "ADDRESS_BOUND")) return refused(S, A, { op: "IDENTITY_JOIN", joining: what.what }, e);
    }
    Object.assign(F, { phase: join ? "second" : "idle", msg: refusalWords(e, { op: what.op, rows: d.signatures, ruleVersion: null }) });
    A.rerender();
  }
}

// What a change was, for its page: what it changed, and whose balance
// paid its fee.
function describe(spec, id, form) {
  const b = spec.body || {};
  if (spec.record === "MOVE") return { op: "MOVE", what: amount(b.amount), payer: "identity" };
  const payer = form && form.payer && form.payer.kind === "wallet" ? "wallet" : "identity";
  const extra = extrasDescribe(spec, { collectionName, useCaseName });
  if (extra) return { payer, ...extra };
  const lent = ptdhDescribe(spec);
  if (lent) return { ...lent, payer };
  const deleg = () => `${useCaseName(b.useCase)} for ${collectionName(b.collection)} to ${short(b.delegate)}`;
  switch (spec.op) {
    case "IDENTITY_CREATE": return { op: spec.op, what: b.handle || "", payer };
    case "HANDLE_CLAIM": return { op: spec.op, what: displayHandle(b.handle), payer };
    case "IDENTITY_REMOVE": return { op: spec.op, what: b.wallet, payer };
    case "DELEGATION_SET": return { op: spec.op, what: deleg(), payer };
    case "DELEGATION_REVOKE": return { op: spec.op, what: deleg(), payer };
    case "BALANCE_TRANSFER": return { op: spec.op, what: amount(b.amount), payer };
    case "RATING_SET": return { op: String(b.value) === "0" ? "RATING_BACK" : spec.op, what: `${whole(b.value)} ${Number(b.matter) === 2 ? "NIC" : "REP"}${b.categoryName ? ` for ${b.categoryName}` : ""} to ${spec.name || short(b.target)}`, payer };
    // a detail: its new words' code (erased if the change fails) and the
    // words it replaces or removes (erased once it is final)
    case "PROFILE_STATEMENT_SET": return { op: spec.op, what: spec.detail.name, payer, doc: lc(b.contentHash), old: spec.detail.old, ...(spec.detail.old ? {} : { principal: lc(spec.principal), slot: Number(b.slot) }) };
    case "PROFILE_STATEMENT_REMOVE": return { op: spec.op, what: spec.detail.name, payer, old: spec.detail.old };
    case "IDENTITY_MERGE_STEP": return { op: spec.op, what: tr`${spec.names.q} into ${spec.names.p}`, payer: "wallet" };
    default: return { op: spec.op, what: id ? displayHandle(id.handle) : "", payer };
  }
}
// Each change's headline: done, on its way, and what didn't happen.
const DONE = {
  IDENTITY_CREATE: ["Identity created.", "Your identity is being created.", "The identity wasn't created."],
  HANDLE_CLAIM: ["Handle claimed.", "Your handle is being claimed.", "The handle wasn't claimed."],
  IDENTITY_JOIN: ["Wallet added.", "The wallet is being added.", "The wallet wasn't added."],
  IDENTITY_REMOVE: ["The wallet left the identity.", "The wallet is leaving the identity.", "The wallet didn't leave the identity."],
  DELEGATION_SET: ["Delegation added.", "The delegation is being added.", "The delegation wasn't added."],
  DELEGATION_REVOKE: ["Delegation revoked.", "The delegation is being revoked.", "The delegation wasn't revoked."],
  BALANCE_TRANSFER: ["Added to the balance.", "It's on its way to the identity's balance.", "Nothing was added to the balance."],
  RATING_SET: ["Rating given.", "Your rating is on its way.", "The rating wasn't given."],
  RATING_BACK: ["Rating taken back.", "Your rating is being taken back.", "The rating wasn't taken back."],
  MOVE: ["Moved to the wallet.", "It's on its way to the wallet.", "Nothing was moved."],
  SEND: ["Sent.", "It's on its way.", "Nothing was sent."],
  PROFILE_STATEMENT_SET: ["Detail saved.", "Your detail is on its way.", "The detail wasn't saved."],
  PROFILE_STATEMENT_REMOVE: ["Detail removed.", "The detail is being removed.", "The detail wasn't removed."],
  IDENTITY_MERGE: ["Merge started.", "The merge is on its way.", "The merge didn't start."],
  IDENTITY_MERGE_STEP: ["More of the merge ran.", "It's on its way.", "No more of the merge ran."],
  ...EXTRAS_DONE,
  ...PTDH_DONE,
};

// The line of a change's page that names what it changed.
const LABEL = { IDENTITY_CREATE: "Handle", HANDLE_CLAIM: "Handle", IDENTITY_JOIN: "Wallet", IDENTITY_REMOVE: "Wallet", DELEGATION_SET: "Delegation", DELEGATION_REVOKE: "Delegation", BALANCE_TRANSFER: "Amount", RATING_SET: "Rating", RATING_BACK: "Rating", MOVE: "Amount", SEND: "Sent", PROFILE_STATEMENT_SET: "Detail", PROFILE_STATEMENT_REMOVE: "Detail", IDENTITY_MERGE: "Merge", IDENTITY_MERGE_STEP: "Merge", ...EXTRAS_LABEL, ...PTDH_LABEL };

// A detail's words this change made unused, erased once: the words a
// failed change carried; and once it is final, the words it replaced or
// removed. Kept in the change's own record so it happens once.
function tidyWords(S, txId, rec, status) {
  if (rec && rec.slot && status === "failed") dropSlot(S, rec.principal, rec.slot);
  if (!rec || rec.tidied || !(rec.doc || rec.old)) return;
  const gone = status === "failed" ? rec.doc : status === "final" ? rec.old : null;
  if (status !== "failed" && status !== "final") return;
  remember(S, txId, { ...rec, tidied: true });
  if (gone) dropDoc(gone);
}

// ---------------------------------------------------------------- after signing
const STEP = (cls, title, when) => h("div", { class: `step ${cls}` }, h("span.dot", cls === "done" || cls === "ok-final" ? icon("check", "") : null), h("b", title), h("span", when));
function txView(S, A, rawId) {
  const idk = lc(rawId);
  const I = S.idv || {};
  const t = (I.tx || {})[idk];
  const rec = recalled(S, idk);
  const cur = curOf(S);
  const [doneWords, goingWords, failWords] = (rec && DONE[rec.op]) || [tr("Change made."), tr("Your change is on its way."), tr("The change failed.")];
  const wallet = rec && isAddress(rec.what) ? rec.what : null;
  const what = rec && rec.what ? (wallet ? mono(rec.what) : rec.what) : null;
  const label = (rec && LABEL[rec.op]) || tr("Change");
  // the change's card: its steps on top when it went out, then what it was
  const card = (steps) => h("div.card.txcard", steps || null, h("dl.kv", what ? [h("dt", label), h("dd", what)] : null, h("dt", tr("Change ID")), h("dd", h("a.mono", { href: `/chain/tx/${idk}`, "data-nav": "" }, short(idk)))));
  const kv = card(null);
  // a wallet's join, drawn in its identity's group
  const id = I.mine;
  const lvl = id && id.level ? id.level.level : null;
  const fig = (o) => (id && wallet && rec && rec.op === "IDENTITY_JOIN"
    ? h("div.card.idhero.idlone", h("div.idfig", ringFigure(id, myWallet(S), lvl, { handle: id.handle, W: 560, ...o }), treeFigure(id, myWallet(S), lvl, { handle: id.handle, ...o })))
    : null);
  // one column, as wide as a change's form: the picture, then the card with the steps and the details, 24 px apart
  const col = (...kids) => h("div.idresult", kids);
  if (t === undefined) return h("p.loading", tr("Reading the change…"));
  // Seen in a block that wasn't kept (txstate.js): waiting for a later
  // block; past its expiry, to look for it first. A 503 or no answer
  // leaves the page as it was.
  const m = memo(S), fin = S.chain && S.chain.finalized ? S.chain.finalized.time : null;
  const after = afterWords(m, afterBlock(m, idk, t, { finalTime: fin, until: rec && rec.until, redraw: A && A.rerender ? () => A.rerender() : null }), idk, { now: nodeNow(S), at: (ms) => whenHere(sec(ms)) });
  const notKept = (h1) => col(h("div", { "data-answer": "" }, h("h1.h1.mb12", h1), h("p.lede", after.note)), kv);
  if (t === null) {
    const until = rec && Number(rec.until);
    if (after) return notKept(after.label ? `${after.label}.` : "Your change hasn't shown up yet.");
    if (until && nodeNow(S) < until + 180000) return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("Your change hasn't shown up yet.")), h("p.lede", tr`It can still go out until ${whenHere(sec(until))}. Don't sign it again before then. This page checks every few seconds.`)), kv);
    return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("No such change here.")), h("p.lede", tr("This validator has no change with that ID."))));
  }
  tidyWords(S, idk, rec, t.status);
  if (t.status === "failed") {
    const name = t.result && t.result.name;
    const paid = t.result && t.result.feePaid != null && /^\d+$/.test(String(t.result.feePaid)) ? `${feeAmount(String(t.result.feePaid))} ${cur}` : null;
    // the payer the draft named: a wallet by its address, else the identity
    const from = rec && rec.payer === "sponsor" ? `${rec.sponsorName}'s sponsorship` : rec && rec.payer === "wallet" ? (rec.payerAccount ? `wallet ${short(rec.payerAccount)}` : "this wallet's balance") : "the identity's balance";
    // a wallet waiting out the chain's rejoin wait: when it left, and when it can join
    const left = wallet && name === "REJOIN_WAIT" ? leftOf(S, A, wallet) : null;
    const lede = left && joinsFrom(left, rejoinMs(S)) ? leftWords(wallet, left, null, rejoinMs(S)) : resultWords(name, wallet);
    return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", failWords), h("p.lede", lede)),
      rec && rec.op === "IDENTITY_JOIN" ? fig({ failed: wallet, pending: inIdentity(id, wallet) ? null : wallet }) : null,
      h("div.card.bad-card.failcard", h("p.statehead.bad", icon("alert", "g"), h("span", tr`Only the fee was paid${paid ? `: ${paid} from ${from}` : ""}, in block ${Number(t.height).toLocaleString("en-US")}.`))), kv);
  }
  // done as soon as it is in a block with its result, with the note until
  // it is final; the node calls one with no result recorded in_block or
  // final too, and that says only where it is (final, as before)
  const final = t.status === "final", inBlock = final || t.status === "in_block";
  const done = final || (inBlock && !!t.result);
  // once sent, both wallets have signed: the new one is being added, and once done it is one of the group
  const joining = rec && rec.op === "IDENTITY_JOIN" && wallet;
  // rule version 8: a new identity starts without a handle; once it's
  // done, the way to claim one, with the plain word that it can come later
  const bare = done && rec && rec.op === "IDENTITY_CREATE" && !rec.what && rulesV8(S.chain);
  const soon = final ? "" : `${FINAL_SOON}. `;
  return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", after ? `${after.label || WAITING}.` : done ? doneWords : goingWords),
    after ? h("p.lede", after.note)
      : done ? (bare ? [h("p.lede", `${soon}It has no handle yet. ${LATER_HANDLE}`), h("div.btns.mt20", btn(tr("Claim a handle"), { href: "/identity/handle", cls: "btn-ghost" }))] : final ? null : h("p.lede", `${soon}You can close this page.`))
      : h("p.lede", inBlock ? tr`It's in a block. ${FINAL_SOON}. You can close this page.` : gapWords(S, idk) || tr("It's waiting for a block, which usually takes under a minute."))),
  joining ? fig(done ? { added: wallet } : { adding: wallet }) : null,
  card(h("div.steps.txsteps", STEP("done", tr("Signed"), ""), STEP(inBlock ? "done" : "now", tr("In a block"), t.height != null ? tr`Block ${Number(t.height).toLocaleString("en-US")}` : tr("Waiting")), STEP(final ? "ok-final" : inBlock ? "now" : "", tr("Final"), ""))));
}
