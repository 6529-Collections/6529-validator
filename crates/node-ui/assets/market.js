import { tr } from "./language.js";
// The 6529 NFT market (rule version 14): sell NFTs this wallet holds, buy
// a listed one, cancel a listing, and the open orders of this validator's
// wallets with Cancel beside each. Each change is drafted by this
// validator's node (POST /api/v1/chain/id/draft), checked here field by
// field against what was asked (checkMarketDraft) before any wallet sees
// it, signed in the browser's wallet with eth_signTypedData_v4, and sent on
// by the node, as identity.js does.
//
// How a sale works: a listing locks the units
// where they are, in the seller's wallet; there is no approve step and
// nothing moves until a sale. A buyer's bid holds its most until the end
// of its block. At the end of each block every listed NFT sells once, at
// one price: the highest bid wins and pays the highest bid that gets
// nothing, or the asking price when that is higher. A bid for several
// units of a pooled kind may get fewer than it asked for, never more. A
// bid that gets nothing comes back whole. A listing ends by itself, at
// most 365 days after it is made.
//
// Every figure comes from this validator's own node (the chain API's
// works, holdings, units, orders and fills reads). Nothing is looked up
// anywhere else, 6529.io included. An NFT is named from what the chain
// holds: its work's first creator's handle, its kind and its number,
// with its work's ID beside them.

import { h, icon, btn, whenHere, postJson, appTalks, lostAnswer, short as hexShort } from "./lib.js";
import { discover, foundWallets, sessionLink, linkButton } from "./grant.js";
import { myWallet } from "./chainauth.js";
import { amount, feeAmount, parseAmount, isAddress, eip712Digest, addressWord, TX_HEADER, MAINNET_NETWORK_ID, MAX_WINDOW_MS } from "./chain.js";
import { layout, nodeNow } from "./send.js";
import { ID_API, VALID_MS, normalizeSig, payerFrom, reserveOf, addressProblem, lowerForm, short } from "./identity.js";
import { exact, exactAt } from "./records.js";
import { workLabel, classLabel, rightsWords } from "./nft.js";

// ---------------------------------------------------------------- the routes
export const MARKET_PATH = "/market";
export const SELL_PATH = "/market/sell";
export const BUY_PATH = "/market/buy";
export const CANCEL_PATH = "/market/cancel";
const DRAFT = `${ID_API}/draft`;
const SUBMIT = `${ID_API}/submit`;
// read at the head: a listing shows as soon as a block holds it
const HEAD = "?at=head";
export const isMarketPath = (p) => p === MARKET_PATH || String(p).startsWith(`${MARKET_PATH}/`);

const W64 = "0x[0-9a-fA-F]{64}";
const U64_MAX = (1n << 64n) - 1n;
// Each market page's path: { kind, target | order | tx }, or null for none.
// Sell takes the NFT from its path (serial 0 for a pooled kind); Buy and
// Cancel take the order's ID; a change's own page its ID.
export function routeOf(p) {
  let m;
  if (p === MARKET_PATH) return { kind: MARKET_PATH };
  if (p === SELL_PATH) return { kind: SELL_PATH, target: null };
  if ((m = new RegExp(`^/market/sell/(${W64})/(\\d{1,3})/(\\d{1,20})$`).exec(p))) {
    const ci = Number(m[2]);
    if (ci < 1 || ci > 255 || BigInt(m[3]) > U64_MAX) return null;
    return { kind: SELL_PATH, target: { work: lc(m[1]), cls: ci, serial: BigInt(m[3]).toString() } };
  }
  if (p === BUY_PATH) return { kind: BUY_PATH, order: null };
  if ((m = new RegExp(`^/market/buy/(${W64})$`).exec(p))) return { kind: BUY_PATH, order: lc(m[1]) };
  if ((m = new RegExp(`^/market/cancel/(${W64})$`).exec(p))) return { kind: CANCEL_PATH, order: lc(m[1]) };
  if ((m = new RegExp(`^/market/tx/(${W64})$`).exec(p))) return { kind: "tx", tx: lc(m[1]) };
  return null;
}
// The links other pages make: a work's page to Sell and Buy.
export const sellPath = (work, cls, serial) => `${SELL_PATH}/${lc(work)}/${Number(cls)}/${String(serial)}`;
export const buyPath = (order) => `${BUY_PATH}/${lc(order)}`;
export const cancelPath = (order) => `${CANCEL_PATH}/${lc(order)}`;

// ---------------------------------------------------------------- the chain's values
// Rule version 14 opens the market (GET /chain's rule_version).
export const MARKET_VERSION = 14;
export const marketOpen = (c) => Number(c && c.rule_version) >= MARKET_VERSION;
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
// The longest a listing lasts: rule version 14's maxOrderMs (chain-tx
// market.rs ENTRY), 365 days after the block that stores it.
export const MAX_ORDER_MS = 365 * DAY_MS;
// The ends a seller picks from, in days; the longest keeps an hour back,
// so a block a little behind this validator's clock still takes it.
export const ENDS = [1, 7, 30, 90, 365];
export const DEFAULT_DAYS = 30;
export function expiresFor(now, days) {
  const span = Math.min(days * DAY_MS, MAX_ORDER_MS - HOUR_MS);
  return Math.floor(now / 60_000) * 60_000 + span;
}
// The chain's largest amount (rule M-P): a listing's total and a bid's most.
export const MAX_AMOUNT = 21n * 10n ** 27n;
// What rule version 14 doesn't open yet, in words (never a code).
export const NOT_YET = "Offers to buy, marketplace fees and selling into an offer come with later chain updates.";
// An ended listing stays locked until the chain's queue clears it, which
// can run late; its cancel unlocks it at once (P61's MARKET queue).
export const ENDED_WORDS = "An expired listing unlocks when the chain clears it. Cancel it to unlock it now.";
// A pooled bid's quantity is a most (P61, the clearing step).
export const fewerWords = (most) => tr`You may get fewer units than you asked for, never more, and pay at most ${most} each.`;
// What the node keeps of a bid's outcome (GET fills/{txId}).
export const KEPT_WORDS = "This validator keeps a bid's result only for blocks it ran since it last started, so it can't show this one. Your current balance and NFTs do not prove the result of this bid.";

const ZERO32 = "0x" + "0".repeat(64);
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const sec = (ms) => Math.floor(Number(ms) / 1000);
const mono = (a) => h("span.mono", short(a));
const curOf = (S) => (S.chain && S.chain.currency ? S.chain.currency.symbol : "");
// a price as it reads: cents where it has none finer, else every digit
export const priceText = (u) => (BigInt(u) % 10n ** 16n === 0n ? amount(String(u)) : exact(String(u)));

// ---------------------------------------------------------------- the operations
// Each operation's EIP-712 primary type, body fields and the structs it
// names, as chain-tx's schema table defines them (P61, "6529 NFT market:
// rule version 14"). A draft whose types differ is refused before any
// wallet sees it.
const FEE_TYPE = [["recipient", "bytes32"], ["bps", "uint16"], ["flat", "uint128"]];
const CANCEL_ENTRY_TYPE = [["form", "uint8"], ["ref", "bytes32"], ["startMs", "uint64"], ["expiresMs", "uint64"]];
export const MARKET_OPS = {
  ORDER_CREATE: {
    primary: "OrderCreate",
    body: [["side", "uint8"], ["workId", "bytes32"], ["classIndex", "uint8"], ["serial", "uint64"], ["quantity", "uint64"], ["unitPrice", "uint128"], ["endUnitPrice", "uint128"], ["payAsset", "bytes32"], ["startMs", "uint64"], ["expiresMs", "uint64"], ["taker", "bytes32"], ["makerFee", "Fee"], ["bind", "bytes32"], ["minKeep", "uint128"]],
    structs: { Fee: FEE_TYPE },
  },
  ORDER_CANCEL: { primary: "OrderCancel", body: [["orders", "OrderCancelEntry[]"]], structs: { OrderCancelEntry: CANCEL_ENTRY_TYPE } },
  ORDER_FILL: {
    primary: "OrderFill",
    body: [["orderRef", "bytes32"], ["quantity", "uint64"], ["serial", "uint64"], ["limit", "uint128"], ["takerFee", "Fee"], ["signed", "bytes"], ["coSigs", "bytes[]"]],
    structs: { Fee: FEE_TYPE },
  },
};
// The one side, cancel form and fee rule version 14 opens.
export const SELL = 1;
export const STORED = 1;
const NO_FEE = () => ({ recipient: ZERO32, bps: 0, flat: "0" });

// The bodies, as the draft is asked for them and as the check compares
// them: integers above 32 bits as decimal strings.
export function createBody(o) {
  return {
    side: SELL, workId: lc(o.work), classIndex: Number(o.cls), serial: String(o.serial), quantity: String(o.quantity),
    unitPrice: String(o.price), endUnitPrice: String(o.end == null ? o.price : o.end), payAsset: lc(o.payAsset),
    startMs: "0", expiresMs: String(o.expiresMs), taker: o.taker ? addressWord(o.taker) : ZERO32,
    makerFee: NO_FEE(), bind: lc(o.bind), minKeep: "0",
  };
}
export function fillBody(o) {
  return { orderRef: lc(o.order), quantity: String(o.quantity), serial: "0", limit: String(o.limit), takerFee: NO_FEE(), signed: "0x", coSigs: [] };
}
// One to sixteen stored orders, in the order the chain's set takes them
// (each entry's bytes ascending: the same form, so by ID).
export function cancelBody(orders) {
  const ids = [...new Set(orders.map(lc))].sort();
  return { orders: ids.map((ref) => ({ form: STORED, ref, startMs: "0", expiresMs: "0" })) };
}

// A value as it compares: integers as decimal, strings as written, bytes
// in lower case, a struct field by field and a list item by item. Null
// for a value that doesn't fit its type.
function canon(type, v, structs) {
  if (v === null || v === undefined) return null;
  if (type.endsWith("[]")) {
    if (!Array.isArray(v)) return null;
    const items = v.map((x) => canon(type.slice(0, -2), x, structs));
    return items.some((x) => x === null) ? null : `[${items.join(",")}]`;
  }
  const st = structs[type];
  if (st) {
    if (typeof v !== "object" || Array.isArray(v) || Object.keys(v).some((k) => !st.some(([n]) => n === k))) return null;
    const parts = st.map(([n, t]) => canon(t, v[n], structs));
    return parts.some((x) => x === null) ? null : `{${parts.join(",")}}`;
  }
  if (/^uint\d+$/.test(type)) {
    const t = typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? String(v) : typeof v === "string" && /^\d+$/.test(v) ? v : null;
    return t === null ? null : BigInt(t).toString();
  }
  if (type === "string") return JSON.stringify(String(v));
  return typeof v === "string" && /^0x([0-9a-fA-F]{2})*$/.test(v) ? lc(v) : null;
}
const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => list[i] && list[i].name === n && list[i].type === t);
const strayFields = (obj, want) => !!obj && typeof obj === "object" && Object.keys(obj).some((k) => !want.some(([n]) => n === k));

// The draft the node sent, checked against what the holder asked for,
// before any wallet sees it (as identity.js checkIdentityDraft does).
// `o`: { op, body (as asked), signer (the connected wallet), networkId,
// txId, maxFee (the draft's own figure), shown (the most the page showed
// before Sign), now (ms), mainnet }. Market changes are a wallet's own: no
// identity, no grant, nobody else pays. Returns the problems, in words
// that finish "…, so it never reached your wallet: <problem>."; empty
// means it is exactly that change, signed by that wallet, and nothing
// else.
export function checkMarketDraft(typed, o) {
  const spec = MARKET_OPS[o.op];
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
  for (const [name, fields] of Object.entries(spec.structs)) if (!sameFields(t[name], fields)) p.push(tr`its ${name} type isn't the chain's`);
  const known = ["EIP712Domain", spec.primary, "TxHeader", bodyName, ...Object.keys(spec.structs)];
  const extra = Object.keys(t).filter((k) => !known.includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {}, hd = m.header || {}, b = m.body || {};
  if (strayFields(m, [["header"], ["body"]]) || strayFields(hd, TX_HEADER) || strayFields(b, spec.body)) p.push("it carries fields its types don't name");
  for (const [n, ty] of spec.body) {
    const got = canon(ty, b[n], spec.structs), want = canon(ty, (o.body || {})[n], spec.structs);
    // the field as the wallet names it, so the holder can find it there
    if (got === null || got !== want) { p.push(ty.endsWith("[]") ? tr`its ${n} aren't the ones you chose` : tr`its ${n} isn't the one you chose`); break; }
  }
  if (!same(hd.principal, ZERO32)) p.push("it is for an identity, not this wallet");
  if (Number(hd.keyType) !== 1 || !isAddress(o.signer) || !same(hd.keyId, addressWord(o.signer))) p.push("its signer isn't the connected wallet");
  if (!same(hd.authRef, ZERO32)) p.push("it names a grant");
  if (Number(hd.feeMode) !== 3 || !same(hd.sponsorRef, ZERO32)) p.push("its fee is paid by someone else");
  if (big(hd.ethRefNumber) !== 0n || !same(hd.ethRefHash, ZERO32)) p.push("it reads Ethereum");
  if (big(hd.tipPerRU) !== 0n) p.push("it adds a tip");
  // the limit signed: the draft's own figure, and never above the one shown
  const limit = big(hd.maxFee);
  if (limit === null || big(o.maxFee) === null || limit !== big(o.maxFee)) p.push("its fee limit isn't the one shown");
  else if (o.shown != null && big(o.shown) !== null && limit > big(o.shown)) p.push("its fee limit is above the one shown");
  if (big(hd.nonce) === null) p.push("its number isn't a whole number");
  const nb = big(hd.notBefore), ex = big(hd.expiresAt), now = BigInt(Math.floor(o.now));
  const asked = BigInt(VALID_MS);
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

// ---------------------------------------------------------------- what a sale pays
// What the seller gets from a sale of `q` units at `p` each (rule M-T,
// no marketplace fee): the resale share of the ordinary units by the
// kind's terms, and of primary units the PRIMARY split's shares not at the
// seller's address. `o`: { p, q, resale (the kind's, or null), basis (what
// the seller paid a unit, for GAIN), primary (how many of the q are
// primary), primarySplit ([{ recipient, bps }]), seller, now }. Returns
// { total, right, primaryPart, seller } in base units.
export function saleSplit(o) {
  const p = BigInt(o.p), q = BigInt(o.q), qp = BigInt(o.primary || 0) < q ? BigInt(o.primary || 0) : q;
  const qr = q - qp;
  let right = 0n;
  const r = o.resale;
  const live = r && !(Number(r.termEndMs) && o.now >= Number(r.termEndMs));
  // a base this page doesn't know: the least the seller can get assumes it
  // takes all of the ordinary units' price
  if (qr > 0n && live && r.base !== "PRICE" && r.base !== "GAIN") right = qr * p;
  else if (qr > 0n && live) {
    const on = (x, bps) => (x * BigInt(bps)) / 10_000n;
    const b = BigInt(o.basis || 0);
    right = r.base === "PRICE" ? on(qr * p, r.rateBps) : on(qr * (p > b ? p - b : 0n), r.rateBps) + on(qr * p, r.priceRateBps);
    const lo = BigInt(r.minPerSale || 0) * qr, hi = BigInt(r.maxPerSale || 0) * qr;
    if (right < lo) right = lo;
    if (hi > 0n && right > hi) right = hi;
    if (right > qr * p) right = qr * p;
  }
  const others = (o.primarySplit || []).filter((s) => !same(String(s.recipient), o.seller)).reduce((a, s) => a + BigInt(s.bps), 0n);
  const primaryPart = (qp * p * others) / 10_000n;
  const total = p * q;
  return { total, right, primaryPart, seller: total - right - primaryPart };
}

// ---------------------------------------------------------------- names
// An NFT in a line, as the 6529 NFT's screens name it (nft.js): its kind
// (classLabel: "The original", "Edition of 100"), its number for a numbered
// one, and its work (workLabel: who made it and when, its short ID after).
// `x`: { workId, classIndex, serial } (serial 0 or null for a pooled kind).
// `info`, once the work is read: { cls (the work read's class), work (its
// workLabel) }; until then the kind's index and the work's short ID.
export function itemWords(x, info) {
  const sr = x.serial != null && String(x.serial) !== "0" ? `, #${x.serial}` : "";
  const kind = info && info.cls ? classLabel(info.cls) : `Kind ${x.classIndex}`;
  return `${kind}${sr}, ${info && info.work ? info.work : `a work · ${hexShort(x.workId)}`}`;
}
// The same name inside a sentence: lower case first, and pooled units
// counted ("3 units of the edition of 100, a work by …").
const inLine = (t) => t.charAt(0).toLowerCase() + t.slice(1);
export const unitsOf = (n, name) => `${n} ${String(n) === "1" ? "unit" : "units"} of the ${inLine(name)}`;
// A listing's price in a line: now, and where it falls to.
export function priceWords(o, cur) {
  const each = String(o.serial) === "0" ? " each" : "";
  const now = `${priceText(o.priceNow)} ${cur}${each}`;
  if (String(o.endUnitPrice) === String(o.unitPrice)) return now;
  return `${now}, falling to ${priceText(o.endUnitPrice)} by ${whenHere(sec(o.expiresMs))}`;
}

// ---------------------------------------------------------------- refusals
// The chain's refusals of a market change, in words (never a code).
export const MARKET_WORDS = {
  WORK_NOT_OPEN: "That work isn't open yet, so its NFTs can't be listed or bought.",
  WORK_RETIRED: "That work was made while the network ran on $fake6529, so its NFTs can only be burned now.",
  ORDER_CURRENCY: "That listing is priced in a currency that is no longer in use.",
  EXPIRED_AT_EXECUTION: "The listing had ended by the time a block took this.",
  LIMIT: "It's over one of the chain's limits: a wallet has at most 1,000 open listings, each lasting at most 365 days.",
  UNIT_STATE: "That NFT can't be listed now: it is listed already, waiting to be claimed, or not in this wallet.",
  STALE_VERSION: "The NFT changed after this page read it. Open it again and sign again.",
  SELF_FILL: "A wallet can't buy what it is selling, or buy a kind it has some of listed. It also can't list NFTs it is bidding on in the same block.",
  INSUFFICIENT_HOLDING: "This wallet doesn't hold that many free to list.",
  NOT_AUTHORIZED_FOR_OBJECT: "Only the wallet that made the listing can cancel it.",
  NOT_FOUND: "That listing isn't open any more. It sold, was cancelled or ended.",
  ORDER_QUANTITY: "There aren't that many left in the listing.",
  ORDER_NOT_STARTED: "That listing hasn't started yet.",
  ORDER_PRIVATE: "That listing is for one buyer only, and it isn't this wallet.",
  FILL_LIMIT: "Your most is below the listing's price.",
  FILL_HELD: "This wallet already has a bid on that NFT in this block. Wait until the block ends.",
  INSUFFICIENT_BALANCE: "This wallet doesn't hold enough for the bid and the fee.",
  WALLET_ONLY_OP: "Only a wallet can sign this.",
  PRE_IDENTITY_OP: "This is signed by a wallet on its own, not for an identity.",
};
// Each value rule version 14 refuses (0x010A), by operation and field, in
// the words of P61's table "What rule version 14 opens".
export const OPEN_REASONS = {
  ORDER_CREATE: { 1: "Offers to buy come with a later chain update.", 12: "Marketplace fees come with a later chain update.", 14: "A least-to-keep price comes with offers." },
  ORDER_CANCEL: { 1: "Orders signed off the chain are not used here." },
  ORDER_FILL: { 3: "Selling into an offer comes with offers.", 5: "Marketplace fees come with a later chain update.", 6: "Orders signed off the chain are not used here.", 7: "Orders signed off the chain are not used here." },
};
// The node's refusal, "0x3402 SUPPLY_CAP, detail N", as { name, detail }
// (the detail's field is its high 16 bits); null for none.
function refusalOf(e) {
  const msg = String((e && e.data && e.data.error && e.data.error.message) || "");
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)(?:,? detail (\d+))?/.exec(msg);
  return m ? { name: m[1], detail: m[2] ? Number(m[2]) : 0 } : null;
}
// A refusal in words: the market's, a value not open yet by its field,
// else plain words, never a code's name.
export function marketRefusal(e, op) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  if (err && err.code === "not_admitted") return tr("The chain's rules don't run the market yet, so nothing was changed.");
  const r = refusalOf(e);
  if (r && r.name === "BAD_ENUM") {
    const why = (OPEN_REASONS[op] || {})[Math.floor(r.detail / 65536)];
    return tr`${why || "The chain doesn't take that yet."} Nothing was changed.`;
  }
  if (r && MARKET_WORDS[r.name]) return tr`${MARKET_WORDS[r.name]} Nothing was changed.`;
  if (e && e.status === 404) return tr("This validator doesn't run the market. Nothing was changed.");
  if (e && (e.status === 503 || e.status === 504)) return tr("This validator didn't answer in time. Nothing was changed. Try again in a minute.");
  if (r) return tr("The chain refused it. Nothing was changed.");
  return tr("This validator couldn't prepare it. Nothing was changed. Try again in a moment.");
}
// A failed result (GET tx's result.name) in words.
export const marketResult = (name) => MARKET_WORDS[name] || "The chain refused it.";

// ---------------------------------------------------------------- the screens
// Each change's page: its headline, one line under it, its form, the fee,
// the wallet and what to check in it, then Sign.
const KINDS = {
  [MARKET_PATH]: { title: () => tr("Your open orders."), lede: () => tr("Each listing stays until it sells, you cancel it, or it ends. Cancelling costs only its fee.") },
  [SELL_PATH]: { title: () => tr("Sell an NFT."), lede: () => tr("It stays in your wallet, locked, until it sells, you cancel the listing, or it ends.") },
  [BUY_PATH]: { title: () => tr("Buy an NFT."), lede: () => tr("At the end of each block, each listed NFT sells once, at one price. The highest bids win, and every winner pays the same: the highest bid that gets nothing, or the asking price if that is higher.") },
  [CANCEL_PATH]: { title: () => tr("Cancel a listing."), lede: () => tr("The NFT unlocks in your wallet once the cancel is in a block, usually within a minute.") },
};
// Whether a market page has its own screen at `p`: Transactions
// (transactions.js) links only the screens this release has.
export const hasScreen = (p) => Object.prototype.hasOwnProperty.call(KINDS, p);

// ---------------------------------------------------------------- what the page reads
// Every read of the market's pages, as app.js refresh asks them: `get(name,
// path, ms, apply, onErr)`; `changed` draws the page again when an answer
// changes what it shows.
export function marketReads(S, get, changed = () => {}) {
  const M = S.mk || (S.mk = { orders: {}, order: {}, work: {}, unit: {}, tx: {}, op: {}, id: undefined });
  const seen = () => JSON.stringify([M.orders, M.order, M.work, M.unit, M.tx, M.op, M.id ? M.id.wallets : M.id, S.chain ? [S.chain.state, S.chain.rule_version] : S.chain]);
  const was = seen();
  const after = () => { if (seen() !== was) changed(); };
  const gone = (put) => (e) => { if (e && e.status === 404) { put(); after(); } };
  get("chain", "/api/v1/chain", 15000, (v) => { S.chain = v; after(); }, gone(() => { S.chain = null; }));
  get("chainMe", "/api/v1/chain/me", 60000, (v) => { S.chainMe = v; after(); }, gone(() => { S.chainMe = null; }));
  const r = routeOf(S.path);
  if (!r) return;
  const me = lc(myWallet(S));
  if (me) get("mk:id", `${ID_API}/identities/by-wallet/${me}${HEAD}`, 30000, (v) => { M.id = v.data; after(); }, gone(() => { M.id = null; }));
  if (r.kind === MARKET_PATH) {
    for (const w of walletsOf(S)) get(`mk:o:${w}`, `${ID_API}/orders/by-maker/${w}${HEAD}`, 10000, (v) => { M.orders[w] = v.data; after(); }, gone(() => { M.orders[w] = null; }));
  }
  if (r.order) {
    get(`mk:order:${r.order}`, `${ID_API}/orders/${r.order}${HEAD}`, 5000, (v) => { M.order[r.order] = v.data; after(); }, gone(() => { M.order[r.order] = null; }));
    const o = M.order[r.order];
    if (o && o.workId) workRead(M, get, lc(o.workId), after, gone);
  }
  const t = r.target || (S.mkf && S.mkf.form && S.mkf.form.work ? S.mkf.form : null);
  if (r.kind === SELL_PATH && t) {
    workRead(M, get, t.work, after, gone);
    if (String(t.serial) !== "0") {
      const k = `${t.work}/${t.cls}/${t.serial}`;
      get(`mk:unit:${k}`, `${ID_API}/units/${k}${HEAD}`, 10000, (v) => { M.unit[k] = v.data; after(); }, gone(() => { M.unit[k] = null; }));
    }
  }
  if (r.kind === "tx") {
    get(`mk:tx:${r.tx}`, `${ID_API}/tx/${r.tx}`, 3000, (v) => { M.tx[r.tx] = v.data; after(); }, gone(() => { M.tx[r.tx] = null; }));
    // what the transaction did, as the node decodes it: a listing's ID
    const st = M.tx[r.tx];
    if (st && st.status !== "pending") get(`mk:op:${r.tx}`, `/api/v1/chain/tx/${r.tx}`, 30000, (v) => { M.op[r.tx] = v && v.op ? v.op : null; after(); }, gone(() => { M.op[r.tx] = null; }));
  }
}
const workRead = (M, get, w, after, gone) => get(`mk:work:${w}`, `${ID_API}/works/${w}${HEAD}`, 30000, (v) => { M.work[w] = v.data; after(); }, gone(() => { M.work[w] = null; }));

// The wallets whose orders "Your open orders" lists: this validator's,
// the other wallets of its identity, and the one connected here.
export function walletsOf(S) {
  const M = S.mk || {};
  const out = [];
  const add = (w) => { const a = lc(w); if (isAddress(a) && !out.includes(a)) out.push(a); };
  add(myWallet(S));
  for (const w of (M.id && M.id.wallets) || []) add(w);
  if (S.mkf && S.mkf.account) add(S.mkf.account);
  return out;
}

// ---------------------------------------------------------------- the page
export function marketPage(S, A) {
  const r = routeOf(S.path);
  const wrap = (...kids) => ({ top: { on: "transactions", crumb: tr("Transactions") }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.idpage.mkpage", kids)), tab: "transactions", title: tr("Market") });
  const answer = (title, lede, extra) => h("div", { "data-answer": "" }, h("h1.h1.mb12", title), lede ? h("p.lede", lede) : null, extra || null);
  if (!r) return wrap(answer(tr("No such page."), tr("The market has no page at this address."), h("div.btns.mt20", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }))));
  const c = S.chain;
  if (c === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (c === null) return wrap(answer(tr("The NFT market isn't here."), tr("This release of the validator doesn't run the 6529 chain.")));
  if (c.state === "off" || c.state === "stopped") return wrap(answer(tr("The NFT market"), tr("The 6529 chain isn't running on this computer now.")));
  if (!marketOpen(c)) return wrap(answer(tr("The NFT market isn't open yet."), tr("It opens with a chain update.")));
  const F = flow(S);
  // a new page starts its form empty; the connected wallet stays
  if (F.path !== S.path) Object.assign(F, { path: S.path, form: {}, msg: null, draft: null, pre: null, signing: null, phase: "idle" });
  if (r.kind === "tx") return wrap(txView(S, A, r.tx));
  if (r.kind === MARKET_PATH) return wrap(ordersView(S, A));
  return wrap(flowView(S, A, r));
}

// ---------------------------------------------------------------- names, read
// An NFT's name from the chain: its work read once and kept, named by
// nft.js (its first creator's handle, when it was made); until the read is
// in, the short ID stands (itemWords with no info).
function nameOf(S, A, x) {
  const w = workOf(S, A, x.workId);
  if (!w || w === "?") return itemWords(x);
  const cls = (w.classes || []).find((c) => Number(c.classIndex) === Number(x.classIndex));
  return itemWords(x, { cls, work: workLabel(S, A, w, { id: x.workId }) });
}
// A work, read once: the page's own read when it has one, else asked.
function workOf(S, A, id) {
  const M = S.mk || {};
  const k = lc(id);
  if (M.work && M.work[k] !== undefined) return M.work[k];
  return asked(S, A, `w:${k}`, () => answerOf(`${ID_API}/works/${k}${HEAD}`).then((r) => (r.status === 200 && r.body ? r.body.data : r.status === 404 ? null : "?")), 300000);
}

// ---------------------------------------------------------------- your open orders
function ordersView(S, A) {
  const K = KINDS[MARKET_PATH], M = S.mk || { orders: {} }, cur = curOf(S);
  const ws = walletsOf(S);
  const head = h("div", { "data-answer": "" }, h("h1.h1.mb12", K.title()), h("p.lede", K.lede()));
  const read = ws.map((w) => [w, M.orders[w]]);
  if (!ws.length) return [head, h("p.cap", tr("Connect a wallet on Sell to see its orders here."))];
  if (read.every(([, v]) => v === undefined)) return [head, h("p.loading", tr("Reading your orders…"))];
  const groups = read.filter(([, v]) => v && v.orders && v.orders.length).map(([w, v]) => h("section.txp-group.mt20", { "aria-label": tr`Wallet ${w}` },
    h("h2.label", tr("Wallet "), mono(w)),
    h("ul.card.mk-list", v.orders.map((o) => orderRow(S, A, o, cur))),
    v.more ? h("p.cap", tr("This wallet has more open orders than this page lists.")) : null));
  const none = !groups.length && read.every(([, v]) => v !== undefined);
  return [head,
    none ? h("div.card.dashed.mt20", h("p.statehead", icon("info", "g"), h("span", tr("No open orders."))), h("p.small.m0", tr("An NFT you list shows here, with Cancel beside it."))) : null,
    groups,
    h("div.btns.mt20", btn(tr("Sell an NFT"), { href: SELL_PATH }), btn(tr("Buy an NFT"), { href: BUY_PATH, cls: "btn-ghost" }))];
}
// One listing: what, at what price, until when, for whom, and Cancel.
function orderRow(S, A, o, cur) {
  const left = String(o.serial) === "0" ? tr`${o.left} of ${o.quantity} left` : null;
  const ended = nodeNow(S) >= Number(o.expiresMs);
  const ends = ended ? `Ended ${whenHere(sec(o.expiresMs))}` : `Ends ${whenHere(sec(o.expiresMs))}`;
  return h("li.mk-row", h("div.mk-m", h("b", nameOf(S, A, o)),
    h("span.sub", [ended ? null : priceWords(o, cur), left, ends].filter(Boolean).join(" · ")),
    ended ? h("span.sub", ENDED_WORDS) : null,
    o.taker ? h("span.sub", tr("Only "), mono(o.taker), tr(" can buy it.")) : null),
  btn(tr("Cancel"), { href: cancelPath(o.order), cls: "btn-ghost btn-sm" }));
}

// ---------------------------------------------------------------- a change's flow
const flow = (S) => S.mkf || (S.mkf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, path: null, draft: null, pre: null, signing: null });
const isBusy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);
const mayChange = (S) => !(S.session && S.session.admin === false);

function flowView(S, A, r) {
  const K = KINDS[r.kind], F = flow(S);
  const head = [h("h1.h1", K.title()), h("p.lede", K.lede())];
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (!mayChange(S)) return lay([h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  // Buy without a listing: find one by its work
  if (r.kind === BUY_PATH && !r.order) return lay(findListing(S, A), []);
  if (appTalks(S)) return lay(appWindow(S, A), []);
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A), otherWays(S, A));
  listen(S, A, F.wallet);
  const form = r.kind === SELL_PATH ? sellForm(S, A, r) : r.kind === BUY_PATH ? buyForm(S, A, r) : cancelForm(S, A, r);
  const busy = isBusy(F);
  if (!busy) preDraft(S, A, form.ready && !form.blocked && form.who.ok ? draftReq(form.spec(), F.account) : null);
  const fee = form.ready && !form.blocked ? feeLine(S, A, form) : null;
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg))) : null;
  const signable = form.ready && !form.blocked && form.who.ok && !(fee && fee.short);
  // while the wallet is open, the table and the sentence are the change
  // captured at the press, never the form redrawn
  const lines = busy && F.signing ? F.signing.lines : signable && form.lines ? form.lines() : null;
  const check = () => (lines ? checkCard(S, lines) : null);
  const whatWords = busy && F.signing ? F.signing.what : form.what && form.ready && !form.blocked ? form.what : null;
  const what = whatWords ? h("p.idfee.idwhat", { "data-what": "" }, whatWords) : null;
  const action = () => actionRow(S, A, form, signable);
  const body = busy
    ? [h("div.phone-only.waitfirst", action(), check()), form.fields, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, A, form)), h("div.wide-only", action())]
    : [form.fields, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, A, form), check()), action()];
  return lay(body, [h("div.wide-only.idcards", walletCard(S, A, form), check())]);
}

// A wallet that switches accounts tells the page (EIP-1193's
// accountsChanged): the page follows it, once per wallet, kept here and
// never written onto the wallet (frozen6963.test.mjs).
const LISTENED = new WeakSet();
function listen(S, A, w) {
  if (!w || !w.provider || typeof w.provider.on !== "function" || LISTENED.has(w)) return;
  LISTENED.add(w);
  try {
    w.provider.on("accountsChanged", (accounts) => {
      const F = flow(S);
      if (F.wallet !== w) return;
      const a = accounts && accounts[0] ? String(accounts[0]) : "";
      if (isAddress(a)) { F.account = a; F.msg = null; F.draft = null; A.rerender(); }
    });
  } catch (_) { /* a wallet without events: the next press asks again */ }
}

function chooseWallet(S, A) {
  const F = flow(S), wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
      w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()),
      h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
  F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  h("div.btns.mt20", btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" }))];
}
function otherWays(S, A) {
  return h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser on this computer. ")), tr("Copy a one-time link, then paste it into the address bar of the browser with your wallet."), h("br"), linkButton(S, A, false, S.path))),
    h("li", icon("key", "g"), h("span", h("b", tr("A hardware wallet. ")), "Connect it through MetaMask or Rabby in your browser."))));
}
function appWindow(S, A) {
  const url = sessionLink(S, A, S.path);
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
function walletCard(S, A, form) {
  const F = flow(S), name = F.wallet.info.name || "Your wallet";
  const who = form.who;
  const words = [who.words].flat(Infinity).map((x) => (x && typeof x === "object" && typeof x.cloneNode === "function" ? x.cloneNode(true) : x));
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (name || "?").slice(0, 1)), name), h("div.waddr", short(F.account)),
    h(who.ok ? "div.wline" : "div.wline.bad", icon(who.ok ? "checkc" : "alert", "g"), h("span", words)),
    !who.ok ? h("div.btns.mt16", btn(tr("Connect again"), { cls: "btn-sm btn-ghost", on: () => connect(S, A, F.wallet), disabled: isBusy(F) })) : null);
}

// Small reads a form needs, asked once and kept a while: the connected
// wallet's holdings and balance, a work, a creator's identity.
function asked(S, A, key, load, ttl = 15000) {
  const F = flow(S), now = Date.now();
  const v = F.ask[key];
  if (v && typeof v === "object" && "at" in v && now - v.at < ttl) return v.value;
  if (v && typeof v === "object" && v.busy) return v.value;
  F.ask[key] = { busy: true, value: v && "value" in v ? v.value : undefined };
  load().then((value) => { F.ask[key] = { at: Date.now(), value }; A.rerender(); }, () => { F.ask[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return v && "value" in v ? v.value : undefined;
}
const answerOf = (path) => fetch(path, { credentials: "same-origin", cache: "no-store" }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
// A wallet's holdings ({ holdings }), undefined while asked, "?" when the
// node didn't say.
const holdingsOf = (S, A, a) => asked(S, A, `h:${lc(a)}`, () => answerOf(`${ID_API}/holdings/by-wallet/${lc(a)}${HEAD}`).then((r) => (r.status === 200 && r.body && r.body.data ? r.body.data : "?")), 10000);
// A wallet's balance in base units: 0 when the chain holds none (404).
const balanceOf = (S, A, a) => asked(S, A, `b:${lc(a)}`, () => answerOf(`/api/v1/chain/account/${lc(a)}`).then((r) => (r.status === 404 ? "0" : r.status === 200 && r.body && digits(String(r.body.available)) ? String(r.body.available) : "?")), 10000);

// ---------------------------------------------------------------- the forms
// Each form: { fields, ready, blocked (nothing can be signed), spec() (the
// change: op, body), lines() (what to check in the wallet), who (the
// connected wallet's line), what (one sentence), spend (base units the
// change takes from the wallet beside its fee) }.
const fld = (label, extra, input, ...notes) => h("label.fld", h("span.fl", h("span.flname", label), extra || null), input, notes.map((n) => n || null));
const note = (n) => (n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "ok" ? "checkc" : n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1])) : null);
const card = (...kids) => h("div.card.sendcard", kids);
const stop = (fields, who) => ({ fields, ready: false, blocked: true, who: who || { ok: true, words: "" }, spec: () => null });
const anyone = { ok: true, words: "This wallet signs." };

function textInput(S, A, key, o = {}) {
  const F = flow(S), f = F.form, busy = isBusy(F);
  return h("span", { class: `inp${o.addr ? " addr" : ""}${busy ? " locked" : ""}` },
    h(`input.v${o.mono ? ".mono" : ""}${o.bigText ? ".big" : ""}`, { type: "text", inputmode: o.mode || "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: o.placeholder || "", value: f[key] == null ? "" : f[key], disabled: busy, "aria-label": o.label || key, oninput: (e) => { f[key] = e.target.value.replace(o.addr ? /\s+/g : /^\s+/, ""); A.rerender(); } }),
    o.unit ? h("span.unit", o.unit) : null);
}
function chips(S, A, key, list) {
  const F = flow(S), f = F.form, busy = isBusy(F);
  return h("div.idchips", list.map(([v, label]) => h("button", { type: "button", class: `idchip${f[key] === v ? " on" : ""}`, "aria-pressed": f[key] === v ? "true" : "false", disabled: busy, onclick: () => { f[key] = v; A.rerender(); } }, label)));
}
function tick(S, A, key, label) {
  const F = flow(S), f = F.form;
  return h("label.fld.chk", h("input", { type: "checkbox", checked: !!f[key], disabled: isBusy(F), onchange: (e) => { f[key] = e.target.checked; A.rerender(); } }), h("span", label));
}
// An amount typed in a field: { units } or { problem }, null while empty.
const amountOf = (text) => (String(text == null ? "" : text).trim() === "" ? null : parseAmount(text));

// ---- Sell
function sellForm(S, A, r) {
  const F = flow(S), f = F.form, M = S.mk || { work: {}, unit: {} }, cur = curOf(S);
  const acct = lc(F.account), name = F.wallet.info.name || "your wallet";
  if (r.target && !f.work) Object.assign(f, { work: r.target.work, cls: r.target.cls, serial: r.target.serial });
  if (f.days == null) f.days = DEFAULT_DAYS;
  const held = holdingsOf(S, A, acct);
  // what to sell: from the path, else chosen from what this wallet holds
  if (!f.work) {
    if (held === undefined) return stop(card(note(["dim", tr("Reading what this wallet holds…")])), anyone);
    if (held === "?") return stop(card(note(["bad", tr("This validator didn't say what this wallet holds. Try again in a minute.")])), anyone);
    // one numbered kind chosen: which of its units
    if (f.choose) {
      const k = `${lc(f.choose.work)}/${Number(f.choose.cls)}`;
      const us = asked(S, A, `hu:${acct}:${k}`, () => answerOf(`${ID_API}/units/by-wallet/${acct}/${k}${HEAD}`).then((x) => (x.status === 200 && x.body && x.body.data ? x.body.data : "?")), 10000);
      const back = h("button.linkbtn", { type: "button", onclick: () => { f.choose = null; A.rerender(); } }, tr("Choose another"));
      if (us === undefined) return stop(card(note(["dim", tr("Reading this wallet's NFTs of that kind…")])), anyone);
      if (us === "?") return stop(card(note(["bad", tr("This validator didn't say. Try again in a minute.")]), back), anyone);
      const free = sellableUnits(us);
      if (!free.length) return stop(card(note(["dim", tr("None of these can be listed now: they are listed already or waiting to be claimed.")]), back), anyone);
      return stop(card(h("span.label", tr("Which one")), h("ul.mk-list", free.map((u) => h("li.mk-row", h("div.mk-m", h("b", nameOf(S, A, u)), h("span.sub", tr("Held in this wallet"))),
        btn(tr("Sell this"), { cls: "btn-ghost btn-sm", on: () => { Object.assign(f, { work: u.workId, cls: u.classIndex, serial: String(u.serial), choose: null }); A.rerender(); } })))),
      us.more ? h("p.cap", tr("This wallet holds more of these than this page lists.")) : null, back), anyone);
    }
    const picks = sellable(held);
    if (!picks.length) return stop(card(note(["dim", tr`${short(acct)} holds no NFTs it can list. Switch in ${name} to the wallet that holds them.`])), anyone);
    return stop(card(h("span.label", tr("What to sell")), h("ul.mk-list", picks.map((x) => h("li.mk-row", h("div.mk-m", h("b", nameOf(S, A, x)), h("span.sub", x.line)),
      x.serial == null
        ? btn(tr("Choose one"), { cls: "btn-ghost btn-sm", on: () => { f.choose = { work: x.workId, cls: x.classIndex }; A.rerender(); } })
        : btn(tr("Sell this"), { cls: "btn-ghost btn-sm", on: () => { Object.assign(f, { work: x.workId, cls: x.classIndex, serial: String(x.serial) }); A.rerender(); } })))),
    held.more ? h("p.cap", tr("This wallet holds more than this page lists.")) : null), anyone);
  }
  const w = M.work[f.work];
  if (w === undefined) return stop(card(note(["dim", tr("Reading the work…")])), anyone);
  if (w === null) return stop(card(note(["bad", tr("No work with that ID is on the 6529 chain.")])), anyone);
  const cls = (w.classes || []).find((c) => Number(c.classIndex) === Number(f.cls));
  const why = sellBlock(w, cls, f.serial);
  if (why) return stop(card(note(["bad", why])), anyone);
  const numbered = String(f.serial) !== "0";
  // `primary`: of a numbered NFT, whether it is a first sale; of a pooled
  // kind, `ordinary`: the units held that aren't, and `firstHeld`: those that are
  let qtyMax = 1n, bind = w.bind, primary = 0n, ordinary = null, firstHeld = 0n, basis = "0", who = anyone, unitLine = null;
  if (numbered) {
    const u = M.unit[`${f.work}/${f.cls}/${f.serial}`];
    if (u === undefined) return stop(card(note(["dim", tr("Reading the NFT…")])), anyone);
    if (u === null) return stop(card(note(["bad", tr("That NFT isn't on the 6529 chain.")])), anyone);
    const ub = unitBlock(u);
    if (ub) return stop(card(note(["bad", ub])), anyone);
    if (!same(String(u.holder), acct)) who = { ok: false, words: [tr("It's in "), mono(u.holder), ". Switch in ", name, " to that wallet."] };
    bind = u.bind;
    primary = (Number(u.flags) & 1) ? 1n : 0n;
    basis = String(u.basis || "0");
  } else {
    if (held === undefined) return stop(card(note(["dim", tr("Reading what this wallet holds…")])), anyone);
    const row = held && held !== "?" ? (held.holdings || []).find((x) => same(x.workId, f.work) && Number(x.classIndex) === Number(f.cls)) : null;
    const free = row ? freeOf(row) : 0n;
    if (held !== "?" && free === 0n) who = { ok: false, words: row ? [mono(acct), " has none of these free to list: they are listed or held already."] : [mono(acct), " holds none of these. Switch in ", name, " to the wallet that holds them."] };
    qtyMax = free;
    // a sale takes the ordinary units first and the first-sale units last
    // (chain-exec Holder::take_marks)
    ordinary = row ? BigInt(row.quantity) - BigInt(row.primaryQty || "0") : 0n;
    firstHeld = row ? BigInt(row.primaryQty || "0") : 0n;
    unitLine = row ? `${row.quantity} held, ${free} free to list` : null;
  }
  if (who.ok) who = { ok: true, words: tr("It holds this NFT, so it can list it.") };
  // the figures
  const qty = numbered ? { units: 1n } : wholeOf(f.qty, qtyMax);
  const price = amountOf(f.price);
  const endA = f.falls ? amountOf(f.end) : null;
  const P = price && price.units;
  let priceNote = price && price.problem ? ["bad", price.problem] : null;
  if (P && qty && qty.units && P * qty.units > MAX_AMOUNT) priceNote = ["bad", "That's more than the chain can hold."];
  let endNote = endA && endA.problem ? ["bad", endA.problem] : null;
  if (f.falls && P && endA && endA.units && endA.units >= P) endNote = ["bad", "The end price must be lower than the starting price."];
  const taker = f.only ? String(f.taker || "").trim() : "";
  let takerNote = null;
  if (f.only && taker) {
    const prob = /^0x[0-9a-fA-F]{64}$/.test(taker) ? "A listing is for a wallet, never an identity. Enter one of its wallets." : addressProblem(taker);
    takerNote = prob ? ["bad", prob] : same(taker, acct) ? ["bad", "A listing can't be for the wallet that makes it."] : null;
  }
  const now = nodeNow(S);
  const expiresMs = expiresFor(now, Number(f.days));
  const ready = !!(P && !priceNote && qty && qty.units && (!f.falls || (endA && endA.units && !endNote)) && (!f.only || (taker && !takerNote)) && bind);
  const body = ready ? createBody({ work: f.work, cls: f.cls, serial: f.serial, quantity: qty.units, price: P, end: f.falls ? endA.units : P, payAsset: S.chain.currency.asset_id, expiresMs, taker: f.only ? lc(taker) : null, bind }) : null;
  // what the seller gets if it sells at the asking price (the least it sells for)
  const at = f.falls && endA && endA.units ? endA.units : P;
  // How many of the units sold are first-sale ones is the chain's count at
  // the sale, which other sales before it can move: what the seller gets is
  // shown for whichever end pays the seller less, so it stays a floor.
  const firsts = (q) => (ordinary === null ? [primary] : [q > ordinary ? q - ordinary : 0n, q < firstHeld ? q : firstHeld]);
  const splitAt = (k) => saleSplit({ p: at, q: qty.units, resale: cls.resale, basis, primary: k, primarySplit: w.primarySplit, seller: acct, now });
  const split = ready ? firsts(qty.units).map(splitAt).reduce((a, b) => (b.seller < a.seller ? b : a)) : null;
  const busy = isBusy(F);
  const itemName = nameOf(S, A, { workId: f.work, classIndex: f.cls, serial: f.serial });
  const fields = card(
    h("div.idtarget", h("span.label", tr("Selling")), h("div", h("b", itemName)), unitLine ? h("p.small.m0", unitLine) : null,
      r.target ? null : h("button.linkbtn", { type: "button", disabled: busy, onclick: () => { Object.assign(f, { work: null, cls: null, serial: null }); A.rerender(); } }, tr("Choose another"))),
    numbered ? null : fld(tr("How many"), qtyMax > 0n ? h("span", `Up to ${qtyMax}`) : null, textInput(S, A, "qty", { mode: "numeric", placeholder: "1", label: tr("How many") }), qty && qty.problem ? note(["bad", qty.problem]) : null),
    fld(numbered ? tr("Price") : tr("Price for each"), null, textInput(S, A, "price", { mode: "decimal", placeholder: "0", unit: cur, bigText: true, label: tr("Price") }), note(priceNote)),
    tick(S, A, "falls", "Lower the price over time"),
    f.falls ? fld(tr("Price at the end"), null, textInput(S, A, "end", { mode: "decimal", placeholder: "0", unit: cur, label: tr("Price at the end") }), note(endNote), note(["dim", tr("It falls in a straight line from the start to the end.")])) : null,
    h("div.fld", h("span.fl", h("span.flname", tr("Ends after"))), chips(S, A, "days", ENDS.map((d) => [d, d === 1 ? "1 day" : `${d} days`])), note(["dim", tr`On ${whenHere(sec(expiresMs))}, unless it sells first.`])),
    tick(S, A, "only", "Only one wallet can buy it"),
    f.only ? fld(tr("That wallet"), null, textInput(S, A, "taker", { addr: true, mono: true, placeholder: "0x…", label: tr("That wallet") }), note(takerNote), lowerForm(taker) ? note(["dim", tr`Your wallet shows it in lowercase: ${lowerForm(taker)}`]) : null) : null,
    split ? h("dl.costs", h("dt", f.falls ? tr("If it sells at the end price") : tr("If it sells at your price")), h("dd", `${priceText(split.total)} ${cur}`),
      split.right > 0n ? [h("dt", tr("Resale share")), h("dd", tr`${priceText(split.right)} ${cur}, to the work's resale split`)] : null,
      split.primaryPart > 0n ? [h("dt", tr("First sale share")), h("dd", tr`${priceText(split.primaryPart)} ${cur}, to the work's first-sale split`)] : null,
      h("dt.tot", tr("You get at least")), h("dd.tot", `${priceText(split.seller)} ${cur}`)) : null,
    h("p.cap.m0", tr("A bid above your price raises what it sells for. "), NOT_YET));
  const what = ready ? [tr("Lists "), numbered ? inLine(itemName) : unitsOf(qty.units, itemName), ` at ${priceText(P)} ${cur}${numbered ? "" : " each"}${f.only ? ", for one wallet only" : ""}. It stays in `, mono(acct), ", locked, until it sells, you cancel, or it ends."] : null;
  return {
    fields, ready, who, what, spend: 0n,
    spec: () => (ready ? { op: "ORDER_CREATE", body } : null),
    lines: () => (ready ? [["workId", f.work, `the work: ${inLine(itemName)}`, true], ["classIndex", String(f.cls), `its kind: ${classLabel(cls).toLowerCase()}`], ["serial", String(f.serial), numbered ? "the NFT's number" : "0: any of the kind"], ["quantity", String(qty.units), "how many"], ["unitPrice", P.toString(), `${exact(P.toString())} ${cur}, written with 18 decimal places`], ["endUnitPrice", (f.falls ? endA.units : P).toString(), f.falls ? "the price at the end" : "the same: the price doesn't fall"], ["expiresMs", body.expiresMs, `it ends ${whenHere(sec(expiresMs))}`], ["taker", body.taker, f.only ? "the one wallet that can buy it" : "zero: anyone can buy it", true]] : null),
  };
}
// Why an NFT of `w`'s kind `cls` can't be listed, else null.
export function sellBlock(w, cls, serial) {
  if (w.status !== "OPEN") return tr("That work isn't open yet, so its NFTs can't be listed.");
  if (w.retired) return "That work was made while the network ran on $fake6529, so its NFTs can only be burned now.";
  if (!cls) return tr("That work has no such kind of unit.");
  if (cls.binding !== "FREE") return tr("These NFTs stay with their holder, so they can't be sold.");
  const numbered = cls.numbering !== "POOLED";
  if (numbered && String(serial) === "0") return tr("Choose which one: these NFTs are numbered.");
  if (!numbered && String(serial) !== "0") return tr("These NFTs aren't numbered.");
  return null;
}
// Why a numbered unit can't be listed, else null.
export function unitBlock(u) {
  if (u.status === "BURNED") return tr("That NFT was burned.");
  if (u.status === "PENDING") return tr("That NFT is waiting to be claimed, so it can't be listed yet.");
  if (u.status !== "HELD") return tr("That NFT can't be listed now.");
  if (u.lockRef) return tr("It's listed already. Cancel that listing first, from Your open orders.");
  if (Number(u.flags) & ~1) return tr("It's held for something else now, so it can't be listed.");
  return null;
}
// Units of a pooled kind free to list: held, less listed and promised.
export const freeOf = (row) => { const q = BigInt(row.quantity || "0") - BigInt(row.locked || "0") - BigInt(row.granted || "0"); return q > 0n ? q : 0n; };
// What a wallet can list, from its holdings: each pooled kind with some
// free, and each numbered kind to choose a unit of.
export function sellable(held) {
  const out = [];
  for (const x of (held && held.holdings) || []) {
    // a numbered kind: its units are chosen one by one (GET units/by-wallet)
    if (x.numbered) { out.push({ workId: x.workId, classIndex: x.classIndex, serial: null, line: tr`${x.quantity} held, each numbered` }); continue; }
    const free = freeOf(x);
    if (free > 0n) out.push({ workId: x.workId, classIndex: x.classIndex, serial: "0", line: tr`${x.quantity} held, ${free} free to list` });
  }
  return out;
}
// The numbered units of one kind a wallet can list, from GET
// units/by-wallet's answer: held, and not locked or waiting.
export const sellableUnits = (us) => ((us && us.units) || []).filter((u) => !unitBlock(u));
// A whole number of units typed, from 1 to `most`: { units } or { problem }.
function wholeOf(text, most) {
  const t = String(text == null ? "" : text).trim();
  if (t === "") return null;
  if (!/^\d{1,19}$/.test(t)) return { problem: tr("A whole number.") };
  const n = BigInt(t);
  if (n === 0n) return { problem: tr("At least 1.") };
  if (most != null && n > most) return { problem: tr`At most ${most}.` };
  return { units: n };
}

// ---- Buy
function findListing(S, A) {
  const F = flow(S), f = F.form, cur = curOf(S);
  const w = String(f.find || "").trim().toLowerCase();
  const ok = /^0x[0-9a-f]{64}$/.test(w);
  const list = ok ? asked(S, A, `bw:${w}`, () => answerOf(`${ID_API}/orders/by-work/${w}${HEAD}`).then((r) => (r.status === 200 && r.body && r.body.data ? r.body.data : "?")), 10000) : undefined;
  const rows = list && list !== "?" ? (list.orders || []) : [];
  return [card(fld(tr("Work ID"), null, textInput(S, A, "find", { addr: true, mono: true, placeholder: "0x…", label: tr("Work ID") }),
    w && !ok ? note(["bad", tr("A work ID is 0x and 64 letters and digits.")]) : note(["dim", tr("A work's ID is on its page under NFTs.")])),
  ok && list === undefined ? note(["dim", tr("Reading its listings…")]) : null,
  list === "?" ? note(["bad", tr("This validator didn't say. Try again in a minute.")]) : null,
  ok && list && list !== "?" && !rows.length ? note(["dim", tr("Nothing of that work is listed now.")]) : null,
  rows.length ? h("ul.mk-list", rows.map((o) => h("li.mk-row", h("div.mk-m", h("b", nameOf(S, A, o)), h("span.sub", priceWords(o, cur))), btn(tr("Buy"), { href: buyPath(o.order), cls: "btn-ghost btn-sm" })))) : null)];
}
function buyForm(S, A, r) {
  const F = flow(S), f = F.form, M = S.mk || { order: {}, work: {} }, cur = curOf(S);
  const acct = lc(F.account), name = F.wallet.info.name || "your wallet";
  const o = M.order[r.order];
  if (o === undefined) return stop(card(note(["dim", tr("Reading the listing…")])), anyone);
  if (o === null) return stop(card(note(["bad", tr("This listing isn't open any more. It sold, was cancelled or ended.")]), h("div.btns.mt16", btn(tr("Find another"), { href: BUY_PATH, cls: "btn-ghost" }))), anyone);
  const w = M.work[lc(o.workId)];
  if (w === undefined) return stop(card(note(["dim", tr("Reading the work…")])), anyone);
  const now = nodeNow(S);
  const why = buyBlock(o, w, S.chain, now);
  if (why) return stop(card(note(["bad", why])), anyone);
  const numbered = String(o.serial) !== "0";
  const cls = w && (w.classes || []).find((c) => Number(c.classIndex) === Number(o.classIndex));
  let who = { ok: true, words: tr("This wallet pays and gets the NFT.") };
  if (same(String(o.maker), acct)) who = { ok: false, words: [tr("This wallet made the listing. Switch in "), name, " to the wallet that buys."] };
  else if (o.taker && !same(String(o.taker), acct)) who = { ok: false, words: [tr("This listing is for "), mono(o.taker), " only. Switch in ", name, " to it."] };
  const held = numbered ? null : holdingsOf(S, A, acct);
  const mine = held && held !== "?" ? (held.holdings || []).find((x) => same(x.workId, o.workId) && Number(x.classIndex) === Number(o.classIndex)) : null;
  if (who.ok && mine && BigInt(mine.locked || "0") > 0n) who = { ok: false, words: [tr("This wallet has some of these listed. Cancel that listing first, or buy with another wallet.")] };
  const left = BigInt(o.left);
  const qty = numbered ? { units: 1n } : wholeOf(f.qty == null ? "1" : f.qty, left);
  const nowPrice = BigInt(o.priceNow);
  if (f.most == null) f.most = priceText(nowPrice).replace(/,/g, "");
  const most = amountOf(f.most);
  let mostNote = most && most.problem ? ["bad", most.problem] : null;
  if (most && most.units && most.units < nowPrice) mostNote = ["bad", `At least the asking price, ${priceText(nowPrice)} ${cur}.`];
  const limit = most && most.units && qty && qty.units ? most.units * qty.units : null;
  if (limit && limit > MAX_AMOUNT) mostNote = ["bad", "That's more than the chain can hold."];
  const ready = !!(limit && !mostNote && qty && qty.units);
  const body = ready ? fillBody({ order: o.order, quantity: qty.units, limit }) : null;
  const itemName = nameOf(S, A, o);
  const mostText = most && most.units && !mostNote ? `${priceText(most.units)} ${cur}` : "the most you set";
  const fields = card(
    h("div.idtarget", h("span.label", tr("Buying")), h("div", h("b", itemName)), h("p.small.m0", tr`Asking ${priceWords(o, cur)}. Listed by `, mono(o.maker), `. Ends ${whenHere(sec(o.expiresMs))}.`),
      // what the buyer gets beyond the unit, and what a later sale pays
      h("p.small.m0", tr`Its rights: ${rightsOf(w.rights)}`),
      h("p.small.m0", cls && cls.resale ? [tr`When you sell it later, ${resaleWords(cls.resale)} goes to the work's resale split, which pays `, payees(w.resaleSplit), "."]
        : tr("No share of resales: when you sell it later, the price is yours."))),
    numbered ? null : fld(tr("How many"), h("span", tr`${left} left`), textInput(S, A, "qty", { mode: "numeric", placeholder: "1", label: tr("How many") }), qty && qty.problem ? note(["bad", qty.problem]) : null),
    fld(numbered ? tr("The most you pay") : tr("The most you pay for each"), null, textInput(S, A, "most", { mode: "decimal", placeholder: "0", unit: cur, bigText: true, label: tr("The most you pay") }), note(mostNote),
      note(["dim", numbered ? tr("You pay the highest bid that gets nothing, or the asking price if that is higher, never more than this.") : fewerWords(mostText)])),
    note(["dim", tr("Bids are public before a block takes them, so another bid can come in a little under yours. Set the most you are willing to pay.")]),
    ready ? h("dl.costs", h("dt", tr("Held from this wallet until the block ends")), h("dd", `${priceText(limit)} ${cur}`),
      numbered ? null : [h("dt", tr("If it gets fewer")), h("dd", tr("What you don't pay comes back at the end of the block"))],
      h("dt", tr("If it doesn't win")), h("dd", tr("All of it comes back"))) : null);
  const what = ready ? [tr("Bids up to "), `${priceText(limit)} ${cur}`, " for ", numbered ? inLine(itemName) : unitsOf(qty.units, itemName), ", from ", mono(acct), ". The block decides it within a minute."] : null;
  return {
    fields, ready, who, what, spend: limit || 0n,
    spec: () => (ready ? { op: "ORDER_FILL", body } : null),
    lines: () => (ready ? [["orderRef", o.order, `the listing of ${inLine(itemName)}`, true], ["quantity", String(qty.units), numbered ? "one NFT" : "the most units you buy"], ["limit", limit.toString(), `the most you pay in all: ${exact(limit.toString())} ${cur}, written with 18 decimal places`]] : null),
  };
}
// Why a listing can't be bought now, else null.
export function buyBlock(o, w, chain, now) {
  if (now >= Number(o.expiresMs)) return tr("This listing has ended.");
  if (now < Number(o.startMs)) return tr`This listing starts ${whenHere(sec(o.startMs))}.`;
  if (w === null) return tr("Its work isn't on the 6529 chain.");
  if (w.status !== "OPEN") return tr("Its work isn't open yet.");
  if (w.retired) return "Its work was made while the network ran on $fake6529, so it can't be bought now.";
  if (!chain || !chain.currency || !same(String(o.payAsset), String(chain.currency.asset_id))) return tr("This listing is priced in a currency that is no longer in use.");
  return null;
}
// A kind's resale terms in words.
// A work's rights statement (the works read's `rights`) as a buyer reads
// it before a bid, in nft.js's words; a node that gives none didn't say.
const rightsOf = (r) => {
  if (!r || !r.basis) return "this validator didn't say.";
  const t = rightsWords(r);
  return /[.]$/.test(t) ? t : `${t}.`;
};
// Who a split pays, each wallet with its share: "0x91c2…4b2e 70%, 0x3c9e…71d4 30%".
export function payees(shares) {
  const list = (shares || []).filter((x) => x && Number(x.bps) > 0);
  if (!list.length) return "no one";
  const pct = (bps) => `${(Number(bps) / 100).toLocaleString("en-US", { maximumFractionDigits: 2 })}%`;
  return list.map((x, i) => [i ? ", " : "", mono(String(x.recipient)), ` ${pct(x.bps)}`]);
}
export function resaleWords(r) {
  const pct = (bps) => `${(Number(bps) / 100).toLocaleString("en-US", { maximumFractionDigits: 2 })}%`;
  if (r.base === "PRICE") return tr`${pct(r.rateBps)} of the price`;
  if (r.base === "GAIN") return Number(r.priceRateBps) ? tr`${pct(r.rateBps)} of the gain and ${pct(r.priceRateBps)} of the price` : tr`${pct(r.rateBps)} of the gain`;
  return "a share";
}

// ---- Cancel
function cancelForm(S, A, r) {
  const F = flow(S), M = S.mk || { order: {} }, cur = curOf(S);
  const acct = lc(F.account), name = F.wallet.info.name || "your wallet";
  const o = M.order[r.order];
  if (o === undefined) return stop(card(note(["dim", tr("Reading the listing…")])), anyone);
  if (o === null) return stop(card(note(["dim", tr("This listing isn't open any more. It sold, was cancelled or ended.")]), h("div.btns.mt16", btn(tr("Your open orders"), { href: MARKET_PATH, cls: "btn-ghost" }))), anyone);
  const mine = same(String(o.maker), acct);
  const who = mine ? { ok: true, words: tr("It made this listing, so it can cancel it.") } : { ok: false, words: [tr("Only the wallet that made it, "), mono(o.maker), ", can cancel it. Switch to it in ", name, "."] };
  const body = cancelBody([o.order]);
  const ended = nodeNow(S) >= Number(o.expiresMs);
  const itemName = nameOf(S, A, o);
  const fields = card(h("div.idtarget", h("span.label", tr("Cancelling")), h("div", h("b", itemName)),
    h("p.small.m0", ended ? tr`Ended ${whenHere(sec(o.expiresMs))}. ${ENDED_WORDS}` : `${priceWords(o, cur)}. Ends ${whenHere(sec(o.expiresMs))}.`)));
  const pooled = String(o.serial) === "0";
  return {
    fields, ready: true, who, spend: 0n,
    what: [tr("Cancels this listing. "), pooled ? (o.left === "1" ? tr("The 1 left unlocks") : tr`The ${o.left} left unlock`) : tr("The NFT unlocks"), " in ", mono(o.maker), "."],
    spec: () => ({ op: "ORDER_CANCEL", body }),
    lines: () => [["ref", o.order, `the listing of ${inLine(itemName)}`, true], ["form", "1", "a listing stored on the chain"]],
  };
}

// ---------------------------------------------------------------- the fee and the check
// The draft request for a change, as Sign sends it.
const draftReq = (spec, account) => (spec ? { opType: spec.op, principal: null, signer: lc(account), body: spec.body, validForMs: VALID_MS } : null);
// A complete change, drafted in the background once the holder stops
// typing (600 ms), and again when a field changes: the fee's figures and
// who pays come from it. A draft changes nothing on the chain; Sign drafts
// again.
const PRE_MS = 600;
function preDraft(S, A, req) {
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
      const fee = r && r.data && r.data.fee;
      F.pre = fee && digits(String(fee.maxFee)) ? { key, state: "ok", maxFee: String(fee.maxFee), worst: fee.worst != null && digits(String(fee.worst)) ? String(fee.worst) : null, feePayer: payerFrom(r.data) } : { key, state: "fail" };
      A.rerender();
    }, (e) => { if (F.pre && F.pre.key === key) { F.pre = { key, state: "fail", why: marketRefusal(e, req.opType) }; A.rerender(); } });
  }, S.mkPreMs != null ? S.mkPreMs : PRE_MS);
  return F.pre;
}
// The fee line: about what it costs now and the most it can, and who pays,
// as the draft names the payer (payerFrom: a market change is a wallet's
// own, so the signing wallet). The payer must hold the reservation
// (reserveOf) and a bid's most; while its balance is unread, or it holds
// less, Sign stays off.
function feeLine(S, A, form) {
  const F = flow(S), cur = curOf(S);
  const pre = F.draft && F.draft.fee ? { state: "ok", maxFee: String(F.draft.fee.maxFee), worst: F.draft.fee.worst != null ? String(F.draft.fee.worst) : null, feePayer: payerFrom(F.draft) } : F.pre;
  if (!pre || pre.state === "wait") return { node: h("p.idfee", tr("Fee: working it out…")), short: true };
  if (pre.state !== "ok") return { node: h("div.fnote.bad", icon("alert", "g"), h("span", pre.why || tr("This validator couldn't work out the fee. Try again in a minute."))), short: true };
  const payer = pre.feePayer && pre.feePayer.kind === "wallet" ? pre.feePayer.account : lc(F.account);
  const own = same(payer, F.account);
  const bal = balanceOf(S, A, payer);
  const about = pre.worst || pre.maxFee;
  const who = own ? ["Paid by this wallet, ", mono(payer)] : ["Paid by the wallet ", mono(payer)];
  const line = h("p.idfee", tr`Fee: about ${feeAmount(about)} ${cur}, at most ${feeAmount(pre.maxFee, true)} ${cur}. `, who, digits(bal) ? tr` (${amount(bal)} ${cur} in it)` : "", ".");
  if (bal === undefined) return { node: h("div.idfeewrap", line, h("div.fnote.dim", icon("info", "g"), h("span", tr("Reading what this wallet holds…")))), short: true };
  if (!digits(bal)) return { node: h("div.idfeewrap", line, h("div.fnote.bad", icon("alert", "g"), h("span", tr("This validator didn't say what this wallet holds. Try again in a minute.")))), short: true };
  const need = (reserveOf(pre.maxFee, pre.worst) || BigInt(pre.maxFee)) + (own ? form.spend || 0n : 0n);
  if (BigInt(bal) >= need) return { node: line, short: false };
  const why = form.spend ? tr`This wallet holds ${amount(bal)} ${cur}, less than the bid and the fee.` : tr`This wallet holds ${amount(bal)} ${cur}, less than the fee.`;
  return { node: h("div.idfeewrap", line, h("div.fnote.bad", icon("alert", "g"), h("span", why, tr` Send it some ${cur} from another wallet.`))), short: true };
}
// What to check in the wallet: each line the wallet shows and what it
// means, with the fee's limit.
function checkCard(S, lines) {
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet", cur = curOf(S);
  const drafted = F.draft && F.draft.fee ? String(F.draft.fee.maxFee) : F.pre && F.pre.state === "ok" ? F.pre.maxFee : null;
  const all = [...lines, ...(drafted ? [["maxFee", drafted, `at most ${exact(drafted)} ${cur}, written with 18 decimal places`]] : [])];
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("p.small.idwallet", tr`${name} opens a Signature request from this page. Under Message, find these lines.`),
    h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
      h("tbody", all.map(([k, v, meaning, ends]) => h("tr", h("td", h("span.idfield", k), " ", ends ? h("span.idends", "ends ", h("span.tail", String(v).slice(-8))) : h("span.tail", v)), h("td", meaning))))));
}
function actionRow(S, A, form, signable) {
  const F = flow(S), name = F.wallet.info.name || "your wallet";
  if (isBusy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words),
      h("p.small.dim.m0", F.phase === "signing" ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until you sign."))),
    F.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; Object.assign(F, { phase: "idle", draft: null, signing: null }); A.rerender(); } }) : null);
  }
  return h("div.signrow", h("div.btns", btn(tr`Sign with ${name}`, { on: () => start(S, A, form), disabled: !signable }), btn(tr("Cancel"), { href: MARKET_PATH, cls: "btn-quiet" })),
    signable ? h("p.cap", tr("Nothing changes until you sign.")) : null);
}

// ---------------------------------------------------------------- signing
async function start(S, A, form) {
  const F = flow(S);
  const spec = form.spec();
  // a wallet that can't sign this change never gets it, whatever pressed Sign
  if (!spec || !form.ready || form.blocked || !form.who.ok) return;
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const signer = lc(F.account);
  const shown = F.pre && F.pre.state === "ok" ? F.pre.maxFee : null;
  const ask = draftReq(spec, signer);
  // the change as pressed: the table and the sentence stay this one
  F.signing = { lines: form.lines ? form.lines() : [], what: form.what };
  Object.assign(F, { phase: "drafting", msg: null, draft: null });
  A.rerender();
  let d;
  try {
    const r = await postJson(DRAFT, ask);
    d = r && r.data;
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", signing: null, msg: marketRefusal(e, spec.op) });
    return A.rerender();
  }
  if (F.req !== req) return;
  // a draft with no fee figure is never signed: the limit can't be checked
  const problems = !d || !d.typedData ? ["it isn't a draft"]
    : !d.fee || !digits(String(d.fee.maxFee)) ? ["it gives no fee limit"]
      : checkMarketDraft(d.typedData, { op: spec.op, body: spec.body, signer, networkId: S.chain.network_id, txId: d.txId, maxFee: String(d.fee.maxFee), now: nodeNow(S), mainnet: !!(S.session && S.session.network === "mainnet") });
  if (problems.length) {
    Object.assign(F, { phase: "idle", signing: null, msg: tr`This validator prepared a different change from the one you asked for, so it never reached ${name}: ${problems[0]}. Nothing was changed.` });
    return A.rerender();
  }
  // fees rose since the page showed its limit: show the new one first
  const dm = big(d.fee.maxFee);
  if (shown === null || dm > big(shown)) {
    F.pre = { key: JSON.stringify(ask), state: "ok", maxFee: dm.toString(), worst: d.fee.worst != null ? String(d.fee.worst) : null, feePayer: payerFrom(d) };
    Object.assign(F, { phase: "idle", signing: null, msg: tr`Fees went up while you filled this in. The fee can now be as much as ${feeAmount(dm.toString(), true)} ${curOf(S)}. Check it, then sign again.` });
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
  return submit(S, A, req, d, sig, { op: spec.op, signer, at: nodeNow(S), until: Number(d.typedData.message.header.expiresAt) });
}
async function submit(S, A, req, d, sig, rec) {
  const F = flow(S);
  F.phase = "sending";
  A.rerender();
  const done = (id) => {
    remember(S, id, rec);
    // the lists read again: a listing, a cancel or a buy changes them
    if (S.mk) S.mk.orders = {};
    for (const k of Object.keys(F.ask)) if (/^(h|b|hu):/.test(k)) delete F.ask[k];
    Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null, signing: null });
    A.go(`/market/tx/${lc(id)}`);
  };
  try {
    const r = await postJson(SUBMIT, { unsigned: d.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    done((r && r.data && r.data.txId) || d.txId);
  } catch (e) {
    if (F.req !== req) return;
    // The answer didn't arrive: it may have gone out. Its page follows it.
    if (lostAnswer(e)) return done(d.txId);
    Object.assign(F, { phase: "idle", draft: null, signing: null, msg: marketRefusal(e, rec.op) });
    A.rerender();
  }
}

// What each change was, kept in this tab for its page: the kind and the
// signer.
const SENT_KEY = "validator.market.sent";
function remember(S, txId, rec) {
  const all = S.mkSent || (S.mkSent = {});
  all[lc(txId)] = rec;
  try { window.sessionStorage.setItem(SENT_KEY, JSON.stringify(all)); } catch (_) { /* private mode: this tab's memory only */ }
}
function recalled(S, txId) {
  if (!S.mkSent) { try { S.mkSent = JSON.parse(window.sessionStorage.getItem(SENT_KEY) || "{}") || {}; } catch (_) { S.mkSent = {}; } }
  return S.mkSent[lc(txId)] || null;
}

// ---------------------------------------------------------------- after signing
// Each change's headline: done, on its way, and what didn't happen.
const DONE = {
  ORDER_CREATE: ["Listed.", "Your listing is on its way.", "It wasn't listed."],
  ORDER_CANCEL: ["Listing cancelled.", "Your cancel is on its way.", "The listing wasn't cancelled."],
  ORDER_FILL: ["Your bid went in.", "Your bid is on its way.", "Your bid didn't go in."],
};
const OP_OF = { order_create: "ORDER_CREATE", order_cancel: "ORDER_CANCEL", order_fill: "ORDER_FILL" };
const STEP = (cls, title, when) => h("div", { class: `step ${cls}` }, h("span.dot", cls === "done" || cls === "ok-final" ? icon("check", "") : null), h("b", title), h("span", when));
function txView(S, A, id) {
  const M = S.mk || { tx: {}, op: {} }, cur = curOf(S);
  const t = M.tx[id];
  const op = M.op ? M.op[id] : undefined;
  const rec = recalled(S, id) || (op && OP_OF[op.type] ? { op: OP_OF[op.type], signer: op.maker || op.buyer || null } : null);
  const [doneWords, goingWords, failWords] = (rec && DONE[rec.op]) || [tr("Change made."), tr("Your change is on its way."), tr("The change failed.")];
  // the listing a create made: its ID, and the page a buyer opens it on
  const made = op && op.type === "order_create" && op.order ? op.order : null;
  const kv = (steps) => h("div.card.txcard", steps || null, h("dl.kv",
    made ? [h("dt", tr("Listing")), h("dd", h("a.mono", { href: buyPath(made), "data-nav": "" }, short(made)), h("span.sub", tr(" The page a buyer opens it on.")))] : null,
    h("dt", tr("Change ID")), h("dd", h("a.mono", { href: `/chain/tx/${id}`, "data-nav": "" }, short(id)))));
  const col = (...kids) => h("div.idresult", kids);
  const again = h("div.btns.mt20", btn(tr("Your open orders"), { href: MARKET_PATH, cls: "btn-ghost" }));
  if (t === undefined) return h("p.loading", tr("Reading the change…"));
  if (t === null) {
    const until = rec && Number(rec.until);
    if (until && nodeNow(S) < until + 180000) return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("Your change hasn't shown up yet.")), h("p.lede", tr`It can still go out until ${whenHere(sec(until))}. Don't sign it again before then. This page checks every few seconds.`)), kv(null));
    return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("No such change here.")), h("p.lede", tr("This validator has no change with that ID."))));
  }
  if (t.opType === 0x1420 || t.opType === 0x1421) {
    return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("Check the transaction")),
      h("p.lede", tr("Open the change ID to see the order details and any confirmed result."))), kv(null), again);
  }
  if (["in_block", "final"].includes(t.status) &&
      (t.txId !== id || t.result?.code !== "0x0000" || !recWord(t.block))) {
    return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("Result unavailable.")),
      h("p.lede", tr("This validator cannot confirm what changed. Check the transaction before trying again."))), kv(null), again);
  }
  if (t.status === "failed") {
    const name = t.result && t.result.name;
    const paid = t.result && digits(String(t.result.feePaid)) ? `${feeAmount(String(t.result.feePaid))} ${cur}` : null;
    return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", failWords), h("p.lede", marketResult(name))),
      h("div.card.bad-card.failcard", h("p.statehead.bad", icon("alert", "g"), h("span", tr`Only the fee was paid${paid ? `: ${paid} from this wallet` : ""}, in block ${Number(t.height).toLocaleString("en-US")}.`))), kv(null), again);
  }
  const final = t.status === "final", inBlock = final || t.status === "in_block";
  const lede = !inBlock ? tr("It's waiting for a block, which usually takes under a minute.")
    : rec && rec.op === "ORDER_FILL" ? fillOutcome(S, A, id, rec, final)
      : final ? null : tr("It's in a block. It becomes final in about 10 minutes. You can close this page.");
  return col(h("div", { "data-answer": "" }, h("h1.h1.mb12", final ? doneWords : goingWords), lede ? h("p.lede", lede) : null),
    kv(h("div.steps.txsteps", STEP("done", tr("Signed"), ""), STEP(inBlock ? "done" : "now", tr("In a block"), t.height != null ? tr`Block ${Number(t.height).toLocaleString("en-US")}` : tr("Waiting")), STEP(final ? "ok-final" : inBlock ? "now" : "", tr("Final"), ""))),
    again);
}
// A bid's outcome once its block ended, as the node's clearing step
// computed it (GET fills/{txId}'s `outcome`): the units it got and the
// price of each, or that its bid came back. Null with no outcome.
export function outcomeWords(o, cur, signer) {
  if (!o) return null;
  const w = short(signer);
  if (!o.bought) return tr`It didn't buy anything. All of it came back to ${w}.`;
  const n = BigInt(o.units);
  const back = BigInt(o.back || "0") > 0n ? ` ${priceText(o.back)} ${cur} you didn't pay came back.` : "";
  return n === 1n ? tr`You bought it for ${priceText(o.price)} ${cur}. It went to ${w} at settlement.${back}` : `You bought ${n} at ${priceText(o.price)} ${cur} each. They went to ${w} at settlement.${back}`;
}
function fillOutcome(S, A, id, rec, final) {
  const tail = final ? "" : " It becomes final in about 10 minutes.";
  const v = asked(S, A, `fo:${id}`, () => answerOf(`${ID_API}/fills/${id}`).then((r) => (r.status === 200 && r.body && r.body.data ? r.body.data : "?")), 5000);
  const t = S.mk.tx[id];
  if (!v || v.txId !== id || v.block !== t.block || v.height !== t.height || v.status !== t.status ||
      v.position !== t.position || v.opType !== 0x140e || v.result?.code !== "0x0000" ||
      (v.outcome !== null && (!same(v.outcome?.buyer, rec.signer) || typeof v.outcome.bought !== "boolean" ||
        ![v.outcome.units, v.outcome.price, v.outcome.back].every((x) => typeof x === "string" && /^\d{1,39}$/.test(x)) ||
        (BigInt(v.outcome.units) > 0n) !== v.outcome.bought))) {
    return tr("No matching bid result here. Check the transaction for the current block.");
  }
  const words = outcomeWords(v.outcome, curOf(S), rec.signer);
  // the node keeps a bid's result only for blocks it ran since it last started
  const unknown = !v.outcome ? ` ${KEPT_WORDS}` : "";
  return `${words || `The block it went into decided the sale.${unknown}`}${tail}`;
}

// ---------------------------------------------------------------- the Transactions page's hooks
// The family hooks of the Transactions page (txfamilies.js FAMILIES):
// the market's group and its entries, its record sentences, and what
// waits for this wallet.

// Opening a market screen from Transactions: its form starts empty, as a
// new page's does (marketPage), and the connected wallet stays. An answer
// still on its way to the old form is dropped.
export function resetMarketFlow(S) {
  const F = flow(S);
  F.req += 1;
  Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null, signing: null, path: null });
}

// The group "Market and pools": selling, buying and cancelling, each by
// the operation its screen sends, opened empty from Transactions, and only
// where this release has its screen. The market needs no identity: a
// wallet of none lists, buys and cancels.
export function txEntries(S, o = {}) {
  const start = resetMarketFlow;
  return { key: "market", label: tr("Market and pools"), entries: [
    { route: SELL_PATH, glyph: "out", name: "Sell an NFT", line: tr("Lists an NFT your wallet holds, at your price. Your wallet signs."), op: "ORDER_CREATE", start },
    { route: BUY_PATH, glyph: "in", name: "Buy an NFT", line: tr("Bids on a listing. If it doesn't win, it all comes back. Your wallet signs."), op: "ORDER_FILL", start },
    { route: MARKET_PATH, glyph: "clock", name: "Your open orders", line: tr("Your listings, each with Cancel. The wallet that listed signs the cancel."), op: "ORDER_CANCEL", start },
  ].filter((e) => hasScreen(e.route)) };
}

// Nothing to read for Transactions: the market's hooks use no read of
// their own.
export function txReads() {
  return [];
}

// The market's record sentences, by op code: a listing, its cancel, and a
// bid the block's end settles. What and how much come from the operation
// the node decodes (t.op), where the row carries it. records.js has these
// three codes from here alone (useFamilyRecords).
const recWord = (x) => typeof x === "string" && /^0x[0-9a-fA-F]{64}$/.test(x);
// The operation's fields the node decoded (t.op), or null.
const opOf = (t) => (t && t.op && typeof t.op === "object" ? t.op : null);
const recOp = (t, type) => { const o = opOf(t); return o && o.type === type ? o : null; };
const recPriced = (u, ctx) => `${exact(String(u))}${ctx && ctx.unit ? ` ${ctx.unit}` : ""}`;
// A work in a sentence: who made it, where the page has read the work
// (ctx.work(id): { creator }), its short ID beside; else its short ID.
const recWork = (o, ctx = {}) => {
  const w = ctx.work ? ctx.work(lc(o.work)) : null;
  return w && w.creator ? ["a work by ", { acct: lc(w.creator), own: null, as: "actor" }, ` (${hexShort(o.work)})`] : [`work ${hexShort(o.work)}`];
};
const recUnits = (o) => (o.serial && o.serial !== "0" ? `unit #${o.serial}` : `${exactAt(o.quantity, 0)} ${o.quantity === "1" ? "unit" : "units"}`);
function recListing(t, ctx, verb) {
  const o = recOp(t, "order_create");
  if (!o || !recWord(o.work)) return [`${verb} an NFT for sale`];
  const pooled = String(o.serial) === "0";
  const falls = o.end_unit_price != null && String(o.end_unit_price) !== String(o.unit_price) ? `, falling to ${recPriced(o.end_unit_price, ctx)}` : "";
  return [`${verb} ${recUnits(o)} of `, ...recWork(o, ctx), ` for sale at ${recPriced(o.unit_price, ctx)}${pooled ? " each" : ""}${falls}`];
}
function recCancel(t, verb) {
  const o = recOp(t, "order_cancel");
  const n = o && Array.isArray(o.orders) ? o.orders.length : 1;
  return [n === 1 ? `${verb} a listing` : `${verb} ${n} listings`];
}
function recBid(t, ctx, verb) {
  const o = recOp(t, "order_fill");
  if (!o) return [`${verb} on a listed NFT`];
  const n = String(o.quantity);
  return [`${verb} up to ${recPriced(o.limit, ctx)} for ${n === "1" ? "a listed NFT" : `${n} units of a listing`}`];
}
// A bid's outcome at its block's end, where the page read it (t.fill, the
// node's fills read); without one the words don't say whether it bought.
function recBidDone(t, ctx) {
  const words = recBid(t, ctx, "bid");
  const f = t && t.fill && typeof t.fill === "object" ? t.fill : null;
  const o = f && f.outcome;
  if (o && o.bought) return [...words, ` and bought ${o.units} at ${recPriced(o.price, ctx)} each`];
  if (o) return [...words, " and bought nothing; all of it came back"];
  return [...words, ". Its block's end decided whether it bought"];
}
export const txRecords = {
  "0x140c": { label: "Listing", did: (t, ctx) => recListing(t, ctx, "listed"), ask: (t, ctx) => recListing(t, ctx, "list") },
  "0x140d": { label: "Listing cancellation", did: (t) => recCancel(t, "cancelled"), ask: (t) => recCancel(t, "cancel") },
  "0x1420": { label: "Order counter", did: () => ["advanced the order counter"], ask: () => ["advance the order counter"] },
  "0x1421": { label: "Batch bid", did: () => ["placed a batch bid"], ask: () => ["place a batch bid"] },
  "0x140e": { label: "Bid", did: (t, ctx) => recBidDone(t, ctx), ask: (t, ctx) => recBid(t, ctx, "bid") },
};

// Nothing waits: ORDER_END releases an ended listing by itself, so no one is asked to cancel it.
export function txWaiting() {
  return [];
}
