import { tr } from "./language.js";
// Assets (rule version 12): an asset an identity creates on the 6529
// chain, with its own symbol and supply, and what its holders and its
// controller do with it. Each of its four transactions gets its own screen
// here, as identity.js's changes do: create one, issue more of one, burn
// some, send some. The node drafts it (POST /api/v1/chain/id/draft), this
// page checks the draft field by field against what was asked
// (checkAssetDraft) before any wallet sees it, shows the fee and what will
// happen, and only then lets the wallet sign. The page reads an asset and
// a wallet's assets from the node (GET /api/v1/chain/id/assets/{id} and
// /assets/by-wallet/{address}) and nothing from anywhere else.
//
// A created asset sits at wallets, never in an identity. Creating and
// issuing are the identity's: a wallet in it signs, and the identity is the
// creator and, for a capped supply, the controller. Burning and sending
// are the holding wallet's own. What is sent lands at once and is final:
// nothing is held for a wallet that never signed, so the address field
// warns where the node says the address has never signed on the chain.
//
// Anyone with an identity can create an asset with any symbol, "USDC"
// included, so the page calls a created asset a community asset wherever
// it names one, and says to check its ID. Before the switch to $6529 the
// create screen says what the switch does to it: from then on it can only
// be burned (spec 1.18).

import { h, icon, btn, postJson, appTalks, lostAnswer, whenHere, short } from "./lib.js";
import { discover, foundWallets, sessionLink, linkButton } from "./grant.js";
import { displayHandle, amount, feeAmount, parseAmount, isAddress, checksumOk, eip712Digest, addressWord, TX_HEADER, TRANSFER_BODY, MAINNET_NETWORK_ID, MAX_WINDOW_MS } from "./chain.js";
import { ID_API, normalizeSig, refusalWords, payerFrom, reserveOf } from "./identity.js";
import { layout, nodeNow } from "./send.js";
import { exactAt } from "./records.js";
import { HOME_ENTRY as NFT_HOME } from "./nft.js";

// ---------------------------------------------------------------- the routes
// Not under /assets/, which serves the page's own files.
export const ASSET_PATH = "/asset";
export const CREATE_PATH = "/asset/create";
export const MINT_PATH = "/asset/mint";
export const BURN_PATH = "/asset/burn";
export const SEND_PATH = "/asset/send";
const DRAFT = `${ID_API}/draft`;
const SUBMIT = `${ID_API}/submit`;
const HEAD = "?at=head";
// An asset's own page, and each action on it: /asset/0x… and /asset/0x…/send.
const ONE = /^\/asset\/(0x[0-9a-fA-F]{64})(?:\/(send|burn|mint))?$/;
export const ACTIONS = ["send", "burn", "mint"];
const PATH_OF = { send: SEND_PATH, burn: BURN_PATH, mint: MINT_PATH };
const SCREENS = [CREATE_PATH, MINT_PATH, BURN_PATH, SEND_PATH];
export function assetRoute(p) {
  if (p === ASSET_PATH || SCREENS.includes(p)) return { page: p };
  const m = ONE.exec(String(p || ""));
  return m ? { id: m[1].toLowerCase(), action: m[2] || null } : null;
}
export const isAssetPath = (p) => !!assetRoute(p);
// The Transactions page's entries, each opening its screen.
export const hasAssetScreen = (p) => SCREENS.includes(p);

// ---------------------------------------------------------------- what the chain says
const ZERO32 = "0x" + "0".repeat(64);
const lc = (a) => String(a == null ? "" : a).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const isId = (x) => /^0x[0-9a-f]{64}$/.test(lc(x));
const mono = (a) => h("span.mono", short(a));
// The most of any asset there can be (the rule set's maxAmount): 2.1e28
// base units, 21 billion at 18 decimals.
export const MAX_AMOUNT = 21n * 10n ** 27n;
export const MAX_SYMBOL = 11;
export const MAX_DECIMALS = 18;
export const SUPPLY = { FIXED: 1, CAPPED: 2 };
export const KIND = { CURRENCY: 1, CREATED: 2, BRIDGED: 3, SHARE: 4 };
const RECIPIENT_ADDRESS = 2;
const TEST_WORDS = "This asset was made while the network ran on $fake6529, so it can only be burned now.";

// Each operation's EIP-712 primary type and body fields, as chain-tx's
// schema table defines them (P61 "Created assets: rule version 12").
const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];
export const OPS = {
  ASSET_CREATE: { primary: "AssetCreate", body: [["symbol", "string"], ["decimals", "uint8"], ["cap", "uint128"], ["supplyMode", "uint8"], ["initialSupply", "uint128"], ["metadataCid", "bytes"]] },
  ASSET_MINT: { primary: "AssetMint", body: [["assetId", "bytes32"], ["amount", "uint128"], ["recipientKind", "uint8"], ["recipient", "bytes32"]] },
  ASSET_BURN: { primary: "AssetBurn", body: [["assetId", "bytes32"], ["amount", "uint128"]] },
  BALANCE_TRANSFER: { primary: "BalanceTransfer", body: TRANSFER_BODY },
};
export const VALID_MS = 3_600_000;

// ---------------------------------------------------------------- amounts
// An asset's amounts are whole base units; it shows `decimals` places. The
// page's amount words are the currency's (18 places), so an asset's base
// units are scaled to 18 places to be written or read.
const scaleOf = (d) => 10n ** BigInt(18 - d);
const group = (t) => t.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
// An asset amount for the page: two places (fewer for an asset with fewer),
// rounded down, so a balance never shows more than there is, and above 0
// but under a cent "under 0.01", never 0.00 for an amount held; `exact`,
// every place it has, at least two.
export function assetText(u, d, exact = false) {
  const v = BigInt(u) * scaleOf(d);
  if (!exact && d > 2 && v > 0n && v < 10n ** 16n) return "under 0.01";
  if (!exact) return amount(v, { dp: Math.min(d, 2) });
  const s = amount(v, { dp: d });
  return d > 2 ? s.replace(/(\.\d\d\d*?)0+$/, "$1") : s;
}
// What a holder types, to an asset's base units: as the currency's amount,
// with at most `d` places. Trailing zeros after the point count for
// nothing, so "1.50000000000000000000" is 1.5 whatever the places.
const placesWords = (d) => (d === 0 ? tr("Whole numbers only: this asset has no decimal places.") : tr`At most ${d} decimal places.`);
export function parseAt(text, d) {
  const raw = String(text == null ? "" : text).trim();
  const trimmed = /\.\d*$/.test(raw) ? raw.replace(/0+$/, "").replace(/\.$/, "") : raw;
  const r = parseAmount(trimmed);
  if (r.problem === "At most 18 decimal places.") return { problem: placesWords(d) };
  if (r.problem) return r;
  const s = scaleOf(d);
  if (r.units % s !== 0n) return { problem: placesWords(d) };
  return { units: r.units / s };
}
const isZero = (t) => /^0*(\.0*)?$/.test(String(t || "").trim()) && /\d/.test(String(t || ""));
const maxWords = (d) => group((MAX_AMOUNT / 10n ** BigInt(d)).toString());

// ---------------------------------------------------------------- the bodies
// Each body as the draft request sends it: 64-bit and larger numbers as
// decimal strings, addresses as their 32-byte words.
export const createBody = (o) => ({
  symbol: o.symbol, decimals: o.decimals, cap: String(o.cap), supplyMode: o.mode,
  initialSupply: String(o.initial), metadataCid: "0x",
});
export const mintBody = (assetId, units, to) => ({ assetId: lc(assetId), amount: String(units), recipientKind: RECIPIENT_ADDRESS, recipient: addressWord(lc(to)) });
export const burnBody = (assetId, units) => ({ assetId: lc(assetId), amount: String(units) });
export const sendBody = (assetId, units, to) => ({ assetId: lc(assetId), amount: String(units), recipientKind: RECIPIENT_ADDRESS, recipient: addressWord(lc(to)), memo: ZERO32 });

// ---------------------------------------------------------------- the input, checked
// A symbol: 1 to 11 capital letters and digits, never with "6529" in it
// (the network's own currency) and never "LP" (a pool's shares).
export function symbolWords(s) {
  if (!s) return tr("Enter a symbol.");
  if (s.length > MAX_SYMBOL) return tr("At most 11 letters and digits.");
  if (!/^[A-Z0-9]+$/.test(s)) return tr("Capital letters A to Z and digits only.");
  if (s.includes("6529")) return tr("A symbol can't contain 6529. It's kept for the network's own currency.");
  if (s === "LP") return tr("LP is kept for pool shares.");
  return null;
}

// The create form, checked field by field before any draft: the symbol,
// the decimal places (0 to 18), the supply (fixed: the whole cap now;
// capped: some now, the rest issued later) and the cap (above 0, at most
// the chain's most). Returns { ok, problems: { field: words }, ... body }.
export function checkCreate(f) {
  const p = {};
  const symbol = String(f.symbol || "").trim();
  const sw = symbolWords(symbol);
  if (sw) p.symbol = sw;
  const dt = String(f.decimals == null ? "" : f.decimals).trim();
  const d = /^\d{1,2}$/.test(dt) ? Number(dt) : NaN;
  if (!(d >= 0 && d <= MAX_DECIMALS)) p.decimals = "A whole number from 0 to 18.";
  const fixed = f.supply !== "capped";
  let cap = null, initial = null;
  if (!p.decimals) {
    const c = parseAt(f.cap, d);
    if (c.problem) p.cap = c.problem;
    else if (c.units > MAX_AMOUNT) p.cap = tr`At most ${maxWords(d)}.`;
    else cap = c.units;
    if (fixed) initial = cap;
    else {
      const t = String(f.initial || "").trim();
      if (!t || isZero(t)) initial = 0n;
      else {
        const i = parseAt(t, d);
        if (i.problem) p.initial = i.problem;
        else if (cap !== null && i.units > cap) p.initial = "No more than the cap.";
        else initial = i.units;
      }
    }
  }
  const ok = !Object.keys(p).length && cap !== null && initial !== null;
  const mode = fixed ? SUPPLY.FIXED : SUPPLY.CAPPED;
  return { ok, problems: p, symbol, decimals: d, cap, initial, mode, body: ok ? createBody({ symbol, decimals: d, cap, mode, initial }) : null };
}

// An address in a field: none, or the words for its problem.
export function addressWords(a) {
  if (!a) return tr("Enter an address.");
  // a 64-digit identity ID: assets sit at wallets alone
  if (/^0x[0-9a-fA-F]{64}$/.test(a)) return tr("Assets go to a wallet, never to an identity. Enter one of its wallets.");
  if (!isAddress(a)) return tr("An address is 0x and 40 letters or digits.");
  if (!checksumOk(a)) return tr("One letter's case is wrong. Check the address where you copied it.");
  if (/^0x0{40}$/.test(a)) return tr("That's the zero address. Nothing sent there can be spent.");
  return null;
}

// The asset `a` (as the asset read gives it) and how much of it is left
// to issue under its cap.
const room = (a) => { const c = big(a.cap), i = big(a.issued); return c !== null && i !== null && c > i ? c - i : 0n; };

// Why identity `mine` can't issue more of `a`, or null when it can.
export function mintWhy(a, mine) {
  if (!a) return tr("That asset isn't on the chain.");
  if (Number(a.kind) !== KIND.CREATED) return tr("Only an asset an identity created on the chain can be issued.");
  if (a.testAsset) return TEST_WORDS;
  if (!a.controller) return tr("This asset's supply was fixed when it was made. No more can be issued.");
  if (!mine) return tr("Issuing needs the identity that controls this asset, and this wallet isn't in an identity.");
  if (!same(mine, a.controller)) return tr("Only the identity that controls this asset can issue more, and this wallet is in another one.");
  if (room(a) === 0n) return tr("All of its cap is issued. No more can be.");
  return null;
}
// Why this wallet, holding `held` base units of `a`, can't burn it.
export function burnWhy(a, held) {
  if (!a) return tr("That asset isn't on the chain.");
  if (Number(a.kind) !== KIND.CREATED) return tr("Only an asset an identity created on the chain can be burned.");
  if (!(held > 0n)) return tr("This wallet holds none of it.");
  return null;
}
// Why this wallet, holding `held` base units of `a`, can't send it here.
export function sendWhy(a, held) {
  if (!a) return tr("That asset isn't on the chain.");
  if (Number(a.kind) === KIND.CURRENCY) return tr("The chain's currency is sent from Send.");
  if (![KIND.CREATED, KIND.SHARE].includes(Number(a.kind))) return tr("This asset can't be sent from here.");
  if (a.testAsset) return TEST_WORDS;
  if (!(held > 0n)) return tr("This wallet holds none of it.");
  return null;
}

// Issue more: the amount (at most what's left under the cap) and the
// wallet it goes to (this one when empty). `o`: { a, acct }.
export function checkMint(f, o) {
  const p = {}, a = o.a, d = Number(a.decimals), sym = a.symbol;
  const left = room(a);
  const v = parseAt(f.amount, d);
  if (v.problem) p.amount = v.problem;
  else if (v.units > left) p.amount = `Up to ${assetText(left, d)} ${sym}, what's left under its cap.`;
  const to = String(f.to || "").trim() || lc(o.acct);
  const why = addressWords(to);
  if (why) p.to = why;
  const ok = !Object.keys(p).length;
  return { ok, problems: p, units: ok ? v.units : null, to: lc(to), body: ok ? mintBody(a.assetId, v.units, to) : null };
}
// Burn: the amount, at most what this wallet holds. `o`: { a, held }.
export function checkBurn(f, o) {
  const p = {}, d = Number(o.a.decimals);
  const v = parseAt(f.amount, d);
  if (v.problem) p.amount = v.problem;
  else if (v.units > o.held) p.amount = `This wallet holds ${assetText(o.held, d)} ${o.a.symbol}.`;
  const ok = !Object.keys(p).length;
  return { ok, problems: p, units: ok ? v.units : null, body: ok ? burnBody(o.a.assetId, v.units) : null };
}
// Send: the amount, at most what this wallet holds, and another wallet.
// `o`: { a, held, acct }.
export function checkSend(f, o) {
  const p = {}, d = Number(o.a.decimals);
  const v = parseAt(f.amount, d);
  if (v.problem) p.amount = v.problem;
  else if (v.units > o.held) p.amount = `This wallet holds ${assetText(o.held, d)} ${o.a.symbol}.`;
  const to = String(f.to || "").trim();
  const why = addressWords(to);
  if (why) p.to = why;
  else if (same(to, o.acct)) p.to = "That's this wallet. Enter the wallet it goes to.";
  const ok = !Object.keys(p).length;
  return { ok, problems: p, units: ok ? v.units : null, to: lc(to), body: ok ? sendBody(o.a.assetId, v.units, to) : null };
}

// ---------------------------------------------------------------- refusals in words
// The chain's refusals of an asset transaction, in the words the page
// shows. Any other refusal with a code says only that the chain refused it
// (the code goes to the log, never the screen); an answer with no code,
// identity.js's words.
const WORDS = {
  ASSET_KIND: "Only an asset an identity created on the chain can be issued or burned.",
  SUPPLY_CAP: "That's more than its cap leaves. Issue less.",
  TEST_ASSET: TEST_WORDS,
  TEST_ASSET_TRANSFER: TEST_WORDS,
  SELF_TRANSFER: "That's the wallet sending it. Enter another.",
  NOT_AUTHORIZED_FOR_OBJECT: "Only the identity that controls this asset can issue more.",
  NOT_FOUND: "That asset isn't on the chain.",
  INSUFFICIENT_BALANCE: "This wallet doesn't hold that much.",
  BAD_TEXT: "A symbol is capital letters A to Z and digits only.",
};
export function assetRefusal(e, op) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(err ? String(err.message || "") : "");
  // a create's shortfall is the create fee: no asset is taken
  if (m && m[1] === "INSUFFICIENT_BALANCE" && op === "ASSET_CREATE") return tr("This wallet can't pay the fee to create an asset. Nothing was changed.");
  if (m && WORDS[m[1]]) return tr`${WORDS[m[1]]} Nothing was changed.`;
  if (m) {
    if (typeof console !== "undefined" && console.info) console.info("chain refusal:", m[1]);
    return tr("The chain refused it. Nothing was changed.");
  }
  if (e && e.status === 404) return tr("This validator doesn't run asset changes. Nothing was changed.");
  return refusalWords(e);
}

// ---------------------------------------------------------------- the draft, checked
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => list[i] && list[i].name === n && list[i].type === t);
const strayFields = (obj, want) => !!obj && typeof obj === "object" && Object.keys(obj).some((k) => !want.some(([n]) => n === k));
// A field's value in one form to compare: numbers as decimal strings, a
// string exactly as it is (a symbol's case is part of it), hex in lower
// case.
function canon(type, v) {
  if (v === null || v === undefined) return null;
  if (/^u?int\d+$/.test(type)) {
    const t = typeof v === "number" && Number.isSafeInteger(v) ? String(v) : typeof v === "string" ? v : null;
    if (t === null || !/^\d+$/.test(t)) return null;
    return BigInt(t).toString();
  }
  if (type === "string") return typeof v === "string" ? v : null;
  return typeof v === "string" ? lc(v) : null;
}
// The draft the node sent, checked against the body asked for, before any
// wallet sees it, as identity.js's checkIdentityDraft does, for a type of
// `ops` (an OPS table: each type's primary type and body fields; pools.js
// passes its own). `o`: { op, body, principal, signer, networkId, txId,
// maxFee, now, validMs, mainnet }. Returns the problems; empty means it
// is exactly that.
export function checkDraft(ops, typed, o) {
  const spec = ops[o.op];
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
  const extra = Object.keys(t).filter((k) => !["EIP712Domain", spec.primary, "TxHeader", bodyName].includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {}, hd = m.header || {}, b = m.body || {};
  if (strayFields(m, [["header"], ["body"]]) || strayFields(hd, TX_HEADER) || strayFields(b, spec.body)) p.push("it carries fields its types don't name");
  const want = o.body || {};
  for (const [n, ty] of spec.body) {
    const got = canon(ty, b[n]), asked = canon(ty, want[n]);
    if (got === null || got !== asked) { p.push(tr`its ${n} isn't the one you chose`); break; }
  }
  if (!same(hd.principal, o.principal || ZERO32)) p.push(o.principal ? "it is for another identity" : "it is for an identity, not this wallet");
  if (Number(hd.keyType) !== 1 || !isAddress(o.signer) || !same(hd.keyId, addressWord(o.signer))) p.push("its signer isn't the connected wallet");
  if (!same(hd.authRef, ZERO32)) p.push("it names a grant");
  if (Number(hd.feeMode) !== 3 || !same(hd.sponsorRef, ZERO32)) p.push("its fee is paid by someone else");
  if (big(hd.ethRefNumber) !== 0n || !same(hd.ethRefHash, ZERO32)) p.push("it reads Ethereum");
  if (big(hd.tipPerRU) !== 0n) p.push("it adds a tip");
  if (o.maxFee != null && (big(hd.maxFee) === null || big(hd.maxFee) !== big(o.maxFee))) p.push("its fee limit isn't the one shown");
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
export const checkAssetDraft = (typed, o) => checkDraft(OPS, typed, o);

// ---------------------------------------------------------------- the page's state
const flow = (S) => S.ast || (S.ast = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null });
export function resetAssetFlow(S) { const F = S.ast; if (F) Object.assign(F, { phase: "idle", msg: null, form: {}, pre: null, lines: null }); }
const isBusy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const mayChange = (S) => !(S.session && S.session.admin === false);
// This validator's own wallet (chainauth.js myWallet): its asset list on
// /asset, and the first-time recipient line, which the node knows for it
// alone.
const ownWallet = (S) => lc((S.chainMe && S.chainMe.wallet) || (S.awards && S.awards.account) || "");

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
const assetOf = (S, A, id) => asked(S, A, `a:${lc(id)}`, () => read(`${ID_API}/assets/${lc(id)}${HEAD}`).then(dataOf), 10000);
// A wallet's assets, each { assetId, amount, kind, symbol, decimals }: a
// page of the first thousand, for the pickers and /asset's list.
const heldOf = (S, A, w) => asked(S, A, `h:${lc(w)}`, () => read(`${ID_API}/assets/by-wallet/${lc(w)}${HEAD}&limit=1000`).then(dataOf), 10000);
// What wallet `w` holds of asset `id` alone, in base units as text: the
// wallet's page of one that starts just below the ID, so a wallet that
// holds thousands of assets still reads it.
const below = (id) => "0x" + (BigInt(id) - 1n).toString(16).padStart(64, "0");
const oneHeldOf = (S, A, w, id) => asked(S, A, `o:${lc(w)}:${lc(id)}`, () => read(`${ID_API}/assets/by-wallet/${lc(w)}${HEAD}&after=${below(id)}&limit=1`).then((r) => {
  const d = dataOf(r);
  if (!Array.isArray(d)) return d;
  const row = d.find((x) => x && same(x.assetId, id));
  return row && digits(String(row.amount)) ? String(row.amount) : "0";
}), 10000);
const identityIdOf = (S, A, a) => asked(S, A, `i:${lc(a)}`, () => read(`${ID_API}/identities/by-wallet/${lc(a)}${HEAD}`).then((r) => { const d = dataOf(r); return d && typeof d === "object" ? lc(d.principalId) : d; }), 60000);
// An identity's handle, from the node's identity route; null without one.
const handleOf = (S, A, id) => asked(S, A, `n:${lc(id)}`, () => read(`${ID_API}/identities/${lc(id)}${HEAD}`).then((r) => { const d = dataOf(r); return d && typeof d === "object" ? displayHandle(d.handle) || null : d; }), 60000);
const balanceOf = (S, A, a) => asked(S, A, `b:${lc(a)}`, () => read(`/api/v1/chain/account/${lc(a)}`).then((r) => (r.status === 404 ? "0" : r.status === 200 && r.body ? r.body.available || "?" : "?")), 15000);
// What the node says of an address (GET /api/v1/address/{a}): whether it
// has signed on the chain, and when this validator's wallet last sent it
// the chain's currency.
const addressOf = (S, A, a) => asked(S, A, `s:${lc(a)}`, () => read(`/api/v1/address/${lc(a)}`).then((r) => (r.status === 200 && r.body && typeof r.body === "object" ? r.body : "?")), 60000);
export const assetsOpen = (ops) => !!(ops && Array.isArray(ops.ops) && ops.ops.some((o) => o && o.name === "ASSET_CREATE"));
// What `w` holds of asset `id`, from its list, in base units; null while unread.
function heldIn(list, id) {
  if (!Array.isArray(list)) return null;
  const row = list.find((r) => r && same(r.assetId, id));
  return row && digits(String(row.amount)) ? BigInt(row.amount) : 0n;
}
// An identity in words: "identity @handle 0x1d1d…1d1d", the handle where it
// has one.
function identityWords(S, A, id) {
  const n = handleOf(S, A, id);
  return [tr("identity "), typeof n === "string" && n !== "?" ? `@${n} ` : "", mono(id)];
}

// ---------------------------------------------------------------- the screens
// Each screen's headline and the line under it.
export const KINDS = {
  [CREATE_PATH]: { title: () => tr("Create an asset."), lede: () => tr("A new asset on the 6529 chain, made by your identity. You choose its symbol, its decimal places and how much there can be. None of these can be changed later.") },
  [MINT_PATH]: { title: () => tr("Issue more."), lede: ({ a }) => tr`The identity that controls an asset can issue more of it, up to its cap, to any wallet.${a ? ` ${a.symbol}'s cap is ${assetText(a.cap, Number(a.decimals))} ${a.symbol}.` : ""}` },
  [BURN_PATH]: { title: () => tr("Burn an asset."), lede: () => tr("Burning destroys part of what this wallet holds. Nobody can get it back, you included.") },
  [SEND_PATH]: { title: () => tr("Send an asset."), lede: ({ S, noCur }) => tr`Sends an asset this wallet holds to another wallet. It lands at once and can't be undone.${noCur ? tr` The fee is paid in ${curOf(S)} from this wallet, never in the asset.` : ""}` },
};

export function assetPage(S, A) {
  const r = assetRoute(S.path) || { page: ASSET_PATH };
  // each screen starts from its own empty form; the wallet stays connected
  const F = flow(S);
  if (F.at !== S.path && !isBusy(F)) Object.assign(F, { at: S.path, form: {}, pre: null, msg: null, draft: null, lines: null });
  const main = (kids) => ({ top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "transactions", title: tr("Assets") });
  const ops = opsOf(S, A);
  if (ops === null || ops === "?" || (ops && !assetsOpen(ops))) {
    return main(layout(".idflow", [h("h1.h1", tr("Assets.")), h("p.lede", ops === "?" ? tr("This validator didn't answer. Try again in a minute.") : tr("The chain doesn't run created assets yet, so nothing can be signed here."))], [h("div.btns", btn(tr("Back to Transactions"), { href: "/transactions", cls: "btn-ghost" }))], []));
  }
  if (r.page === ASSET_PATH) return main(findView(S, A));
  if (r.page) return main(flowView(S, A, r.page, null));
  const a = assetOf(S, A, r.id);
  if (!r.action) return main(assetView(S, A, r.id, a));
  return main(flowView(S, A, PATH_OF[r.action], { id: r.id, a }));
}

// An asset as a picker or a list names it: a community asset by its
// symbol and that word, a pool's shares as such.
const nameOf = (r) => (Number(r.kind) === KIND.CREATED ? `${r.symbol}, community asset` : Number(r.kind) === KIND.SHARE ? "Pool shares" : r.symbol || short(lc(r.assetId)));

// /asset: this validator's wallet's assets, each a link to its page; open
// any other by its ID, or create one.
function findView(S, A) {
  const F = flow(S), f = F.form;
  const id = lc(String(f.find || "").trim());
  const ok = isId(id);
  const w = ownWallet(S);
  const list = isAddress(w) ? heldOf(S, A, w) : null;
  const mine = Array.isArray(list) ? list.filter((r) => r && [KIND.CREATED, KIND.SHARE].includes(Number(r.kind))) : [];
  const held = !isAddress(w) ? null : list === undefined ? h("p.cap", tr("Reading what this validator's wallet holds…"))
    : !Array.isArray(list) ? h("p.cap", tr("This validator didn't answer. Try again in a minute."))
    : mine.length ? h("ul.list.tight", mine.map((r) => h("li", h("a", { href: `${ASSET_PATH}/${lc(r.assetId)}`, "data-nav": "" }, nameOf(r)), ` · ${assetText(r.amount, Number(r.decimals))} · `, mono(lc(r.assetId)))))
    : h("p.cap", tr("This validator's wallet holds no community asset."));
  return layout(".idflow", [h("h1.h1", tr("Assets.")), h("p.lede", tr("Assets an identity created on the 6529 chain. Anyone with an identity can create one with any symbol, so check an asset's ID before you trust it."))],
    [held ? h("div.card", h("span.label", tr`What ${short(w)} holds`), held) : null,
      h("div.card.sendcard", h("label.fld", h("span.fl", h("span.flname", tr("Asset ID"))),
        h("span.inp.addr", h("input.v.mono", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "0x…", value: f.find || "", "aria-label": tr("Asset ID"), oninput: (ev) => { f.find = ev.target.value.replace(/\s+/g, ""); A.rerender(); } })),
        f.find && !ok ? h("div.fnote.bad", icon("alert", "g"), h("span", tr("An asset ID is 0x and 64 letters or digits."))) : null)),
      h("div.btns.mt16", btn(tr("Open"), { href: ok ? `${ASSET_PATH}/${id}` : null, disabled: !ok }), btn(tr("Create an asset"), { href: CREATE_PATH, cls: "btn-ghost" }), btn(tr("Send an asset"), { href: SEND_PATH, cls: "btn-ghost" }))], []);
}

// An asset's own page: that it is a community asset, its supply and the
// rule for more, who controls and made it, and the screens open on it.
function assetView(S, A, id, a) {
  if (a === undefined) return layout(".idflow", [h("h1.h1", tr("Asset.")), h("p.lede", tr("Reading it from the chain…"))], [], []);
  if (a === null || a === "?") return layout(".idflow", [h("h1.h1", tr("Asset.")), h("p.lede", a === null ? tr("No asset with this ID is on the chain.") : tr("This validator didn't answer. Try again in a minute."))], [h("div.btns", btn(tr("Back to Assets"), { href: ASSET_PATH, cls: "btn-ghost" }))], []);
  const d = Number(a.decimals), sym = a.symbol;
  const created = Number(a.kind) === KIND.CREATED, share = Number(a.kind) === KIND.SHARE;
  const title = created ? `${sym}, a community asset.` : share ? tr("Shares of a pool.") : `${sym}.`;
  const lede = [
    created ? tr("Anyone with an identity can create an asset with any symbol. Check its ID before you trust it. ") : "",
    tr`${assetText(a.supply, d)} ${sym} exist.`,
    !created ? "" : a.controller ? tr` The identity that controls it can issue up to ${assetText(a.cap, d)} ${sym} in total. ${assetText(room(a), d)} ${sym} is left to issue.` : tr(" Its supply was fixed when it was made. No more can be issued."),
  ].join("");
  const rows = [
    h("dt", tr("Issued")), h("dd", `${assetText(a.issued, d)} ${sym}`),
    h("dt", tr("Burned")), h("dd", `${assetText(a.burned, d)} ${sym}`),
    h("dt", tr("Decimal places")), h("dd", String(d)),
    // a created asset's controller is an identity; a pool's share, kind 4,
    // which no rule version opens yet, names its pool there
    a.controller && created ? [h("dt", tr("Controlled by")), h("dd", identityWords(S, A, a.controller))] : null,
    a.controller && share ? [h("dt", tr("Shares of")), h("dd", [tr("the pool "), mono(a.controller)])] : null,
    a.creator ? [h("dt", tr("Created by")), h("dd", identityWords(S, A, a.creator))] : null,
    a.createdMs ? [h("dt", tr("Created")), h("dd", whenHere(Math.floor(Number(a.createdMs) / 1000)))] : null,
  ];
  const can = { send: !sendWhy(a, 1n), burn: !burnWhy(a, 1n), mint: !!a.controller && !a.testAsset && room(a) > 0n && created };
  const names = { send: "Send", burn: "Burn", mint: "Issue more" };
  const buttons = ACTIONS.filter((k) => can[k]).map((k, i) => btn(names[k], { href: `${ASSET_PATH}/${id}/${k}`, cls: i ? "btn-ghost" : "btn-primary" }));
  return layout(".idflow", [h("h1.h1", title), h("p.lede", lede)],
    [a.testAsset ? h("div.card.idwarn", h("p.small", icon("alert", "g"), " ", TEST_WORDS)) : null,
      h("div.card", h("dl.kv", rows)),
      buttons.length ? h("div.btns.mt16", buttons) : null,
      h("p.cap.mt12", "ID ", h("span.mono", id))], []);
}

// A screen: its headline, its form, the fee, the wallet and what to check
// in it, then Sign.
function flowView(S, A, key, on) {
  const K = KINDS[key];
  const F = flow(S);
  const noCur = key === SEND_PATH && !!F.account && balanceOf(S, A, F.account) === "0";
  const ctx = { S, a: on && on.a && typeof on.a === "object" ? on.a : null, noCur };
  const head = [h("h1.h1", K.title(ctx)), h("p.lede", K.lede(ctx))];
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (!mayChange(S)) return lay([h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  if (on && on.a === undefined) return lay([h("p.cap", tr("Reading the asset from the chain…"))], []);
  if (on && (on.a === null || on.a === "?")) return lay([h("div.card.bad-card", h("p.statehead.bad", icon("alert", "g"), h("span", on.a === null ? tr("No asset with this ID is on the chain.") : tr("This validator didn't answer. Try again in a minute.")))), h("div.btns.mt16", btn(tr("Back to Assets"), { href: ASSET_PATH, cls: "btn-ghost" }))], []);
  if (appTalks(S)) return lay(appWindow(S, A, S.path), []);
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A), otherWays(S, A));
  const form = key === CREATE_PATH ? createForm(S, A) : key === MINT_PATH ? mintForm(S, A, on) : key === BURN_PATH ? holderForm(S, A, on, "burn") : holderForm(S, A, on, "send");
  const busy = isBusy(F);
  if (!busy) preDraft(S, A, form.ok ? draftReq(form.spec(), F.account) : null);
  const fee = form.ok ? feeLine(S, A, form) : null;
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg))) : null;
  const what = form.ok && form.what ? h("p.idfee.idwhat", { "data-what": "" }, form.what) : null;
  // while signing, the lines of what is being signed, never a form changed since
  const lines = busy && F.lines ? F.lines : form.ok ? form.check() : null;
  const check = lines && !(fee && fee.short && !busy) ? checkCard(S, lines) : null;
  const body = [form.fields, form.warnings && form.warnings.length ? h("div.card.idwarn", form.warnings.map((w) => h("p.small", icon("alert", "g"), " ", w))) : null, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, form), check), actionRow(S, A, form, fee, on)];
  return lay(body, [h("div.wide-only.idcards", walletCard(S, form), check)]);
}

// ---------------------------------------------------------------- the forms
const field = (label, extra, input, ...notes) => h("label.fld", h("span.fl", h("span.flname", label), extra || null), input, notes.filter(Boolean));
const noteOf = (kind, words) => (words ? h("div", { class: `fnote ${kind}` }, icon(kind === "bad" ? "alert" : "info", "g"), h("span", words)) : null);
const closed = (fields) => ({ ok: false, fields, spec: () => null, check: () => [] });
function textIn(S, A, f, key, o = {}) {
  const busy = isBusy(flow(S));
  const set = (v) => (o.addr ? v.replace(/\s+/g, "") : o.upper ? v.toUpperCase() : v);
  return h("span", { class: `inp${o.addr ? " addr" : ""}${busy ? " locked" : ""}` }, h(o.addr ? "input.v.mono" : "input.v", { type: "text", inputmode: o.numeric ? "decimal" : "text", autocomplete: "off", autocapitalize: o.upper ? "characters" : "off", spellcheck: "false", placeholder: o.placeholder || "", value: f[key] == null ? "" : f[key], disabled: busy, "aria-label": o.label || key, oninput: (ev) => { f[key] = set(ev.target.value); A.rerender(); } }));
}
// An address field's notes from what the node says of it: that it has
// never signed, so what lands there is final and never held; and, for
// this validator's own wallet, that it has never sent there.
function recipientNotes(S, A, a, verb = "send") {
  if (!isAddress(a) || !checksumOk(a)) return [];
  const v = addressOf(S, A, a);
  if (!v || typeof v !== "object") return [];
  const out = [];
  if (v.signed === false) {
    out.push(verb === "issue" ? tr`${short(a)} hasn't signed anything on the 6529 chain. What you issue lands there at once. Nothing waits for them to accept it. If this is a contract wallet or a mistyped address, nobody may be able to move it.`
      : tr`${short(a)} hasn't signed anything on the 6529 chain. What you send lands there at once and is never held for a claim. If this is a contract wallet or a mistyped address, nobody may be able to move it.`);
  }
  if (verb === "send" && same(lc(flow(S).account), ownWallet(S)) && v.last_sent == null) out.push(tr`This wallet hasn't sent ${curOf(S)} to this address before. Check it.`);
  return out;
}

function createForm(S, A) {
  const F = flow(S), f = F.form;
  const acct = lc(F.account), cur = curOf(S);
  const ops = opsOf(S, A) || {};
  const mine = identityIdOf(S, A, acct);
  if (f.decimals == null) Object.assign(f, { decimals: "18", supply: "fixed" });
  if (mine === undefined) return closed(h("div.card.sendcard", noteOf("dim", tr("Reading this wallet's identity…"))));
  if (mine === "?") return closed(h("div.card.sendcard", noteOf("bad", tr("This validator didn't answer. Try again in a minute."))));
  if (!isId(mine)) return closed(h("div.card.sendcard", noteOf("bad", tr("Creating an asset needs an identity, and this wallet isn't in one. Create an identity first, or connect a wallet that's in one.")), h("div.btns.mt12", btn(tr("Create an identity"), { href: "/identity/create", cls: "btn-ghost" }))));
  const c = checkCreate(f);
  const P = c.problems;
  const d = c.decimals, sym = c.symbol || "the asset";
  const unit = Number.isInteger(d) && c.symbol && !P.symbol ? c.symbol : "";
  const busy = isBusy(F);
  const choice = h("div.choice", ["fixed", "capped"].map((v) => h("label.radio", h("input", { type: "radio", name: "supply", checked: f.supply === v, disabled: busy, onchange: () => { f.supply = v; A.rerender(); } }), v === "fixed" ? tr("Fixed: all of it now, never more") : tr("Capped: some now, more later up to the cap"))));
  const createFee = digits(String(ops.assetCreateFee)) ? BigInt(ops.assetCreateFee) : null;
  const fields = h("div.card.sendcard",
    field(tr("Symbol"), h("span", tr("Up to 11 capital letters and digits")), textIn(S, A, f, "symbol", { upper: true, placeholder: "MEME", label: tr("Symbol") }), noteOf("bad", f.symbol ? P.symbol : null)),
    field(tr("Decimal places"), h("span", tr("0 to 18")), textIn(S, A, f, "decimals", { numeric: true, label: tr("Decimal places") }), noteOf("bad", P.decimals), noteOf("dim", tr("How finely it can be split. 18, like the chain's currency, or 0 for whole units only."))),
    field(tr("Supply"), null, choice),
    field(f.supply === "capped" ? tr("Cap") : tr("Amount"), h("span", unit), textIn(S, A, f, "cap", { numeric: true, placeholder: "1,000,000", label: f.supply === "capped" ? tr("Cap") : tr("Amount") }), noteOf("bad", f.cap ? P.cap : null), noteOf("dim", f.supply === "capped" ? tr("The most there can ever be.") : tr("All of it comes to this wallet now."))),
    f.supply === "capped" ? field(tr("Issue now"), h("span", `${unit} Optional`.trim()), textIn(S, A, f, "initial", { numeric: true, placeholder: "0", label: tr("Issue now") }), noteOf("bad", f.initial ? P.initial : null), noteOf("dim", tr("What comes to this wallet now. Your identity can issue the rest later, to any wallet."))) : null,
    createFee === null ? noteOf("bad", tr("This validator doesn't say what creating costs yet. Update it, then try again.")) : null);
  const warnings = [];
  // spec 1.18: at every creation before the switch, that it will only burn after it
  if (S.chain && S.chain.currency && S.chain.currency.test) warnings.push(`When the network moves from ${cur} to $6529, assets made before then can only be burned. Nobody can send them or issue more.`);
  if (c.ok) warnings.push(tr("Two assets can have the same symbol, so each has its own ID. You'll find it on the asset's page once it's created."));
  const capText = c.ok ? assetText(c.cap, d, true) : "";
  return {
    ok: c.ok && createFee !== null, fields, warnings, extra: createFee || 0n,
    what: c.ok ? (c.mode === SUPPLY.FIXED
      ? tr`${sym} is created with ${capText} ${sym}, all of it in this wallet. No more can ever be issued.`
      : [tr`${sym} is created with a cap of ${capText} ${sym}. `, c.initial > 0n ? tr`${assetText(c.initial, d, true)} ${sym} comes to this wallet now. ` : "", tr("Your identity can issue the rest later.")]) : null,
    spec: () => ({ op: "ASSET_CREATE", principal: mine, signer: acct, body: c.body }),
    check: () => [["symbol", c.symbol, "the asset's symbol"], ["decimals", String(d), "its decimal places"],
      ["cap", c.cap.toString(), `${capText} ${sym}, written with ${d} decimal places`],
      ["supplyMode", String(c.mode), c.mode === SUPPLY.FIXED ? "a fixed supply: no more can ever be issued" : "a capped supply: more can be issued up to the cap"],
      ["initialSupply", c.initial.toString(), "what comes to this wallet now"]],
    feeWords: createFee !== null && createFee > 0n ? `Creating an asset also costs ${amount(createFee.toString())} ${cur}, taken from this wallet and shared among the validators, as fees are.` : null,
    extraWords: "to create an asset",
  };
}

// Issue more of asset `on.a`, or of the one whose ID is typed here.
function mintForm(S, A, on) {
  const F = flow(S), f = F.form;
  const acct = lc(F.account);
  const mine = identityIdOf(S, A, acct);
  let a = on ? on.a : undefined;
  let pick = null;
  if (!on) {
    const id = lc(String(f.id || "").trim());
    a = isId(id) ? assetOf(S, A, id) : undefined;
    pick = field(tr("Asset ID"), null, textIn(S, A, f, "id", { addr: true, placeholder: "0x…", label: tr("Asset ID") }), noteOf("bad", f.id && !isId(id) ? tr("An asset ID is 0x and 64 letters or digits.") : null), isId(id) && a === undefined ? noteOf("dim", tr("Reading the asset…")) : null);
    if (!a || a === "?") return closed(h("div.card.sendcard", pick, a === null ? noteOf("bad", tr("No asset with this ID is on the chain.")) : a === "?" ? noteOf("bad", tr("This validator didn't answer. Try again in a minute.")) : null));
  }
  if (mine === undefined) return closed(h("div.card.sendcard", pick, noteOf("dim", tr("Reading this wallet's identity…"))));
  if (mine === "?") return closed(h("div.card.sendcard", pick, noteOf("bad", tr("This validator didn't answer. Try again in a minute."))));
  const why = mintWhy(a, isId(mine) ? mine : null);
  if (why) return closed(h("div.card.sendcard", pick, facts(a), noteOf("bad", why)));
  const d = Number(a.decimals), sym = a.symbol;
  const c = checkMint(f, { a, acct });
  const P = c.problems;
  const fields = h("div.card.sendcard", pick, facts(a),
    field(tr("Amount"), h("span", sym), textIn(S, A, f, "amount", { numeric: true, placeholder: assetText(room(a), d), label: tr("Amount") }), noteOf("bad", f.amount ? P.amount : null), noteOf("dim", tr`Up to ${assetText(room(a), d)} ${sym}, what's left under its cap.`)),
    field("To", h("span", tr("Optional")), textIn(S, A, f, "to", { addr: true, placeholder: tr`This wallet (${short(acct)})`, label: "To" }), noteOf("bad", f.to ? P.to : null), ...(P.to ? [] : recipientNotes(S, A, String(f.to || "").trim(), "issue").map((w) => noteOf("dim", w)))));
  const toWords = same(c.to, acct) ? "this wallet" : short(c.to);
  return {
    ok: c.ok, fields, warnings: [], extra: 0n,
    what: c.ok ? `${assetText(c.units, d, true)} ${sym} is issued to ${toWords}. ${assetText(room(a) - c.units, d)} ${sym} is left to issue after this.` : null,
    spec: () => ({ op: "ASSET_MINT", principal: mine, signer: acct, body: c.body }),
    check: () => [["assetId", lc(a.assetId).slice(-4), `the asset ${sym}`, true], ["amount", c.units.toString(), `${assetText(c.units, d, true)} ${sym}, written with ${d} decimal places`],
      ["recipientKind", "2", "a wallet"], ["recipient", c.to.slice(-4), `the wallet ${short(c.to)}`, true]],
  };
}

// Burn or send what this wallet holds of asset `on.a`, or of the one it
// picks from what it holds.
function holderForm(S, A, on, verb) {
  const F = flow(S), f = F.form;
  const acct = lc(F.account), cur = curOf(S);
  const whyOf = verb === "burn" ? burnWhy : sendWhy;
  let a = on ? on.a : null, pick = null, held;
  if (on) {
    // this asset alone, however many others the wallet holds
    const one = oneHeldOf(S, A, acct, a.assetId);
    if (one === undefined) return closed(h("div.card.sendcard", noteOf("dim", tr("Reading what this wallet holds…"))));
    if (!digits(String(one))) return closed(h("div.card.sendcard", noteOf("bad", tr("This validator didn't answer. Try again in a minute."))));
    held = BigInt(one);
  } else {
    const list = heldOf(S, A, acct);
    if (list === undefined) return closed(h("div.card.sendcard", noteOf("dim", tr("Reading what this wallet holds…"))));
    if (list === "?" || list === null) return closed(h("div.card.sendcard", noteOf("bad", tr("This validator didn't answer. Try again in a minute."))));
    // only what this screen can act on: created assets to burn; created
    // assets and pool shares to send
    const rows = list.filter((r) => r && !whyOf({ ...r, testAsset: false }, digits(String(r.amount)) ? BigInt(r.amount) : 0n));
    if (!rows.length) return closed(h("div.card.sendcard", noteOf("dim", verb === "burn" ? tr("This wallet holds no asset it can burn.") : tr`This wallet holds no asset to send here. To send ${cur}, use Send.`)));
    if (!rows.some((r) => same(r.assetId, f.asset))) f.asset = lc(rows[0].assetId);
    const got = assetOf(S, A, f.asset);
    pick = field(tr("Asset"), null, h("select.v", { "aria-label": tr("Asset"), disabled: isBusy(F), onchange: (ev) => { f.asset = ev.target.value; f.amount = ""; A.rerender(); } },
      rows.map((r) => h("option", { value: lc(r.assetId), selected: same(r.assetId, f.asset) }, `${nameOf(r)} · ${assetText(r.amount, Number(r.decimals))} · ${short(lc(r.assetId))}`))));
    if (got === undefined) return closed(h("div.card.sendcard", pick, noteOf("dim", tr("Reading the asset…"))));
    if (!got || got === "?") return closed(h("div.card.sendcard", pick, noteOf("bad", got === null ? tr("No asset with this ID is on the chain.") : tr("This validator didn't answer. Try again in a minute."))));
    a = got;
    held = heldIn(list, a.assetId);
  }
  const why = whyOf(a, held);
  if (why) return closed(h("div.card.sendcard", pick, facts(a), noteOf("bad", why)));
  const d = Number(a.decimals), sym = a.symbol;
  const c = verb === "burn" ? checkBurn(f, { a, held }) : checkSend(f, { a, held, acct });
  const P = c.problems;
  const fields = h("div.card.sendcard", pick, facts(a, held),
    field(tr("Amount"), h("span", sym), textIn(S, A, f, "amount", { numeric: true, placeholder: assetText(held, d), label: tr("Amount") }), noteOf("bad", f.amount ? P.amount : null)),
    verb === "send" ? field("To", null, textIn(S, A, f, "to", { addr: true, placeholder: "0x…", label: "To" }), noteOf("bad", f.to ? P.to : null), ...(P.to ? [] : recipientNotes(S, A, String(f.to || "").trim()).map((w) => noteOf("dim", w)))) : null);
  const left = c.ok ? tr`This wallet keeps ${assetText(held - c.units, d)} ${sym}.` : "";
  const amt = c.ok ? `${assetText(c.units, d, true)} ${sym}` : "";
  return {
    ok: c.ok, fields, extra: 0n,
    warnings: c.ok ? [verb === "burn" ? tr("Nobody can get it back, you included.") : tr("Check the address. A transfer can't be undone.")] : [],
    what: c.ok ? (verb === "burn" ? tr`${amt} is destroyed for good. ${left}` : tr`${amt} goes to ${short(c.to)} at once. ${left}`) : null,
    spec: () => ({ op: verb === "burn" ? "ASSET_BURN" : "BALANCE_TRANSFER", principal: null, signer: acct, body: c.body }),
    check: () => [["assetId", lc(a.assetId).slice(-4), `the asset ${sym}`, true], ["amount", c.units.toString(), `${amt}, written with ${d} decimal places`],
      ...(verb === "send" ? [["recipientKind", "2", "a wallet"], ["recipient", c.to.slice(-4), `the wallet ${short(c.to)}`, true]] : [])],
  };
}
// The asset's facts above a form: its name and ID, linked to its page.
const facts = (a, held) => h("dl.kv", h("dt", tr("Asset")), h("dd", [nameOf(a), " ", h("a", { href: `${ASSET_PATH}/${lc(a.assetId)}`, "data-nav": "" }, mono(a.assetId))]),
  held != null ? [h("dt", tr("This wallet holds")), h("dd", `${assetText(held, Number(a.decimals))} ${a.symbol}`)] : [h("dt", tr("Issued")), h("dd", `${assetText(a.issued, Number(a.decimals))} of ${assetText(a.cap, Number(a.decimals))} ${a.symbol}`)]);

// ---------------------------------------------------------------- the draft and the fee
const draftReq = (spec, account) => (spec && spec.body ? { opType: spec.op, principal: spec.principal || null, signer: spec.signer || lc(account), body: spec.body } : null);
function preDraft(S, A, req) {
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
    }, (e) => { if (F.pre && F.pre.key === key) { F.pre = { key, state: "fail", why: assetRefusal(e, req.opType) }; A.rerender(); } });
  }, S.astPreMs != null ? S.astPreMs : 600);
}
// The fee line: about the figure at today's fees, at most the limit the
// wallet signs, and who pays it, as the draft names its payer (rule
// version 7's one payer: what's left in the identity, or one wallet; the
// signing wallet when a node doesn't say). The payer must hold the fee's
// reservation, and the signing wallet a create fee besides. Sign stays off
// while either holds less, and while their balances are still being read.
function feeLine(S, A, form) {
  const F = flow(S), cur = curOf(S);
  const pre = F.pre;
  if (!pre || pre.state === "wait") return { node: h("p.idfee", tr("Fee: working it out…")), short: true };
  if (pre.state === "fail") return { node: h("div.fnote.bad", icon("alert", "g"), h("span", pre.why || tr("This validator couldn't work out the fee. Nothing was signed."))), short: true };
  const about = pre.worst || pre.maxFee;
  const fp = pre.feePayer || { kind: "wallet", account: lc(F.account) };
  const bal = balanceOf(S, A, fp.account);
  const reserve = reserveOf(pre.maxFee, pre.worst) || BigInt(pre.maxFee);
  const signerPays = fp.kind === "wallet" && same(fp.account, F.account);
  const extra = form.extra || 0n;
  const need = reserve + (signerPays ? extra : 0n);
  // a create fee from the signing wallet while the identity pays the fee
  const sbal = !signerPays && extra > 0n ? balanceOf(S, A, F.account) : null;
  const who = fp.kind === "identity" ? "Paid from what's left in your identity" : `Paid by wallet ${short(fp.account)}`;
  const line = h("p.idfee", `Fee: about ${feeAmount(about)} ${cur}, at most ${feeAmount(pre.maxFee, true)}. ${who}${digits(bal) ? ` (${amount(bal)} ${cur})` : ""}.`);
  const words = form.feeWords ? h("p.idfee", form.feeWords) : null;
  if (bal === undefined || sbal === undefined) return { node: h("div.idfeewrap", line, words, h("p.cap", tr("Reading its balance…"))), short: true };
  if (!digits(bal) || (sbal !== null && !digits(sbal))) return { node: h("div.idfeewrap", line, words, h("div.fnote.bad", icon("alert", "g"), h("span", tr("This validator didn't say what the payer holds. Try again in a minute.")))), short: true };
  const bad = (t) => ({ node: h("div.idfeewrap", line, words, h("div.fnote.bad", icon("alert", "g"), h("span", t))), short: true });
  if (BigInt(bal) < need) {
    return bad(fp.kind === "identity" ? `Your identity has ${amount(bal)} ${cur} left, less than this needs.`
      : `${short(fp.account)} holds ${amount(bal)} ${cur}, less than this needs. Send it a little ${cur} from another wallet.`);
  }
  if (sbal !== null && BigInt(sbal) < extra) return bad(`This wallet holds ${amount(sbal)} ${cur}, less than the ${amount(extra.toString())} ${cur} ${form.extraWords || "this takes"}. Send it a little ${cur} from another wallet.`);
  return { node: h("div.idfeewrap", line, words), short: false };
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
function chooseWallet(S, A) {
  const F = flow(S), wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
    h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()), h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
  F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  h("div.btns.mt20", btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" }))];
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
  const back = on ? `${ASSET_PATH}/${on.id}` : "/transactions";
  if (isBusy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words), h("p.small.dim.m0", F.phase === "signing" ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until you sign."))),
      F.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; Object.assign(F, { phase: "idle", draft: null, lines: null }); A.rerender(); } }) : null);
  }
  const ok = form.ok && !!fee && !fee.short && !!(F.pre && F.pre.state === "ok");
  return h("div.signrow", h("div.btns", btn(tr`Sign with ${name}`, { on: () => start(S, A, form), disabled: !ok }), btn(tr("Cancel"), { href: back, cls: "btn-quiet" })), ok ? h("p.cap", tr("Nothing changes until you sign.")) : null);
}
async function start(S, A, form) {
  const F = flow(S);
  const spec = form.spec();
  if (!spec || !form.ok) return;
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const shown = F.pre && F.pre.state === "ok" ? big(F.pre.maxFee) : null;
  if (shown === null) return;
  const ask = draftReq(spec, F.account);
  // the lines the wallet's table shows while signing: this change's
  Object.assign(F, { phase: "drafting", msg: null, draft: null, lines: form.check() });
  A.rerender();
  let d;
  try {
    const r = await postJson(DRAFT, ask);
    d = r && r.data;
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", lines: null, msg: assetRefusal(e, spec.op) });
    return A.rerender();
  }
  if (F.req !== req) return;
  const stop = (why) => { Object.assign(F, { phase: "idle", draft: null, lines: null, msg: tr`This validator prepared a different change from the one you asked for, so it never reached ${name}: ${why}. Nothing was changed.` }); A.rerender(); };
  if (!d || !d.typedData) return stop("it isn't a draft");
  // a draft that doesn't say its fee is never signed: the wallet's limit
  // must be the one on screen, or below it
  if (!d.fee || !digits(String(d.fee.maxFee))) return stop("it doesn't say what its fee can be");
  const dm = BigInt(String(d.fee.maxFee));
  if (dm > shown) {
    F.pre = { key: JSON.stringify(ask), state: "ok", maxFee: dm.toString(), worst: d.fee.worst != null ? String(d.fee.worst) : null, feePayer: payerFrom(d) };
    Object.assign(F, { phase: "idle", draft: null, lines: null, msg: tr`Fees went up while you filled this in. The fee can now be as much as ${feeAmount(dm.toString(), true)} ${curOf(S)}. Check it, then sign again.` });
    return A.rerender();
  }
  const problems = checkAssetDraft(d.typedData, { op: spec.op, body: spec.body, principal: spec.principal, signer: lc(F.account), networkId: S.chain && S.chain.network_id, txId: d.txId, maxFee: dm.toString(), now: nodeNow(S), mainnet: !!(S.session && S.session.network === "mainnet") });
  if (problems.length) return stop(problems[0]);
  F.draft = d;
  F.phase = "signing";
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await F.wallet.provider.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(d.typedData)] }));
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", draft: null, lines: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was changed.` : tr`${name} didn't sign. Nothing was changed.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", draft: null, lines: null, msg: tr`${name} gave a signature the chain can't use. Nothing was changed.` }); return A.rerender(); }
  F.phase = "sending";
  A.rerender();
  // what this wallet holds and the asset change: read them again after
  const fresh = () => { for (const k of Object.keys(F.ask)) if (/^[aho]:/.test(k)) delete F.ask[k]; };
  try {
    const r = await postJson(SUBMIT, { unsigned: d.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    const id = lc((r && r.data && r.data.txId) || d.txId);
    fresh();
    Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null, lines: null });
    A.go(`/chain/tx/${id}`);
  } catch (e) {
    if (F.req !== req) return;
    if (lostAnswer(e)) { fresh(); Object.assign(F, { phase: "idle", msg: null, form: {}, draft: null, pre: null, lines: null }); return A.go(`/chain/tx/${lc(d.txId)}`); }
    Object.assign(F, { phase: "idle", draft: null, lines: null, msg: assetRefusal(e, spec.op) });
    A.rerender();
  }
}

// ---------------------------------------------------------------- the Transactions page's hooks
// The family hooks of the Transactions page (txfamilies.js lists this
// module), over the four entries, in the page's order: route, glyph,
// name, line, whether it is an identity's, and the operation its screen
// needs the chain to run (schema.rs's name). Sending a created asset is a
// BALANCE_TRANSFER, which every rule version runs; it works where created
// assets do, which is where the chain runs ASSET_CREATE (chain-tx
// Rules::assets).
const ENTRIES = [
  [CREATE_PATH, "coins", "Create an asset", "A new asset with its own symbol and supply, made by your identity. A wallet in the identity signs.", true, "ASSET_CREATE"],
  [SEND_PATH, "out", "Send an asset", "An asset your wallet holds, to another wallet. Your wallet signs, and it can't be undone.", false, "ASSET_CREATE"],
  [MINT_PATH, "in", "Issue more of an asset", "For an asset your identity controls, up to its cap. A wallet in the identity signs.", true, "ASSET_MINT"],
  [BURN_PATH, "trash", "Burn an asset", "Destroys part of an asset your wallet holds. Your wallet signs, and nobody can get it back.", false, "ASSET_BURN"],
];

// - txEntries: the asset entries of the "Assets and NFTs" group, each
//   naming the operation its screen needs, so the page lists it only while
//   the chain runs it (GET ops). Creating and issuing are an identity's, so
//   a wallet with none sees neither; each opens its screen empty. First in
//   the group, ahead of them, the page of the NFTs a wallet holds
//   (nft.js HOME_ENTRY), listed while the chain runs NFT sends.
export function txEntries(S, o = {}) {
  const none = o.identity === null;
  const entries = ENTRIES.filter(([route, , , , idOnly]) => !(idOnly && none) && hasAssetScreen(route))
    .map(([route, glyph, name, line, , op]) => ({ route, glyph, name, line, op, start: resetAssetFlow }));
  return entries.length ? { key: "assets", label: tr("Assets and NFTs"), entries: [{ ...NFT_HOME }, ...entries] } : null;
}

// - txRecords: the three operations' records, as records.js draws them: which
//   symbol a create made, and what was issued or burned in the asset's
//   places where the page has read the asset (ctx.asset); the kind of
//   change where it hasn't. A transfer of a created asset is records.js's
//   own transfer row.
const opOf = (t) => (t && t.op && typeof t.op === "object" ? t.op : null);
function assetMovedWords(t, ctx, verb, ask) {
  const o = opOf(t);
  const a = o && o.asset && ctx && ctx.asset ? ctx.asset(lc(o.asset)) : null;
  if (!o || !a || !a.symbol || o.amount == null) return null;
  const what = `${exactAt(o.amount, Number(a.decimals))} ${a.symbol}`;
  if (verb === "issued") return [ask ? "issue " : "issued ", what, " to ", { acct: lc(o.recipient), own: null, as: "actor" }];
  return [ask ? "burn " : "burned ", what];
}
const createdWords = (ask) => (t) => {
  const o = opOf(t);
  return o && o.symbol ? [`${ask ? "create" : "created"} ${o.symbol}, a new asset`] : [ask ? "create an asset" : "created an asset"];
};
export const txRecords = {
  "0x1401": { label: "New asset", did: createdWords(false), ask: createdWords(true) },
  "0x1402": { label: "Asset issued", did: (t, ctx) => assetMovedWords(t, ctx, "issued", false) || ["issued more of one of {its} assets"], ask: (t, ctx) => assetMovedWords(t, ctx, "issued", true) || ["issue more of one of {its} assets"] },
  "0x1403": { label: "Asset burned", did: (t, ctx) => assetMovedWords(t, ctx, "burned", false) || ["burned some of an asset"], ask: (t, ctx) => assetMovedWords(t, ctx, "burned", true) || ["burn some of an asset"] },
};

// - txWaiting: nothing of a created asset waits for this wallet.
export function txWaiting() {
  return [];
}

// - txReads: the entries and the records need no node read of their own.
export function txReads() {
  return [];
}
