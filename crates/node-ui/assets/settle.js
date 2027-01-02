import { tr } from "./language.js";
// Results ready (rule version 7, P61 1.16): the waves' decisions whose
// result time has passed and that no one has settled yet, on the Waves
// screen (/waves), each with a button that settles it. A wave's results
// are settled by anyone in the wave; 6529.io doesn't settle other people's
// waves. Until a due result is settled, its decision takes
// no entries or votes (0x2601 RESULT_PENDING), and later result times that
// pass meanwhile get no result.
//
// Every figure is this validator's node's. The due list (API mode's
// /v1/decisions/due, on the local API's identity routes) gives each
// decision, its occurrence, the most entries one request can count and how
// many are counted so far; the node's draft gives the fee. The names are
// the chain's own numbers for the decision and its wave. Nothing is looked
// up anywhere else.
//
// SETTLEMENT_REQUEST (0x0609) takes principal zero: the signing wallet's
// own balance pays (P61 1.16). The page builds the request's typed data
// itself from the due list's values, checks the node's draft against it
// whole (the kind, the types, the network, every field, who signs and
// pays, the lane, the fee limit, the time window) and has the wallet sign
// the page's own copy and its digest, never the node's. These are the
// Wallet tab's draft rules (wallet-api.js rebuildDraft and chain.js
// TX_TYPES), and the draft passes that whole check too before any wallet
// signs it (below).
//
// On the Transactions page this file is the waves and decisions family
// (txfamilies.js; the hooks at the end): an entry to this screen while a
// result is due, one item for Waiting for you per due result this
// computer's wallet can settle now, by the same lane and hold rules as the
// screen, the node reads both need, and the decisions' record sentences.
// Each due result has its own address, /waves/<decision id>/settle, which
// opens this screen with that result first.
//
// Two kinds of wallet sign: this validator's wallet, in the browser's
// wallet (MetaMask), and a 6529 wallet this computer keeps on the Wallet
// tab, by its everyday signer (this computer's passkey, or MetaMask for
// one protected on 6529). A settle is an everyday change under a wallet's
// rules (chain-tx wallet_rules EVERYDAY_OPS), so that signer alone signs.
//
// The due list's maxEntriesPerRequest is sized for a wallet with no rules
// signing with keyType 1 (chain-api waves.rs settle_fit). A wallet with
// rules adds their read, and a passkey its proof, so its draft of that
// size can be over the most work a transaction may reserve: the page then
// halves the request until the node drafts it, and looks for the most
// between (sizeOf), and says so on the screen.
//
// The Wallet tab's signers (wallet-api.js approveDrafts) sign only a draft
// the one whole check passed (wallet-api.js checkedDraft), which reads the
// kind of change from chain.js TX_TYPES, SETTLEMENT_REQUEST's row among
// them: this validator's wallet and a 6529 wallet alike sign the node's
// draft only once it has passed that check as well as this page's own
// (checkSettleDraft).

import { h, icon, btn, getJson, postJson, lostAnswer, whenHere, store, opsOpen } from "./lib.js";
import { displayHandle, feeAmount, amount, eip712Digest, addressWord, isAddress, rulesV7, keccak256, TX_HEADER, TX_TYPES, MAINNET_NETWORK_ID, MAX_WINDOW_MS, pollChoices } from "./chain.js";
import { tdhText, dayText, listWords } from "./ptdh.js";
import { myWallet } from "./chainauth.js";
import { discover } from "./grant.js";
import { nodeNow } from "./send.js";
import { normalizeSig, chooseWallet, listen } from "./cosign.js";
import { loadMemory, walletIdentity, whose, wlIsPicked, approveDrafts, proofBytesOf, checkedDraft, draftCtx, browserSigner, MISMATCH_WORDS } from "./wallet-api.js";
import { everydaySigner } from "./wallet.js";

// ---------------------------------------------------------------- the screen's place
export const WAVES_PATH = "/waves";
// One due result's own address: the screen with that result first.
const ONE_RE = /^\/waves\/(0x[0-9a-fA-F]{64})\/settle$/;
export const settlePath = (decisionId) => `${WAVES_PATH}/${String(decisionId).toLowerCase()}/settle`;
export const isWavesPath = (p) => p === WAVES_PATH || ONE_RE.test(String(p));
const oneOf = (p) => { const m = ONE_RE.exec(String(p)); return m ? m[1].toLowerCase() : null; };
const ID_API = "/api/v1/chain/id";
const HEAD = "?at=head";
export const DUE = `${ID_API}/decisions/due${HEAD}`;
const DRAFT = `${ID_API}/draft`;
const SUBMIT = `${ID_API}/submit`;

// ---------------------------------------------------------------- the words
// 6529.io's, kept as they are there.
export const readyWords = (fee, cur) => tr`This result is ready. Anyone in the wave can settle it; it costs about ${fee} ${cur}.`;
export const PENDING_WORDS = "Until someone settles it, this decision takes no new entries or votes. Later result times that pass before it's settled are skipped.";
export const ALREADY = "Already settled.";
export const buttonWords = (p) => (p.counted > 0 ? tr`Continue (${p.n} of ${p.m})` : tr("Settle result"));
export const BALANCE_UNREAD = "Your validator can't read this wallet's balance right now. Nothing was signed. Try again in a moment.";
// A draft the page refused, its first problem in the words.
export const draftWords = (problems) => tr`What your validator prepared isn't what you asked for: ${problems[0]}. Nothing was signed.`;
// More due results than this show behind a fold, so the page keeps to its
// word budget (docs/ui-words.md: 160 words).
export const SHOWN = 3;

// ---------------------------------------------------------------- the operation
// SETTLEMENT_REQUEST as chain-tx's schema table writes it (schema.rs,
// 0x0609): chain.js TX_TYPES's row, its primary type and body in order.
export const SETTLE = { name: "SETTLEMENT_REQUEST", ...TX_TYPES.SETTLEMENT_REQUEST };
const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];
const WANT_TYPES = {
  EIP712Domain: DOMAIN_TYPE,
  SettlementRequest: [["header", "TxHeader"], ["body", "SettlementRequestBody"]],
  TxHeader: TX_HEADER,
  SettlementRequestBody: SETTLE.body,
};
// The nonce lanes a settle takes: none another screen of this app uses (0
// for everyday changes and payments, 2 for a 6529 wallet's solo stop, 3
// for its held payments, each of which a settle's nonce would void or
// stall) and none of the safety lanes, 8 to 15, which a wallet with rules
// refuses to its everyday signer alone (chain-tx `wallet_rules::judge`,
// step 9's signer check, 0x0212 naming header field 6). Each decision
// takes one of them by its id, as 6529.io's sender does for its own key
// (keccak(decisionId) mod 16): here keccak(decisionId) mod 5 among these
// five, one lane set for every settle client. Requests for two decisions
// then wait in different lanes, mostly, and one lane holds one request of
// a wallet at a time (laneHeld): from the press, before the node drafts
// and picks the lane's next number, until the request lands or runs out.
export const SETTLE_LANES = [1, 4, 5, 6, 7];
const bytesOf = (x) => (String(x).slice(2).match(/../g) || []).map((b) => parseInt(b, 16));
export const laneOf = (decisionId) => SETTLE_LANES[Number(BigInt("0x" + keccak256(bytesOf(decisionId))) % BigInt(SETTLE_LANES.length))];
// A refusal that says the result is no longer due: 0x261B RESULT_NOT_DUE
// (its occurrence passed, or it isn't due), and 0x2606, a decision no
// longer open, which the last result's count leaves behind (P61 1.16).
export const NOT_DUE = ["0x261b", "0x2606"];
// How long a request stays valid: ten minutes. One that no block took by
// then can't run any more, so its lane is free again. And how far the
// node's clock may be from this computer's.
export const SETTLE_VALID_MS = 600_000;
export const CLOCK_ROOM_MS = 600_000;
// The most fee a draft may name against the chain's base fees: FEE_ROOM
// times 2.25 times its worst case, and a signature entry's most bytes
// (wallet-api.js's own).
export const FEE_ROOM = 4n;
export const SIG_ENTRY_MOST = 700;
const ZERO32 = "0x" + "0".repeat(64);

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const plain = (x) => !!x && typeof x === "object" && !Array.isArray(x);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isId = (x) => typeof x === "string" && /^0x[0-9a-fA-F]{64}$/.test(x);
const uint = (x, bits) => Number.isSafeInteger(x) && x >= 0 && x < 2 ** bits;
const short = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || ""));
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
const mayChange = (S) => !(S.session && S.session.admin === false);
// A whole number as typed data carries it: a JSON number or a decimal
// string; else null.
const whole = (x) => (typeof x === "number" && Number.isSafeInteger(x) && x >= 0 ? BigInt(x) : typeof x === "string" && /^\d{1,78}$/.test(x) ? BigInt(x) : null);
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => plain(list[i]) && Object.keys(list[i]).length === 2 && list[i].name === n && list[i].type === t);
const exactKeys = (obj, fields) => plain(obj) && Object.keys(obj).length === fields.length && fields.every(([n]) => own(obj, n));
const messageOf = (e) => (e && e.data && e.data.error && e.data.error.message) || (e && typeof e.message === "string" ? e.message : "") || "";

// A value of an EIP-712 type as it compares: integers in decimal, bytes and
// addresses in lower case; null for a value that isn't of its type.
export function canonValue(type, v) {
  let m;
  if ((m = /^uint(\d+)$/.exec(type))) { const n = whole(v); return n !== null && n < 1n << BigInt(m[1]) ? n.toString() : null; }
  if (type === "string") return typeof v === "string" ? JSON.stringify(v) : null;
  if (type === "address") return typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v) ? v.toLowerCase() : null;
  if ((m = /^bytes(\d+)$/.exec(type))) return typeof v === "string" && v.length === 2 + 2 * Number(m[1]) && /^0x[0-9a-fA-F]*$/.test(v) ? v.toLowerCase() : null;
  return null;
}
const canonStruct = (fields, v) => {
  if (!exactKeys(v, fields)) return null;
  const xs = fields.map(([n, t]) => canonValue(t, v[n]));
  return xs.includes(null) ? null : xs.join(",");
};

// ---------------------------------------------------------------- the due list
// The due rows the page can show: a decision id, due, its occurrence and
// its entries as whole numbers. Anything else in the list is left out.
export function rowsOf(due) {
  const list = plain(due) && Array.isArray(due.decisions) ? due.decisions : [];
  return list.filter((r) => plain(r) && isId(r.decisionId) && r.due === true && uint(r.occurrence, 32) && uint(r.activeEntries, 32));
}
export const rowKey = (r) => `${lc(r.decisionId)}:${r.occurrence}`;

// How a due result is settled: `offered`, the most entries one request
// counts as the node sizes it (maxEntriesPerRequest), `fit` that or fewer
// for this wallet (`cap`, sizeOf), `counted` of `total` entries so far,
// request `n` of `m`, and the next request's `maxEntries`: what is left,
// at least 1 and at most `fit`, so the fee is for the count's own work.
// `fit` null: the node can't size a request yet.
export function planOf(r, cap = null) {
  const total = r.activeEntries;
  const c = plain(r.count) ? r.count : null;
  const counted = c && c.stage === "scoring" && uint(c.next, 32) ? Math.min(c.next, total) : 0;
  const offered = uint(r.maxEntriesPerRequest, 16) && r.maxEntriesPerRequest >= 1 ? r.maxEntriesPerRequest : null;
  if (offered === null) return { fit: null, offered, counted, total };
  const fit = cap ? Math.max(1, Math.min(offered, cap)) : offered;
  const left = total - counted;
  const done = Math.ceil(counted / fit), rest = Math.max(1, Math.ceil(left / fit));
  return { fit, offered, counted, total, n: done + 1, m: done + rest, maxEntries: Math.min(fit, Math.max(1, left)) };
}

// ---------------------------------------------------------------- who signs and pays
// The wallets that can settle here, each once: this validator's wallet
// (kind "validator", signed in the browser's wallet), and each 6529 wallet
// this computer keeps with an everyday signer (kind "wallet"): a passkey
// or MetaMask, never a recovery code or a session key, whatever the Wallet
// tab names (`signerOf`, wallet.js everydaySigner). This validator's
// wallet first; when the Wallet tab keeps it too, its signer is the
// Wallet tab's.
export function payersOf(S, mem, signerOf = everydaySigner) {
  const me = isAddress(myWallet(S)) ? lc(myWallet(S)) : null;
  const out = [];
  for (const w of (mem && Array.isArray(mem.wallets) && mem.wallets) || []) {
    if (!w || !isAddress(w.address) || out.some((p) => p.address === lc(w.address))) continue;
    let s = null;
    try { s = signerOf(w); } catch (_) { s = null; }
    if (!s || !isAddress(s.keyAddress) || (s.keyType !== 1 && s.keyType !== 6)) continue;
    out.push({ key: lc(w.address), address: lc(w.address), kind: "wallet", keyType: s.keyType, signer: s, handle: typeof w.handle === "string" && w.handle ? w.handle : null, mine: lc(w.address) === me });
  }
  if (me && !out.some((p) => p.address === me)) out.unshift({ key: me, address: me, kind: "validator", keyType: 1, signer: null, handle: null, mine: true });
  out.sort((a, b) => Number(b.mine) - Number(a.mine));
  return out;
}

// The draft request for row `r` paid by `payer`: the due list's decision
// and occurrence, the plan's maxEntries, principal zero, the decision's
// lane, ten minutes; `maxFee`, the fee limit the page showed, so the node
// drafts that.
export function settleAsk(r, plan, payer, maxFee) {
  const ask = {
    opType: SETTLE.op, opVersion: 1, principal: null, keyType: payer.keyType, signer: lc(payer.address), nonceLane: laneOf(r.decisionId), validForMs: SETTLE_VALID_MS,
    body: { decisionId: lc(r.decisionId), occurrence: r.occurrence, maxEntries: plan.maxEntries },
  };
  if (payer.signer && !same(payer.signer.keyAddress, payer.address)) ask.member = lc(payer.signer.keyAddress);
  const pb = payer.signer ? proofBytesOf(payer.signer) : undefined;
  if (pb !== undefined) ask.proofBytes = pb;
  if (maxFee !== undefined && maxFee !== null) ask.maxFee = String(maxFee);
  return ask;
}

// ---------------------------------------------------------------- the draft check
// The most fee a draft of `maxWork` and `sizeBytes` may name at the
// chain's base fees `fees` (GET /chain fees.base).
export function feeCeiling(maxWork, sizeBytes, fees) {
  const per = (kind) => ((fees && Array.isArray(fees.base) && fees.base) || []).filter((x) => plain(x) && x.kind === kind).reduce((a, x) => a + (whole(x.per_unit) || 0n), 0n);
  const worst = BigInt(maxWork) * per("ru") + BigInt(sizeBytes) * per("bytes");
  return (worst * 2n + worst / 4n) * FEE_ROOM;
}
const FIELD_WORDS = {
  decisionId: "it settles another decision",
  occurrence: "it settles another result time",
  maxEntries: "it counts another number of entries",
};
// The typed data the page builds itself for `ask`: the due list's values,
// the decision's lane, the chain's network and rule version, and the
// node's choices only where the page leaves them to it (the number, the
// window, the work), already checked. What every signer here signs, never
// the node's copy.
export function pageTyped(ask, hd, chain) {
  const f = (list) => list.map(([name, type]) => ({ name, type }));
  const types = Object.fromEntries(Object.entries(WANT_TYPES).map(([k, v]) => [k, f(v)]));
  const header = {
    ruleVersion: Number(chain.rule_version), principal: ZERO32, keyType: Number(ask.keyType), keyId: addressWord(ask.signer), authRef: ZERO32,
    nonceLane: laneOf(ask.body.decisionId), nonce: String(whole(hd.nonce)), notBefore: String(whole(hd.notBefore)), expiresAt: String(whole(hd.expiresAt)),
    ethRefNumber: "0", ethRefHash: ZERO32, feeMode: 3, sponsorRef: ZERO32, maxFee: String(whole(hd.maxFee)), maxWork: String(whole(hd.maxWork)), tipPerRU: "0",
  };
  const body = { decisionId: lc(ask.body.decisionId), occurrence: Number(ask.body.occurrence), maxEntries: Number(ask.body.maxEntries) };
  return { domain: { name: "6529 Network", version: "1", salt: lc(chain.network_id) }, primaryType: SETTLE.primary, types, message: { header, body } };
}
// The node's draft `d` of `ask`, checked field by field and then against
// the typed data the page builds itself: { problems, typed (the page's
// own), txId (its digest, the only ID a signer here signs) }. Empty
// problems: it is the settle the page shows and nothing else.
// `o`: { chain (GET /chain: network_id, rule_version, fees), now (the
// node's time, ms), clock (this computer's, ms; undefined for a test
// network whose clock the node runs faster), mostFee (base units: the fee
// limit the page showed), mainnet }.
export function checkSettleDraft(d, ask, o = {}) {
  if (!plain(d) || !plain(d.typedData) || typeof d.txId !== "string") return { problems: ["it isn't a draft"] };
  const p = [];
  const typed = d.typedData, c = plain(o.chain) ? o.chain : {};
  // the kind of change, written exactly as the chain writes it
  if ((d.opType !== undefined && Number(d.opType) !== SETTLE.op) || (d.opVersion !== undefined && Number(d.opVersion) !== 1) || (d.opName !== undefined && d.opName !== SETTLE.name) || typed.primaryType !== SETTLE.primary) p.push("it is another kind of change");
  const t = typed.types;
  if (!plain(t) || Object.keys(t).length !== Object.keys(WANT_TYPES).length || !Object.entries(WANT_TYPES).every(([k, fs]) => own(t, k) && sameFields(t[k], fs))) p.push("it isn't written the way the chain writes this change");
  // the network
  const dom = typed.domain;
  if (!plain(dom) || Object.keys(dom).sort().join(",") !== "name,salt,version" || dom.name !== "6529 Network" || dom.version !== "1") p.push("it isn't for the 6529 network");
  else if (!isId(c.network_id) || !same(dom.salt, c.network_id)) p.push("it is for another network");
  if (o.mainnet && !same(c.network_id, MAINNET_NETWORK_ID)) p.push("this validator names another network than the main one");
  // the change: exactly its fields, each the due list's
  const m = typed.message, hd = plain(m) ? m.header : null, b = plain(m) ? m.body : null;
  if (Object.keys(typed).sort().join(",") !== "domain,message,primaryType,types" || !exactKeys(m, [["header"], ["body"]]) || !exactKeys(hd, TX_HEADER) || !exactKeys(b, SETTLE.body)) {
    p.push("it carries something you didn't ask for, or leaves out part of the change");
    if (!plain(hd) || !plain(b)) return { problems: [...new Set(p)] };
  }
  for (const [n, ty] of SETTLE.body) {
    const want = canonValue(ty, ask.body[n]), got = canonValue(ty, b[n]);
    if (want === null || got === null || got !== want) p.push(FIELD_WORDS[n]);
  }
  // who signs, for whom, and who pays
  if (!isAddress(ask.signer) || !same(hd.keyId, addressWord(ask.signer))) p.push("it acts for another wallet");
  if (!same(hd.principal, ZERO32)) p.push("it acts for an identity, not this wallet");
  if (whole(hd.keyType) === null || Number(hd.keyType) !== Number(ask.keyType)) p.push("it would be signed by another kind of signer");
  if (!same(hd.authRef, ZERO32)) p.push("it would be signed by a key other than your wallet's");
  // the decision's own lane, the page's choice, never the node's
  if (whole(hd.nonceLane) === null || Number(hd.nonceLane) !== laneOf(ask.body.decisionId) || Number(ask.nonceLane) !== laneOf(ask.body.decisionId)) p.push("it would wait in another line than this result's");
  // at most 2^64 - 2, so a next one exists (chain-tx envelope rule 7)
  if (whole(hd.nonce) === null || whole(hd.nonce) >= (1n << 64n) - 1n) p.push("its number isn't one the chain takes");
  if (whole(hd.feeMode) !== 3n || !same(hd.sponsorRef, ZERO32)) p.push("its fee isn't paid by this wallet");
  if (whole(hd.tipPerRU) !== 0n) p.push("it adds a tip");
  if (whole(hd.ethRefNumber) !== 0n || !same(hd.ethRefHash, ZERO32)) p.push("it depends on Ethereum");
  const rv = Number(c.rule_version);
  if (c.rule_version == null || c.rule_version === "" || !Number.isInteger(rv) || whole(hd.ruleVersion) === null || Number(hd.ruleVersion) !== rv) p.push("it is for other rules than the chain's");
  // the limits: the work the node quoted, the fee limit the page showed
  const work = whole(hd.maxWork), fee = whole(hd.maxFee);
  const quoted = plain(d.fee) && d.fee.maxWork !== undefined ? whole(String(d.fee.maxWork)) : undefined;
  if (work === null || (quoted !== undefined && work !== quoted)) p.push("its limits don't match your validator's own figures");
  const size = typeof d.unsigned === "string" && /^0x([0-9a-fA-F]{2})+$/.test(d.unsigned) ? (d.unsigned.length - 2) / 2 : null;
  const most = o.mostFee !== undefined && o.mostFee !== null ? whole(String(o.mostFee)) : null;
  if (fee === null || (ask.maxFee !== undefined && fee !== whole(String(ask.maxFee)))) p.push("its fee limit isn't the one shown");
  else if (most === null || fee > most) p.push("its fee limit is higher than this page showed");
  else if (work === null || size === null || fee > feeCeiling(work, size + SIG_ENTRY_MOST, c.fees)) p.push("its fee limit is far above the network's fees");
  // the time window: the ten minutes asked, from now
  const nb = whole(hd.notBefore), ex = whole(hd.expiresAt);
  const nowOk = Number.isFinite(Number(o.now)), now = nowOk ? BigInt(Math.floor(Number(o.now))) : 0n;
  const clock = own(o, "clock") ? o.clock : Date.now();
  if (nowOk && clock !== undefined && (!Number.isFinite(Number(clock)) || Math.abs(Number(o.now) - Number(clock)) > CLOCK_ROOM_MS)) p.push("your validator's clock is more than ten minutes from this computer's");
  const valid = BigInt(own(ask, "validForMs") ? ask.validForMs : SETTLE_VALID_MS);
  if (nb === null || ex === null || ex <= nb || !nowOk) p.push("its time window isn't one the chain takes");
  else if (ex - nb > MAX_WINDOW_MS) p.push("its time window is longer than the chain allows");
  else if (nb > now + 60_000n) p.push("its start time isn't now");
  else if (ex > now + valid + 120_000n || ex < now + valid - 120_000n) p.push("its end time isn't the one asked for");
  if (p.length) return { problems: [...new Set(p)] };
  // every field of the node's copy is the page's own, and its ID the page's digest
  const mine = pageTyped(ask, hd, c);
  const sameAs = canonStruct(TX_HEADER, hd) === canonStruct(TX_HEADER, mine.message.header)
    && canonStruct(SETTLE.body, b) === canonStruct(SETTLE.body, mine.message.body)
    && canonStruct(DOMAIN_TYPE, dom) === canonStruct(DOMAIN_TYPE, mine.domain);
  if (!sameAs) return { problems: ["it isn't the change you asked for"] };
  const txId = eip712Digest(mine);
  if (!txId || !same(txId, d.txId)) return { problems: ["what your wallet would sign isn't this change"] };
  return { problems: [], typed: mine, txId: lc(txId) };
}

// The code a refusal or a failed transaction names, "0x261b", else null.
export function codeOf(e) {
  const m = /^(0x[0-9a-fA-F]{4})\b/.exec(String(messageOf(e)));
  return m ? m[1].toLowerCase() : null;
}
// A draft the node refused for its work: more than a transaction may
// reserve (chain-api draft.rs least_max_work).
export const workRefused = (e) => !!e && e.status === 400 && /more than the \d+ a transaction may reserve/.test(messageOf(e));
// A failure a later try may get past: no answer, or the node's own trouble.
const passing = (e) => !e || !!e.lost || !e.status || e.status >= 500;

// ---------------------------------------------------------------- the page's state
// The requests this browser sent and no block took yet, kept across a
// reload: { txId: { key, payer, lane, at, until } }. Until each lands or
// runs out by the chain's time (landed), its row waits for it, and no
// other request of the same wallet goes on its lane. This browser's clock
// only drops a record a day old.
const SENT_KEY = "validator.settle.sent";
const KEPT_MS = 86_400_000;
function loadSent() {
  let all;
  try { all = JSON.parse(store(SENT_KEY) || "{}"); } catch (_) { all = {}; }
  const now = Date.now(), out = {};
  for (const [id, x] of Object.entries(plain(all) ? all : {})) {
    if (isId(id) && plain(x) && typeof x.key === "string" && isAddress(x.payer) && SETTLE_LANES.includes(x.lane) && Number.isSafeInteger(x.until) && Number.isSafeInteger(x.at) && x.at + KEPT_MS > now) out[lc(id)] = { key: x.key, payer: lc(x.payer), lane: x.lane, at: x.at, until: x.until };
  }
  return out;
}
function saveSent(T) {
  const live = Object.fromEntries(Object.entries(T.sent).filter(([, x]) => !x.over).map(([id, x]) => [id, { key: x.key, payer: x.payer, lane: x.lane, at: x.at, until: x.until }]));
  store(SENT_KEY, Object.keys(live).length ? JSON.stringify(live) : null);
}
export const st = (S) => {
  if (S.settle) return S.settle;
  const sent = loadSent();
  const flows = {};
  for (const [id, x] of Object.entries(sent)) flows[x.key] = { phase: "waiting", msg: null, req: 0, txId: id };
  S.settle = { gen: 0, dueGen: -1, due: undefined, names: {}, waves: {}, probes: {}, sizes: {}, balances: {}, balErr: {}, flows, sent, conn: { req: 0, wallet: null, account: null, phase: "idle", msg: null }, payer: null, mem: null };
  return S.settle;
};
// What this computer keeps of its 6529 wallets: the Wallet tab's copy
// while it has one, else this browser's record, read once; each read
// again when the identity switch picks another identity.
const memOf = (S) => {
  const id = walletIdentity(S);
  if (wlIsPicked(S) && S.wl.mem) return S.wl.mem;
  const T = st(S);
  if (!T.mem || (T.memScope || null) !== id || (T.mem.owner && whose(S) && T.mem.owner !== whose(S))) {
    try { T.mem = loadMemory(S); } catch (_) { T.mem = { wallets: [] }; }
    T.memScope = id;
  }
  return T.mem;
};
export const payers = (S) => payersOf(S, memOf(S));
export function payerOf(S) {
  const list = payers(S), T = st(S);
  return list.find((p) => p.key === T.payer) || list[0] || null;
}
const flowOf = (S, key) => { const T = st(S); return T.flows[key] || (T.flows[key] = { phase: "idle", msg: null, req: 0 }); };
// A flow that a reload would cut short: signing, sending or drafting. A
// sent request is kept (loadSent) and followed again after a reload.
export const settleBusy = (S) => !!S.settle && Object.values(S.settle.flows).some((f) => ["drafting", "signing", "sending"].includes(f.phase));

// The request size this wallet drafts for this decision (`cap` for
// planOf): null while the node took the size it offers; after a refusal
// for work, half the smallest size refused until one drafts, then halfway
// between the largest that drafted and the smallest refused, until they
// meet. `none`: one entry is already too much work for this wallet.
const sizeKey = (r, payer) => `${lc(r.decisionId)}:${payer.key}:${payer.keyType}`;
export function sizeOf(S, r, payer) {
  const z = payer ? st(S).sizes[sizeKey(r, payer)] : null;
  if (!z || z.hi == null) return null;
  if (z.lo == null) return Math.max(1, Math.floor(z.hi / 2));
  return z.hi - z.lo > 1 ? Math.floor((z.lo + z.hi) / 2) : z.lo;
}
const sizeNone = (S, r, payer) => !!(payer && (st(S).sizes[sizeKey(r, payer)] || {}).none);
export const planFor = (S, r, payer) => planOf(r, sizeOf(S, r, payer));
const probeKey = (r, plan, payer) => `${rowKey(r)}:${plan.maxEntries}:${payer.key}:${payer.keyType}`;
// The request of the same wallet another row has on this row's lane: one
// pressed and not yet sent (`hold`, from the press to the submit) or sent
// and no block took yet. Its row's key, else null.
export function laneHeld(S, r, payer) {
  if (!payer) return null;
  const T = st(S), lane = laneOf(r.decisionId), key = rowKey(r);
  const x = Object.values(T.sent).find((y) => !y.over && y.payer === payer.address && y.lane === lane && y.key !== key);
  if (x) return x.key;
  const f = Object.entries(T.flows).find(([k, g]) => k !== key && g.hold && g.hold.payer === payer.address && g.hold.lane === lane);
  return f ? f[0] : null;
}
// The chain's time: the head block's (GET /chain head.time, ms), else null.
const headMs = (S) => { const t = S && S.chain && S.chain.head ? whole(S.chain.head.time) : null; return t === null ? null : Number(t); };

// ---------------------------------------------------------------- the reads
// As app.js refresh asks them (`get(name, path, ms, apply, onErr)`); the
// fee probes are drafts, asked here (probe). `changed()` draws the page
// again: its redraw key holds none of these.
export function settleReads(S, get, changed = () => {}) {
  const T = st(S);
  const mark = (f) => (v) => { const was = JSON.stringify([T.due, T.names, T.waves, T.balances, T.balErr]); f(v); if (JSON.stringify([T.due, T.names, T.waves, T.balances, T.balErr]) !== was) changed(); };
  get("chain", "/api/v1/chain", 15000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
  get("chainMe", "/api/v1/chain/me", 60000, (v) => { S.chainMe = v; }, (e) => { if (e && e.status === 404) S.chainMe = null; });
  // the due list, at the head; a new name after each request lands, so
  // the count it made shows at once
  const g = T.gen;
  get(`settle:due:${g}`, DUE, 10000, mark((v) => { T.due = (v && v.data) || { decisions: [] }; T.dueGen = Math.max(T.dueGen, g); T.dueErr = false; }), (e) => { T.dueErr = !(e && e.status === 404); if (e && e.status === 404) T.due = null; changed(); });
  const rows = rowsOf(T.due);
  // the chain's numbers for each decision and its wave: the wave asked as
  // soon as the decision names it, in the same refresh
  const wave = (w) => getJson(`${ID_API}/waves/${w}${HEAD}`).then(mark((v) => { const x = v && v.data; T.waves[w] = { number: x && uint(x.number, 53) ? x.number : null }; }), () => {});
  for (const r of rows) {
    const id = lc(r.decisionId);
    if (!T.names[id]) {
      get(`settle:d:${id}`, `${ID_API}/decisions/${id}${HEAD}`, 300000, (v) => {
        const x = v && v.data;
        mark(() => { T.names[id] = { number: x && uint(x.number, 53) ? x.number : null, waveId: x && isId(x.waveId) ? lc(x.waveId) : null }; })();
        const w = T.names[id].waveId;
        return w && !T.waves[w] ? wave(w) : null;
      }, () => {});
    }
    const w = T.names[id] && T.names[id].waveId;
    if (w && !T.waves[w]) get(`settle:w:${w}`, `${ID_API}/waves/${w}${HEAD}`, 300000, mark((v) => { const x = v && v.data; T.waves[w] = { number: x && uint(x.number, 53) ? x.number : null }; }), () => {});
  }
  const payer = payerOf(S);
  // the payer's balance, which pays the fee: no account is none; a read
  // that fails leaves it unknown, and Settle then stops (settle)
  if (payer && rows.length) {
    const a = payer.address;
    get(`settle:bal:${a}`, `/api/v1/chain/account/${a}`, 30000,
      mark((v) => { const x = v && (v.available != null ? v.available : v.spendable); T.balances[a] = whole(String(x)) !== null ? String(x) : null; T.balErr[a] = T.balances[a] === null; }),
      mark((e) => { if (e && e.status === 404) { T.balances[a] = "0"; T.balErr[a] = false; } else T.balErr[a] = true; }));
  }
  // each sent request, followed to its block
  for (const [id, x] of Object.entries(T.sent)) {
    if (x.over) continue;
    get(`settle:tx:${id}`, `${ID_API}/tx/${id}`, 3000, (v) => { landed(S, id, v && v.data); changed(); }, (e) => { if (e && e.status === 404) { landed(S, id, null); changed(); } });
  }
  // the fee of each due result's next request, as the node drafts it
  if (payer && mayChange(S) && rulesV7(S.chain)) for (const r of rows) probe(S, r, payer, changed);
}
// The node's draft of the next request, for its fee: { worst, maxFee }, or
// { error: "work" | "passing" | "refused", detail }. A refusal for work
// sizes the request again at once (sizeOf); a passing failure is asked
// again after a minute, a refusal after five.
function probe(S, r, payer, changed) {
  const T = st(S);
  if (sizeNone(S, r, payer)) return;
  const plan = planFor(S, r, payer);
  if (!plan.fit) return;
  const k = probeKey(r, plan, payer), now = Date.now();
  const v = T.probes[k];
  if (v && (v.busy || now - v.at < (v.error === "refused" ? 300000 : 60000))) return;
  T.probes[k] = { ...(v || {}), busy: true, at: now };
  const n = plan.maxEntries, sk = sizeKey(r, payer);
  postJson(DRAFT, settleAsk(r, plan, payer)).then((res) => {
    const f = res && res.data && res.data.fee;
    T.probes[k] = f && whole(String(f.maxFee)) !== null ? { at: Date.now(), maxFee: String(f.maxFee), worst: whole(String(f.worst)) !== null ? String(f.worst) : String(f.maxFee) } : { at: Date.now(), error: "passing" };
    const z = T.sizes[sk];
    if (z && T.probes[k].maxFee && (z.lo == null || n > z.lo)) z.lo = n;
  }, (e) => {
    if (workRefused(e)) {
      const z = T.sizes[sk] || (T.sizes[sk] = { lo: null, hi: null, none: false });
      z.hi = z.hi == null ? n : Math.min(z.hi, n);
      if (z.lo != null && z.lo >= z.hi) z.lo = null;
      if (n <= 1) z.none = true;
      T.probes[k] = { at: Date.now(), error: "work" };
    } else T.probes[k] = { at: Date.now(), error: passing(e) ? "passing" : "refused", detail: messageOf(e) || null };
  }).finally(changed);
}
export const probeOf = (S, r, payer) => { const plan = planFor(S, r, payer); return payer && plan.fit ? st(S).probes[probeKey(r, plan, payer)] || null : null; };

// A sent request's state from GET /tx: in a block (its result), still in
// the pool ("pending"), or held nowhere on this node (null). It ran out,
// nothing charged and its lane free, only when the node holds it nowhere
// and the chain's head is past its end time with the clock room to spare;
// a "pending" answer keeps it. This browser's clock never decides it.
function landed(S, id, v) {
  const T = st(S), x = T.sent[id];
  if (!x) return;
  const F = flowOf(S, x.key);
  if (F.txId !== id) { x.over = true; saveSent(T); return; }
  if (v && (v.status === "in_block" || v.status === "final")) {
    x.over = true;
    T.gen++;
    Object.assign(F, { phase: "landed", msg: null, after: T.gen });
  } else if (v && v.status === "failed") {
    x.over = true;
    const code = v.result && typeof v.result.code === "string" ? v.result.code.toLowerCase() : null;
    const paid = v.result && whole(String(v.result.feePaid)) !== null ? String(v.result.feePaid) : null;
    T.gen++;
    if (NOT_DUE.includes(code)) Object.assign(F, { phase: "already", msg: null, feePaid: paid, after: T.gen });
    else Object.assign(F, { phase: "idle", msg: tr`Your request reached a block but didn't settle the result. ${paid ? `It paid its fee, ${feeAmount(paid)} ${curOf(S)}.` : "It paid its fee."} Try again.`, detail: [code, v.result && v.result.name].filter(Boolean).join(" ") || null });
  } else if (!v && headMs(S) !== null && headMs(S) > x.until + CLOCK_ROOM_MS) {
    x.over = true;
    Object.assign(F, { phase: "idle", msg: tr("No block took your request before it ran out, so nothing was charged. Settle it again.") });
  }
  if (x.over) saveSent(T);
}

// ---------------------------------------------------------------- settling
// One press: the node's draft of the next request, checked whole, signed
// by the payer as the page's own typed data, and sent; then followed.
export async function settle(S, A, r) {
  const T = st(S), key = rowKey(r), F = flowOf(S, key);
  const payer = payerOf(S), plan = planFor(S, r, payer), pr = probeOf(S, r, payer);
  if (!payer || !plan.fit || !pr || !pr.maxFee || !mayChange(S) || ["drafting", "signing", "sending", "waiting"].includes(F.phase)) return;
  if (laneHeld(S, r, payer)) return;
  const cur = curOf(S);
  const C = T.conn, name = (C.wallet && C.wallet.info && C.wallet.info.name) || "your wallet";
  if (payer.kind === "validator") {
    if (!C.wallet || !C.account) { F.msg = tr("Connect your wallet first."); return A.rerender(); }
    if (!same(C.account, payer.address)) { F.msg = tr`${name} is on ${short(C.account)}. Switch to ${short(payer.address)}, this validator's wallet, then settle again.`; return A.rerender(); }
  }
  const req = ++F.req;
  const ask = settleAsk(r, plan, payer, pr.maxFee);
  // the lane is this request's from the press: the node picks the lane's
  // next number when it drafts
  Object.assign(F, { phase: "drafting", msg: null, detail: null, shownFee: pr.maxFee, hold: { payer: payer.address, lane: laneOf(r.decisionId) } });
  A.rerender();
  let d;
  try {
    const res = await postJson(DRAFT, ask);
    d = res && res.data;
  } catch (e) {
    if (F.req !== req) return;
    return refused(S, A, F, e);
  }
  if (F.req !== req) return;
  // A node that runs its clock faster (GET /status clock.scale above 1)
  // stands for this computer's clock only off the main network, a test
  // network's; on the main network the clock rule always holds.
  const scaled = !same(S.chain && S.chain.network_id, MAINNET_NETWORK_ID) && !!(S.status && S.status.clock && S.status.clock.scale > 1);
  const out = checkSettleDraft(d, ask, { chain: S.chain, now: nodeNow(S), clock: scaled ? undefined : Date.now(), mostFee: pr.maxFee, mainnet: !!(S.session && S.session.network === "mainnet") });
  if (out.problems.length) { stop(F, { msg: draftWords(out.problems) }); return A.rerender(); }
  // fees rose since the limit was shown: the new figures first
  const worst = whole(String(d.fee && d.fee.worst));
  if (worst !== null && worst > BigInt(pr.maxFee)) {
    delete T.probes[probeKey(r, plan, payer)];
    stop(F, { msg: tr`Fees went up. Settling can now cost up to ${feeAmount(worst.toString(), true)} ${cur}. Check it, then settle again.` });
    return A.rerender();
  }
  // the payer's balance pays the fee: a balance this page couldn't read
  // stops here, as one below the fee does
  const raw = T.balances[payer.address];
  const bal = typeof raw === "string" ? whole(raw) : null;
  if (bal === null) { stop(F, { msg: BALANCE_UNREAD }); return A.rerender(); }
  if (bal < (worst !== null ? worst : BigInt(pr.maxFee))) {
    stop(F, { msg: tr`This wallet holds ${amount(bal.toString())} ${cur}, less than the fee.` });
    return A.rerender();
  }
  Object.assign(F, { phase: "signing" });
  A.rerender();
  let sigs;
  try {
    // every wallet here, this validator's as well as a 6529 wallet, signs
    // only a draft the one whole check passed (wallet-api.js checkedDraft,
    // idOf): the node's draft, held to this request and the fee shown, its
    // typed data the page's own. A scaled clock counts only off the main
    // network (`scaled` above): on a test network whose clock the node
    // runs faster, the node's time is the clock, as checkSettleDraft takes
    // it there.
    const ctx = draftCtx(S, { mostFee: pr.maxFee });
    if (scaled) ctx.clock = ctx.now;
    const checked = checkedDraft(d, { ...ask, cosigners: [] }, ctx);
    if (!same(checked.txId, out.txId)) throw Object.assign(new Error("txId"), { words: MISMATCH_WORDS, detail: "what your wallet would sign isn't this change", mismatch: true });
    // MetaMask signs a draft the whole check passed only as its own
    // browser signer (wallet-api.js browserSigner, as send.js signChecked
    // asks it): this validator's wallet in the browser's wallet, or a 6529
    // wallet's MetaMask key; a passkey signs as the Wallet tab keeps it
    const signer = payer.kind === "validator"
      ? browserSigner(C.wallet.provider, C.account, { normalize: normalizeSig, words: { bad: `${name} gave a signature the chain can't use. Nothing was sent.` } })
      : payer.signer.keyType === 1 ? browserSigner(() => (typeof window !== "undefined" ? window.ethereum : null), payer.signer.keyAddress, { normalize: normalizeSig }) : payer.signer;
    [sigs] = await approveDrafts([checked], [{ signer }]);
  } catch (e) {
    if (F.req !== req) return;
    const cancelled = (e && (e.code === 4001 || e.kind === "cancelled" || e.name === "NotAllowedError"));
    // the whole check's refusal keeps its reason, under Details
    stop(F, { msg: cancelled ? tr("You cancelled. Nothing was signed.") : (e && e.words) || tr("Your wallet didn't sign. Nothing was sent."), detail: (e && (e.mismatch || e.clock) && e.detail) || null });
    return A.rerender();
  }
  if (F.req !== req) return;
  Object.assign(F, { phase: "sending" });
  A.rerender();
  const until = Number(whole(String(out.typed.message.header.expiresAt)));
  try {
    const res = await postJson(SUBMIT, { unsigned: d.unsigned, signatures: sigs });
    follow(S, key, lc((res && res.data && res.data.txId) || out.txId), payer, laneOf(r.decisionId), until);
  } catch (e) {
    if (F.req !== req) return;
    // the answer didn't arrive: it may have gone out, so it is followed
    if (lostAnswer(e)) follow(S, key, out.txId, payer, laneOf(r.decisionId), until);
    else return refused(S, A, F, e);
  }
  A.rerender();
}
// A stop before anything was sent: the row back to its button, its lane
// free again.
const stop = (F, o) => Object.assign(F, { phase: "idle", hold: null, ...o });
// Sent: the lane's hold passes to the sent record, kept until it lands or
// runs out.
function follow(S, key, id, payer, lane, until) {
  const T = st(S), F = flowOf(S, key);
  T.sent[id] = { key, payer: payer.address, lane, at: Date.now(), until };
  saveSent(T);
  Object.assign(F, { phase: "waiting", txId: id, msg: null, hold: null });
}
// A refusal: "Already settled" when the result is no longer due, else
// plain words, the node's own behind Details.
function refused(S, A, F, e) {
  const code = codeOf(e);
  if (NOT_DUE.includes(code)) {
    st(S).gen++;
    Object.assign(F, { phase: "already", msg: null, feePaid: null, after: st(S).gen, hold: null });
  } else {
    stop(F, { msg: tr("Your validator didn't take the request. Nothing was sent."), detail: messageOf(e) || null });
  }
  return A.rerender();
}

// ---------------------------------------------------------------- the screen
const titleOf = (S, r) => {
  const T = st(S), n = T.names[lc(r.decisionId)], w = n && n.waveId ? T.waves[n.waveId] : null;
  const d = n && n.number != null ? `Decision ${n.number}` : `Decision ${short(lc(r.decisionId))}`;
  return w && w.number != null ? `${d} in wave ${w.number}` : d;
};
const entriesWords = (n) => (n === 0 ? tr("No entries") : n === 1 ? "1 entry" : tr`${n} entries`);
const details = (detail) => h("details.wlwhy", h("summary.cap", tr("Details")), h("p.cap.mono", detail));

// One due result. `alone`: the only one, so 6529.io's second sentence is
// its own (with more, the list says it once).
function rowCard(S, A, r, payer, alone) {
  const T = st(S), F = flowOf(S, rowKey(r)), cur = curOf(S);
  const plan = planFor(S, r, payer), pr = probeOf(S, r, payer);
  const when = uint(r.resultTime, 53) ? tr`Result time ${whenHere(Math.floor(r.resultTime / 1000))} · ` : "";
  const kids = [h("h3.wv-title", titleOf(S, r)), h("p.small.dim.m0", `${when}${entriesWords(r.activeEntries)}`)];
  const fee = pr && pr.worst ? feeAmount(pr.worst) : null;
  kids.push(h("p.wv-ready", fee ? readyWords(fee, cur) : readyWords("…", cur).replace(/; it costs about … .*$/, ".")));
  if (alone) kids.push(h("p.cap", PENDING_WORDS));
  if (plan.fit && plan.fit < plan.offered && pr && pr.maxFee) kids.push(h("p.small", tr`This wallet's request counts up to ${plan.fit} entries at a time.`));
  if (plan.counted > 0) kids.push(h("p.small", tr`Counted ${plan.counted} of ${plan.total} entries.`));
  else if (plan.m > 1) kids.push(h("p.small", tr`It takes ${plan.m} requests.`));
  // the state of this result's request
  const busy = ["drafting", "signing", "sending", "waiting"].includes(F.phase);
  const fresh = F.phase !== "landed" || T.dueGen >= (F.after || 0);
  const held = laneHeld(S, r, payer);
  let why = null, detail = null;
  if (!plan.fit) why = tr("Your validator isn't ready to prepare this request yet.");
  else if (!payer) why = tr("This validator has no wallet that can sign.");
  else if (sizeNone(S, r, payer)) why = tr("Even one entry is more work than this wallet's request can hold. Choose another wallet.");
  else if (held) why = tr`This waits for your request for ${titleOf(S, { decisionId: held.split(":")[0] })} to reach a block.`;
  else if (pr && pr.error === "passing") why = tr("Your validator couldn't work out the fee. It tries again in a minute.");
  else if (pr && pr.error === "refused") { why = tr("Your validator won't prepare this request for this wallet."); detail = pr.detail; }
  else if (!pr || !pr.maxFee) why = tr("Working out the fee…");
  const ready = !why && !busy && fresh && mayChange(S);
  const words = { drafting: "Getting it ready…", signing: "Waiting for your wallet…", sending: "Sending…", waiting: "Sent. Waiting for a block…" }[F.phase];
  kids.push(h("div.btns.mt12", btn(busy ? words : buttonWords(plan), { on: () => settle(S, A, r), disabled: !ready, busy })));
  // what the wallet shows as the fee limit, while it is asked to sign
  if ((F.phase === "drafting" || F.phase === "signing") && F.shownFee) kids.push(h("p.cap.m0", tr`Your wallet signs a fee limit of ${feeAmount(F.shownFee, true)} ${cur}; it pays only for the work it does.`));
  if (why && !busy) kids.push(h("p.cap.m0", why));
  if (detail && !busy) kids.push(details(detail));
  if (F.phase === "landed" && fresh) kids.push(h("p.small", icon("checkc", "g"), tr(" Your request counted its part.")));
  if (F.phase === "already") kids.push(h("p.small", icon("info", "g"), " ", h("b", ALREADY), tr(" Someone settled it before your request.")));
  if (F.msg) kids.push(h("p.fielderr", { role: "alert" }, icon("alert", "g"), F.msg));
  // what the node or the chain said, behind Details
  if (F.msg && F.detail) kids.push(details(F.detail));
  return h(lc(r.decisionId) === oneOf(S.path) ? "li.card.wv-card.wv-this" : "li.card.wv-card", { "data-decision": lc(r.decisionId) }, kids);
}

// A result this page sent a request for that is no longer due.
function doneCard(S, key, F) {
  const cur = curOf(S);
  const [id] = key.split(":");
  const title = titleOf(S, { decisionId: id });
  const words = F.phase === "already"
    ? [h("b", ALREADY), tr` Someone settled it before your request. ${F.feePaid ? `Your request still paid its fee, ${feeAmount(F.feePaid)} ${cur}.` : "Nothing was charged."}`]
    : [h("b", tr("Settled.")), tr(" The result is on the chain.")];
  return h("li.card.wv-card.wv-done", { "data-decision": id }, h("h3.wv-title", title), h("p.small.m0", icon(F.phase === "already" ? "info" : "checkc", "g"), " ", words));
}

function payerCard(S, A, list, payer) {
  const T = st(S), C = T.conn;
  const label = (p) => (p.kind === "validator" ? `This validator's wallet, ${short(p.address)}` : `${p.handle ? `@${displayHandle(p.handle)}` : "Your 6529 wallet"}, ${short(p.address)}${p.mine ? ", this validator's" : ""}`);
  const kids = [h("span.label", tr("Pays the fee"))];
  if (list.length > 1) {
    kids.push(h("div.wv-payers", { role: "radiogroup", "aria-label": tr("Pays the fee") }, list.map((p) => h("button.wv-payer", {
      type: "button", role: "radio", "aria-checked": p.key === payer.key ? "true" : "false", class: p.key === payer.key ? "wv-payer on" : "wv-payer",
      onclick: () => { T.payer = p.key; A.rerender(); },
    }, label(p)))));
  } else kids.push(h("p.small.m0", label(payer)));
  if (payer.kind === "wallet") {
    kids.push(h("p.cap.m0", payer.keyType === 6 ? tr("This computer's passkey approves.") : tr("Your wallet app approves.")));
    return h("div.card.wv-pay", kids);
  }
  // this validator's wallet: signed in the browser's wallet
  discover(() => A.rerender());
  if (!C.wallet) return h("div.card.wv-pay", kids, chooseWallet(S, A, C, null));
  listen(S, A, C);
  const name = C.wallet.info.name || "your wallet";
  if (C.phase === "connecting") kids.push(h("p.small.m0", tr("Connecting…")));
  else if (!same(C.account, payer.address)) kids.push(h("p.fielderr", icon("alert", "g"), tr`${name} is on ${short(C.account)}. Switch to ${short(payer.address)} in ${name}.`));
  else kids.push(h("p.small.m0", icon("checkc", "g"), tr` Connected in ${name}.`));
  return h("div.card.wv-pay", kids);
}

export function settlePage(S, A) {
  const T = st(S);
  const rows = rowsOf(T.due);
  const c = S.chain;
  const head = (headline, lede, note) => h("div.wv-head", { "data-answer": "" }, h("span.label", tr("Waves")), h("h1.display", headline), h("p.lede", lede), note);
  const view = (kids) => ({ top: { on: "transactions" }, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "transactions", title: tr("Waves") });
  if (c === null || (c && (c.state === "off" || c.state === "stopped"))) {
    return view(head(tr("Results ready."), c === null ? tr("This release of the validator doesn't run the 6529 chain.") : tr("The 6529 chain isn't running on this computer now.")));
  }
  if (c && c.rule_version != null && !rulesV7(c)) return view(head(tr("No results yet."), tr("This chain doesn't run waves yet.")));
  if (T.due === undefined) return view([head(tr("Results ready."), tr("Reading the results that are waiting…")), T.dueErr ? h("p.fielderr", icon("alert", "g"), tr("Your validator didn't answer. It tries again in a few seconds.")) : null]);
  const list = payers(S), payer = payerOf(S);
  const n = rows.length;
  const headline = n === 0 ? "No results are waiting." : n === 1 ? "1 result is ready." : `${n} results are ready.`;
  const lede = n === 0 ? tr("A result shows here once its time passes, until someone in its wave settles it.") : tr("Your wallet signs each and pays its fee.");
  const note = mayChange(S) ? null : h("p.cap.txp-note", icon("info", "g"), h("span", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to settle.")));
  const due = new Set(rows.map(rowKey));
  const done = Object.entries(T.flows).filter(([k, f]) => !due.has(k) && (f.phase === "landed" || f.phase === "already"));
  // one result's own address: that result first, or a line that it isn't
  // waiting now
  const one = oneOf(S.path);
  if (one && rows.some((r) => lc(r.decisionId) === one)) rows.sort((a, b) => Number(lc(b.decisionId) === one) - Number(lc(a.decisionId) === one));
  const gone = one && !rows.some((r) => lc(r.decisionId) === one) && !done.some(([k]) => k.split(":")[0] === one);
  const kids = [head(headline, lede, note)];
  if (gone) kids.push(h("p.cap.wv-gone", icon("info", "g"), tr(" That result isn't waiting now: someone settled it, or its time hasn't come.")));
  if (n && payer && mayChange(S)) kids.push(payerCard(S, A, list, payer));
  if (n) {
    const card = (r) => rowCard(S, A, r, payer, n === 1);
    const more = rows.slice(SHOWN);
    kids.push(h("section.wv-group", { "aria-labelledby": "wv-ready" }, h("h2.label#wv-ready", tr("Results ready")),
      n > 1 ? h("p.cap.wv-pending", PENDING_WORDS) : null,
      h("ul.wv-list", rows.slice(0, SHOWN).map(card)),
      more.length ? h("details.wv-more", h("summary.cap", more.length === 1 ? tr("1 more result") : tr`${more.length} more results`), h("ul.wv-list", more.map(card))) : null));
  }
  if (done.length) kids.push(h("section.wv-group", { "aria-labelledby": "wv-done" }, h("h2.label#wv-done", tr("Settled here")), h("ul.wv-list", done.map(([k, f]) => doneCard(S, k, f)))));
  return view(kids);
}

// ---------------------------------------------------------------- the Transactions page's family
// The waves and decisions family's hooks (txfamilies.js):
// what this file adds to Transactions, its Waiting for you and the records.
//
// The node reads, on Transactions: the due list, and the chain's numbers
// that name each due decision and its wave once the list names them, for
// the first NAMED of the list (earliest result first; each decision and
// each wave read once). Only while the chain runs SETTLEMENT_REQUEST (GET
// ops).
export const DUE_KEY = "waves.due";
const decisionKey = (id) => `waves.decision.${lc(id)}`;
const waveKey = (id) => `waves.wave.${lc(id)}`;
const NAMES_EVERY_MS = 300000;
export const NAMED = 10;
const dueRows = (reads) => { const a = reads ? reads[DUE_KEY] : null; return rowsOf(a && a.data); };
// The decisions named: the first NAMED of the due list, each once.
const namedIds = (rows) => {
  const out = new Set();
  for (const r of rows) {
    if (out.size >= NAMED) break;
    out.add(lc(r.decisionId));
  }
  return out;
};
export function txReads(S) {
  if (!opsOpen(S, SETTLE.name)) return [];
  const R = (S && S.txReads) || {};
  const out = [{ key: DUE_KEY, url: DUE }];
  const waves = new Set();
  for (const id of namedIds(dueRows(R))) {
    out.push({ key: decisionKey(id), url: `${ID_API}/decisions/${id}${HEAD}`, every: NAMES_EVERY_MS });
    const d = R[decisionKey(id)];
    const w = d && d.data && isId(d.data.waveId) ? lc(d.data.waveId) : null;
    if (w && !waves.has(w)) { waves.add(w); out.push({ key: waveKey(w), url: `${ID_API}/waves/${w}${HEAD}`, every: NAMES_EVERY_MS }); }
  }
  return out;
}
// A due result's name from the reads: "Decision 12 in wave 4", else null.
function nameFrom(reads, r) {
  const d = reads[decisionKey(r.decisionId)];
  const dn = d && d.data && uint(d.data.number, 53) ? d.data.number : null;
  if (dn === null) return null;
  const w = d.data && isId(d.data.waveId) ? reads[waveKey(d.data.waveId)] : null;
  const wn = w && w.data && uint(w.data.number, 53) ? w.data.number : null;
  return wn === null ? `Decision ${dn}` : `Decision ${dn} in wave ${wn}`;
}
// Transactions' entry to this screen, while a result is due.
export function txEntries(S, o = {}) {
  const n = dueRows(o.reads).length;
  if (!n) return null;
  return { key: "waves", label: tr("Waves and decisions"), entries: [
    { route: WAVES_PATH, glyph: "check", name: "Settle a result",
      line: tr`${n === 1 ? "A result is" : `${n} results are`} ready. Anyone in the wave can settle one; your wallet signs and pays the fee.`, op: SETTLE.name },
  ] };
}
// Waiting for you: one item per due result this computer's wallet can
// settle now, as the screen's button is on: a wallet that pays, a size the
// node offers and this wallet can draft, no request of it in flight for
// the result, and its lane not held by another of its requests. Past the
// named ones, one item for the rest, to the screen.
export function txWaiting(S, reads) {
  const R = reads || {};
  const rows = dueRows(R);
  if (!rows.length || !mayChange(S) || !opsOpen(S, SETTLE.name)) return [];
  const payer = payerOf(S);
  if (!payer) return [];
  const T = st(S);
  const ready = rows.filter((r) => {
    const f = T.flows[rowKey(r)];
    return planOf(r).fit !== null && !sizeNone(S, r, payer) && !laneHeld(S, r, payer) && !(f && ["drafting", "signing", "sending", "waiting"].includes(f.phase));
  });
  const named = namedIds(rows);
  const items = ready.filter((r) => named.has(lc(r.decisionId))).map((r) => {
    const name = nameFrom(R, r);
    return { key: `settle.${lc(r.decisionId)}`, count: 1, words: name ? tr`${name} is ready to settle.` : tr("A wave's result is ready to settle."), route: settlePath(r.decisionId) };
  });
  const more = ready.length - items.length;
  if (more > 0) items.push({ key: "settle.more", count: more, words: more === 1 ? "1 more result is ready to settle." : tr`${more} more results are ready to settle.`, route: WAVES_PATH });
  return items;
}
// The decisions' records (records.js TYPES' shape): who did what, in plain
// words, as records.js had them. Where the node read the transaction's
// own fields (GET /chain/tx/{id}'s `op`, chain-api tx_ops.rs), a pause, a
// vote, a poll, a ballot, a release and a new decision say what they set;
// else the plain words stand. The fields' words are records.js's, moved
// here with the rows; an account in them is records.js's `who` shape, an
// object its sentences read.
const row = (label, did, ask) => ({ label, did: () => [did], ask: () => [ask] });
const opNamed = (t, name) => (t && t.op && typeof t.op === "object" && t.op.type === name ? t.op : null);
const who = (acct, own, as = "actor") => ({ acct: lc(acct), own: own == null ? null : own, as });
const vb = (done, past, now) => (done ? past : now);
const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const NUMBER = /^-?\d+$/;
// A time in Unix ms as its UTC day, with the year; a positive time only.
const isTime = (ms) => Number.isSafeInteger(Number(ms)) && Number(ms) > 0;
const dayOfMs = (ms) => dayText(Math.floor(Number(ms) / 86_400_000));
// A type whose words come from its fields: `type` the op's name as the
// node gives it; `words(o, done, t)` the parts after the subject, or
// null where the fields don't say; then `did` and `ask` stand. The
// words are read only when a record is drawn.
function fielded(label, type, words, did, ask) {
  const of = (t, done) => { const o = opNamed(t, type); return (o && words(o, done, t)) || [done ? did : ask]; };
  return { label, did: (t) => of(t, true), ask: (t) => of(t, false) };
}
// WAVE_PAUSE_SET: until its end; from its start too where that is after
// the block (or no block holds it yet), by the hour where both fall on
// one day.
const utcHm = (ms) => new Date(Number(ms)).toISOString().slice(11, 16);
function pauseWords(o, done, t) {
  const verb = vb(done, "paused", "pause");
  const later = isTime(o.start) && !(t && t.block && Number(t.block.time) >= Number(o.start));
  if (later && isTime(o.end)) {
    const oneDay = Math.floor(Number(o.start) / 86_400_000) === Math.floor(Number(o.end) / 86_400_000);
    return [oneDay ? tr`${verb} a decision on ${dayOfMs(o.start)} from ${utcHm(o.start)} to ${utcHm(o.end)} UTC` : tr`${verb} a decision from ${dayOfMs(o.start)} until ${dayOfMs(o.end)}`];
  }
  if (later) return [tr`${verb} a decision from ${dayOfMs(o.start)}`];
  return isTime(o.end) ? [tr`${verb} a decision until ${dayOfMs(o.end)}`] : null;
}
// VOTE_SET: the votes given a submission; 0 takes them back.
function voteWords(o, done) {
  const a = String(o.amount);
  if (!NUMBER.test(a)) return null;
  return a === "0" ? [vb(done, "took back ", "take back "), "{its} vote on a submission"] : [tr`${vb(done, "voted", "vote")} ${tdhText(a)} on a submission`];
}
function ballotWords(o, done) {
  const ns = pollChoices(o.selection);
  if (!ns.length) return null;
  return [tr`${vb(done, "answered", "answer")} a poll, choosing ${ns.length === 1 ? `option ${ns[0]}` : `options ${listWords(ns.map(String))}`}`];
}
function pollWords(o, done) {
  const n = Number(o.option_count);
  if (!Number.isInteger(n) || n < 1) return null;
  return [tr`${vb(done, "created", "create")} a poll with ${count(n, "choice", "choices")}${isTime(o.close_time) ? `, closing ${dayOfMs(o.close_time)}` : ""}`];
}
// VOTE_RELEASE: its own votes, or a voter's that any account may release.
function releaseWords(o, done, t) {
  if (typeof o.voter !== "string") return null;
  return lc(o.voter) === lc(t.from) ? [vb(done, "took back ", "take back "), "{its} votes in a decision"]
    : [vb(done, "released ", "release "), "the votes of ", who(o.voter, null), " in a decision"];
}
const DECISION_KINDS = { rank: "that ranks its submissions", approve: "that approves submissions by vote" };
function decisionWords(o, done) { return o.config && DECISION_KINDS[o.config.kind] ? [tr`${vb(done, "created", "create")} a decision ${DECISION_KINDS[o.config.kind]}`] : null; }
export const txRecords = {
  "0x0601": fielded("Decision", "wave_pause_set", pauseWords, "set a pause in a decision", "set a pause in a decision"),
  "0x0602": row("Decision", "removed a pause from a decision", "remove a pause from a decision"),
  "0x0603": row("Decision", "opened a decision", "open a decision"),
  "0x0604": row("Submission", "made a submission", "make a submission"),
  "0x0605": row("Submission", "withdrew a submission", "withdraw a submission"),
  "0x0606": fielded("Vote", "vote_set", voteWords, "voted on a submission", "vote on a submission"),
  "0x0607": fielded("Poll", "poll_create", pollWords, "created a poll", "create a poll"),
  "0x0608": fielded("Poll", "poll_ballot_set", ballotWords, "answered a poll", "answer a poll"),
  "0x0609": row("Decision", "asked for a decision's count", "ask for a decision's count"),
  "0x060a": fielded("Vote", "vote_release", releaseWords, "released votes in a decision", "release votes in a decision"),
  "0x0610": fielded("Decision", "decision_create", decisionWords, "created a decision", "create a decision"),
  "0x0611": row("Decision", "archived a decision", "archive a decision"),
};
