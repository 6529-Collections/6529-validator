// 0.29.0, the input screens' safety pass (assets/identity.js and
// assets/send.js): an address typed in mixed case passes only with its
// EIP-55 checksum, and shows in lowercase; an amount never passes the
// balance with the fee; the identity's last wallet never leaves; each
// screen says what will happen and what it costs before Sign, and what the
// wallet will show. Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/safety29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

const { tab } = installDom();
const X = await import("../assets/identity.js");
const SD = await import("../assets/send.js");
const C = await import("../assets/chain.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const NEW = "0x2e7d000000000000000000000000000000004c19";
const DEL = "0x6c2a0000000000000000000000000000000019e7";
// EIP-55's own example, and the same address with one letter's case off
const SUM = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const OFF = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD";
const LOW = SUM.toLowerCase();
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
const settle = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };

// ---------------------------------------------------------------- identity.js's screens
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const OPS6 = { ruleVersion: 6, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE"].map((name) => ({ name })) };
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: W2, primarySource: "delegation", wallets: [ME, W2, W3], rep: { total: "12400", raters: 18 }, nic: { total: "-20", raters: 1 }, level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 }, ...o });
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  return { idPreMs: 0, path: o.path || "/identity", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: OPS6, membership: MB, mine: "mine" in o ? o.mine : ID(), mineFor: ME, deleg: o.deleg, balance: { available: "3200000000000000000" }, tx: {} }, idf: o.idf, ...(o.rv ? { rv: o.rv } : {}) };
}
// Add a wallet with no signing rules in force: the identity page's read of
// its rules (none), and its control read saying the rule doesn't run here
const FREE = { shared: {}, wallets: {}, id: { account: P, policy: null, pending: null }, idFor: P };
const CTL_OFF = { [`ctl:${P}`]: { principalId: P, controlRule: false, decides: false, wallets: [], pending: [] } };
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const signOff = (S) => all(view(S).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")).hasAttribute("disabled");
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function draftOf(req) {
  const spec = X.OPS[req.opType];
  const header = { ruleVersion: 6, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60000), expiresAt: String(NOW + Number(req.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "120000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^uint\d+$/.test(t) ? (SMALL(t) ? Number(req.body[n]) : String(req.body[n])) : t === "string" ? String(req.body[n] ?? "") : t === "bytes16" && req.body[n] == null ? "0x" + "0".repeat(32) : String(req.body[n] ?? "").toLowerCase()]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  return { txId: C.eip712Digest(typedData), typedData, unsigned: "0x01", fee: { maxWork: "120000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 412 } };
}
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = { "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b) }], [`/api/v1/chain/account/${ME}`]: () => [200, { available: "5000000000000000000" }] };
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
// the "what will happen" line, read alone
const whatOf = (S) => { const n = all(view(S).main, "p").find((p) => p.getAttribute("data-what") !== null); return n ? textOf(n) : null; };

test("an address typed in mixed case: refused unless its checksum holds, and then shown in lowercase", () => {
  assert.equal(X.addressProblem(OFF), "One letter's case is wrong. Check the address where you copied it.");
  assert.equal(X.addressProblem(SUM), null);
  assert.equal(X.addressProblem(LOW), null);
  assert.equal(X.addressProblem(LOW.toUpperCase().replace("0X", "0x")), null, "all capitals carry no checksum");
  assert.equal(X.addressProblem("0x12"), "An address is 0x and 40 characters, digits and a to f.");
  assert.equal(X.lowerForm(SUM), LOW);
  assert.equal(X.lowerForm(LOW), null, "nothing to show for an address already in lowercase");
  assert.equal(X.lowerForm(OFF), null);
});

test("adding a wallet: a new wallet with its checksum broken is refused before Sign; with it whole, drafted in lowercase", async () => {
  serve();
  const w = wallet(ME);
  const bad = state({ path: "/identity/wallets/add", rv: FREE, idf: flowOf({ wallet: w, account: ME, form: { wallet: OFF }, ask: known({ [`i:${LOW}`]: false, [`l:${LOW}`]: null, ...CTL_OFF }) }) });
  const t = words(bad);
  assert.match(t, /New wallet One letter's case is wrong\. Check the address where you copied it\./);
  assert.doesNotMatch(t, /That wallet can join|joins sample_holder/);
  assert.ok(signOff(bad));
  const good = state({ path: "/identity/wallets/add", rv: FREE, idf: flowOf({ wallet: w, account: ME, form: { wallet: SUM }, ask: known({ [`i:${LOW}`]: false, [`l:${LOW}`]: null, ...CTL_OFF }) }) });
  const g = words(good);
  assert.match(g, /That wallet can join\. Your wallet shows it in lowercase: 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed/);
  assert.equal(whatOf(good), "0x5aae…eaed joins sample_holder once both wallets sign.");
  assert.equal(signOff(good), false);
  all(view(good).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")).click();
  await settle();
  assert.equal(sent.filter(([p]) => p.endsWith("/draft")).at(-1)[1].body.wallet, LOW);
});

test("joining from this validator's wallet: the identity's wallet typed with a broken checksum is refused", () => {
  const w = wallet(ME);
  const S = state({ mine: null, path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { member: OFF }, ask: known({ [`i:${LOW}`]: ID(), [`i:${ME}`]: false, [`l:${ME}`]: null }) }) });
  assert.match(words(S), /A wallet already in your identity One letter's case is wrong\./);
  assert.ok(signOff(S));
  // the identity's signing rules read: none (GET policy/{p}'s policy null)
  const ok = state({ mine: null, path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { member: SUM }, ask: known({ [`i:${LOW}`]: ID({ wallets: [LOW, W2] }), [`i:${ME}`]: false, [`l:${ME}`]: null, [`b:${P}`]: "3200000000000000000", [`p:${P}`]: null, ...CTL_OFF }) }) });
  // its count with no most: the node gives none (GET ops)
  assert.match(words(ok), /That wallet is in sample_holder \(2 wallets\)\. Your wallet shows it in lowercase: 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed/);
  assert.equal(signOff(ok), false);
  // with the chain's most where the node gives it, 16 or 4 as the rule set
  // sets it; at it, no more can join
  for (const cap of [16, 4]) {
    ok.idv.ops = { ...OPS6, maxWalletsPerIdentity: cap };
    assert.match(words(ok), new RegExp(`That wallet is in sample_holder \\(2 of ${cap} wallets\\)\\.`));
  }
  ok.idv.ops = OPS6;
  // an identity at the most: 4 wallets where the rule set sets 4
  const four = [LOW, W2, "0x" + "a1".repeat(20), "0x" + "b2".repeat(20)];
  const full = (ws = four) => state({ mine: null, path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { member: SUM }, ask: known({ [`i:${LOW}`]: ID({ wallets: ws }), [`i:${ME}`]: false, [`l:${ME}`]: null, [`b:${P}`]: "3200000000000000000", [`p:${P}`]: null, ...CTL_OFF }) }) });
  const at4 = full();
  at4.idv.ops = { ...OPS6, maxWalletsPerIdentity: 4 };
  assert.match(words(at4), /That wallet is in sample_holder \(4 of 4 wallets\)\./);
  assert.match(words(at4), /An identity holds at most 4 wallets\./);
  assert.ok(signOff(at4));
  // the same where the node gives no most: 4 can still
  // join; at 16, the most any rule set allows, refused with no number
  const unknown = full();
  assert.doesNotMatch(words(unknown), /holds at most|of 4 wallets|of 16|more wallets than/);
  assert.match(words(unknown), /That wallet is in sample_holder \(4 wallets\)\./);
  const sixteen = [LOW, W2, ...Array.from({ length: 14 }, (_, i) => "0x" + (i + 1).toString(16).padStart(2, "0").repeat(20))];
  const at16 = full(sixteen);
  assert.match(words(at16), /That wallet is in sample_holder \(16 wallets\)\./);
  assert.match(words(at16), /That's more wallets than an identity can hold\./);
  assert.doesNotMatch(words(at16), /holds at most|of 16/);
  assert.ok(signOff(at16));
  const fifteen = full(sixteen.slice(0, 15));
  assert.doesNotMatch(words(fifteen), /more wallets than an identity can hold/);
});

test("a delegate typed with its checksum shows in lowercase; a broken one is refused", () => {
  const w = wallet(ME);
  const S = (delegate) => state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: ME, form: { useCase: "2", delegate, collection: "0x" + "88".repeat(20) } }) });
  assert.match(words(S(SUM)), /Delegate Your wallet shows it in lowercase: 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed/);
  assert.equal(signOff(S(SUM)), false);
  assert.match(words(S(OFF)), /One letter's case is wrong/);
  assert.ok(signOff(S(OFF)));
});

test("the identity's last wallet can't leave: said before Sign, with no fee and nothing to sign", () => {
  const w = wallet(ME);
  const S = state({ mine: ID({ wallets: [ME], primary: ME, anchor: ME }), path: "/identity/wallets/remove", idf: flowOf({ wallet: w, account: ME, target: ME }) });
  const t = words(S);
  assert.match(t, /Leaving 0x7a3f00000000000000000000000000000000c91e An identity keeps at least one wallet, so this one can't leave\./);
  assert.doesNotMatch(t, /Fee:|Check this in|leaves sample_holder/);
  assert.ok(signOff(S));
  // with two wallets it can, signed by itself
  const two = state({ mine: ID({ wallets: [ME, W2] }), path: "/identity/wallets/remove", idf: flowOf({ wallet: w, account: ME, target: ME }) });
  assert.equal(whatOf(two), "0x7a3f…c91e leaves sample_holder.");
  assert.equal(signOff(two), false);
  // another wallet connected can't sign it (only the wallet leaving)
  const other = state({ mine: ID({ wallets: [ME, W2] }), path: "/identity/wallets/remove", idf: flowOf({ wallet: wallet(W2), account: W2, target: ME }) });
  assert.ok(signOff(other));
});

test("every change says what will happen, then its fee, before Sign, and only once its input is valid", async () => {
  serve();
  tab.clear();
  const w = wallet(ME);
  const at = (path, o = {}) => state({ path, mine: "mine" in o ? o.mine : ID(), rv: o.rv, idf: flowOf({ wallet: w, account: ME, ...o.flow }) });
  const cases = [
    [at("/identity/handle", { flow: { form: { handle: "sample_holder_2" }, ask: known({ "h:sample_holder_2": { available: true, status: "free" } }) } }), "sample_holder becomes sample_holder_2."],
    [at("/identity/create", { mine: null, flow: { form: { handle: "sample_new" }, ask: known({ "h:sample_new": { available: true, status: "free" } }) } }), "A new identity, sample_new, with 0x7a3f…c91e as its first wallet."],
    [at("/identity/create", { mine: null }), "A new identity with 0x7a3f…c91e as its first wallet."],
    [at("/identity/wallets/remove", { flow: { target: ME } }), "0x7a3f…c91e leaves sample_holder."],
    [at("/identity/delegations/revoke", { flow: { target: { scope: "identity", holder: P, collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 3, allTokens: true, tokenId: Z, expired: false } } }), "The Airdrops delegation to 0x6c2a…19e7 ends for every wallet in this identity."],
    [at("/identity/fund", { flow: { form: { amt: "1.5" } } }), "1.50 $fake6529 goes from 0x7a3f…c91e to sample_holder's balance."],
    [at("/identity/fund", { flow: { form: { amt: "0.001" } } }), "0.001 $fake6529 goes from 0x7a3f…c91e to sample_holder's balance."],
    [at("/identity/wallets/add", { rv: FREE, flow: { form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null, ...CTL_OFF }) } }), "0x2e7d…4c19 joins sample_holder once both wallets sign."],
  ];
  for (const [S] of cases) view(S);
  await settle();
  for (const [S, what] of cases) {
    assert.equal(whatOf(S), what, S.path);
    const t = words(S);
    // the sentence, then the fee, then the wallet's card and Sign
    assert.ok(t.indexOf(what) >= 0 && t.indexOf(what) < t.indexOf("Fee: up to"), `${S.path}: what, then the fee`);
    assert.ok(t.indexOf("Fee: up to") < t.lastIndexOf("Sign with MetaMask"), `${S.path}: the fee before Sign`);
  }
  // not valid yet: no sentence
  assert.equal(whatOf(at("/identity/handle", { flow: { form: { handle: "ab" } } })), null);
  assert.equal(whatOf(at("/identity/fund", { flow: { form: { amt: "99" } } })), null, "more than the wallet holds with the fee");
  assert.equal(whatOf(at("/identity/wallets/add", { flow: { form: { wallet: W2 } } })), null, "already in the identity");
});

test("every check card says what the wallet opens with before its lines", async () => {
  serve();
  const w = wallet(ME);
  const S = state({ path: "/identity/handle", idf: flowOf({ wallet: w, account: ME, form: { handle: "sample_holder_2" }, ask: known({ "h:sample_holder_2": { available: true, status: "free" } }) }) });
  view(S);
  await settle();
  const cards = all(view(S).main, "div.checkcard");
  assert.ok(cards.length >= 1);
  for (const c of cards) assert.match(textOf(c), /^Check this in MetaMask MetaMask opens a Signature request from this page\. Under Message, find these lines\. Your wallet shows Means handle sample_holder_2/);
});

test("adding to the identity's balance: never more than the wallet holds with the fee", async () => {
  serve();
  const w = wallet(ME);
  // 5.00 held, the fee at most 0.64: 4.36 is the most
  const at = (amt) => state({ path: "/identity/fund", idf: flowOf({ wallet: w, account: ME, form: { amt } }) });
  const over = at("4.37"), fits = at("4.36");
  for (const S of [over, fits]) view(S);
  await settle();
  assert.match(words(over), /4\.37 plus the fee is more than this wallet holds\. The most you can add is 4\.36\./);
  assert.ok(signOff(over));
  assert.equal(signOff(fits), false);
});

// ---------------------------------------------------------------- send.js
const E = 10n ** 18n;
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const TO = "0x91c2000000000000000000000000000000004b2e";
const sendChain = () => ({ state: "live", network_id: NET, head: { height: 4710, slot: 4721, time: NOW }, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: [], transfer_estimate: "284000000000000000", transfer_most: "568000000000000000" } });
function sendState(o = {}) {
  const w = { calls: [], provider: { request: async () => [ME] }, info: { name: "MetaMask", uuid: "mm" } };
  return { session: { admin: true, mode: "node", network: "devnet" }, chain: sendChain(), awards: { account: ME, kind: "address", role: "signer", spendable: "21620810000000000000000", vesting: "0" }, send: { wallet: w, account: ME, phase: "idle", to: o.to || "", amt: o.amt || "", addr: o.addr || {}, msg: null, req: 0, mostSeen: null, checked: null } };
}
const sendPage = (S) => SD.sendPage(S, actions(), null);
const sendWords = (S) => textOf(sendPage(S).main);
const sendOff = (S) => all(sendPage(S).main, "button").find((b) => /Sign in MetaMask/.test(textOf(b))).hasAttribute("disabled");
const sendWhat = (S) => { const n = all(sendPage(S).main, "p").find((p) => p.getAttribute("data-what") !== null); return n ? textOf(n) : null; };

test("send: an amount past the balance with the fee at its highest is refused before Sign", () => {
  // 21,620.81 held; the fee at most 0.568: 21,620.242 is the most
  const over = sendState({ to: TO, amt: "21620.243" });
  assert.match(sendWords(over), /This wallet holds 21,620\.81\. This needs 21,620\.82 with the fee at its highest\./);
  assert.ok(sendOff(over));
  assert.equal(SD.sendModel(over).ready, false);
  const all_ = sendState({ to: TO, amt: "21620.81" });
  assert.ok(sendOff(all_), "the whole balance leaves nothing for the fee");
  const fits = sendState({ to: TO, amt: "21620.242" });
  assert.equal(SD.sendModel(fits).ready, true);
  assert.equal(sendOff(fits), false);
});

test("send: a recipient in mixed case passes only with its checksum, and shows in lowercase", () => {
  assert.deepEqual(SD.sendModel(sendState({ to: OFF })).toNote, ["bad", "One letter's case is wrong. Check the address where you copied it."]);
  const S = sendState({ to: SUM, amt: "10" });
  assert.equal(SD.sendModel(S).toLower, LOW);
  assert.match(sendWords(S), /Your wallet shows it in lowercase: 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed/);
  assert.equal(SD.sendModel(sendState({ to: TO })).toLower, null, "nothing more to show for lowercase");
});

test("send: what will happen in one sentence before Sign, once the form is valid, and what the wallet opens with", () => {
  const S = sendState({ to: TO, amt: "10000", addr: { [TO]: { own: false, last_sent: null, signed: true } } });
  assert.equal(sendWhat(S), "0x91c2…4b2e gets 10,000.00 $fake6529 from 0x7a3f…c91e.");
  const t = sendWords(S);
  assert.ok(t.indexOf("0x91c2…4b2e gets") < t.indexOf("Fee About 0.28, at most 0.57"), "the sentence, then the fee");
  assert.ok(t.indexOf("0x91c2…4b2e gets") < t.lastIndexOf("Sign in MetaMask"), "before Sign");
  assert.equal(sendWhat(sendState({ to: TO, amt: "0.000001" })), "0x91c2…4b2e gets 0.000001 $fake6529 from 0x7a3f…c91e.");
  assert.equal(sendWhat(sendState({ to: TO })), null, "no amount yet");
  assert.equal(sendWhat(sendState({ to: OFF, amt: "10" })), null);
  const card = textOf(all(sendPage(S).main, ".checkcard")[0]);
  assert.match(card, /^Two things to check in MetaMask MetaMask opens a Signature request from this page\. Under Message, find these lines\. 1?\.? ?amount reads/);
});

// ---------------------------------------------------------------- the stylesheet
test("app.css closes every block it opens, so Identity's styles apply at every width", async () => {
  // the day line's narrow-window block was left open, and every rule after
  // it (Identity's chips, check table, fee line) applied on phones only
  const { readFileSync } = await import("node:fs");
  const css = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  let depth = 0, low = 0;
  for (const c of css) { if (c === "{") depth++; else if (c === "}") { depth--; low = Math.min(low, depth); } }
  assert.equal(low, 0, "never closes more than it opened");
  assert.equal(depth, 0, "every block closed");
  // the chip rule sits at the top level
  const at = css.indexOf(".idchip {");
  let d = 0;
  for (const c of css.slice(0, at)) { if (c === "{") d++; else if (c === "}") d--; }
  assert.equal(d, 0, ".idchip is outside any @media block");
});

// ---------------------------------------------------------------- the hooks from Transactions and the records
test("Remove a wallet and Revoke a delegation act only on a choice made on Identity", () => {
  const w = wallet(W2);
  const rec = { scope: "identity", holder: P, collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 3, allTokens: true, tokenId: Z, expired: false };
  const at = (path, target) => state({ path, idf: flowOf({ wallet: w, account: W2, target }) });
  try {
    // opened from Identity's row: the choice stands
    globalThis.history = { state: { from: "/identity" } };
    assert.match(words(at("/identity/wallets/remove", W2)), /Leaving 0x5eed/);
    assert.match(words(at("/identity/delegations/revoke", rec)), /Use Airdrops/);
    // opened from anywhere else (Transactions): an earlier choice never comes back filled in
    globalThis.history = { state: { from: "/transactions" } };
    const S = at("/identity/wallets/remove", W2);
    assert.match(words(S), /Choose the wallet on Identity\./);
    assert.equal(S.idf.target, null);
    assert.match(words(at("/identity/delegations/revoke", rec)), /Choose the delegation on Identity\./);
  } finally { delete globalThis.history; }
});

test("Send: Cancel goes to Transactions; a sent transfer's page sits under Balance, Back goes there, and its ID links to Chain", () => {
  const S = sendState({ to: TO, amt: "10" });
  assert.ok(all(sendPage(S).main, "a").some((a) => a.getAttribute("href") === "/transactions" && textOf(a) === "Cancel"));
  const id = "0x" + "9d".repeat(32);
  const T2 = { ...S, sendTx: { [id]: { id, state: "waiting_for_block", counterparty: TO, amount: (10n * E).toString(), max_fee: "568000000000000000", height: null } } };
  const v = SD.sendPage(T2, actions(), id);
  assert.equal(v.tab, "account");
  assert.equal(v.top.on, "account");
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === `/chain/tx/${id}`), "linked before it is in a block too");
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/account" && textOf(a) === "Back to Balance"));
  assert.doesNotMatch(textOf(v.main), /Back to Awards/);
});
