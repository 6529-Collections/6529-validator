// Rule version 9's identity extras through Identity's change flow
// (assets/identity.js with assets/idextras.js): each screen's checks and
// words, what it does and its fee before Sign, the wallet's lines, and the
// draft checked against the request before any wallet sees it; Identity's
// sections; Add a delegation with the identity extras. Every
// identity, wallet and figure is made up.
//
//   node --test crates/node-ui/tools/idextrasflow9.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

installDom();
// each case its own browser: no number an earlier case's change holds
beforeEach(() => clearNonces());
const X = await import("../assets/identity.js");
const C = await import("../assets/chain.js");
// The ID a sent change is followed by: the digest of the typed data the
// wallet signed (the page's own), whatever the node answers.
const signedId = (w) => C.eip712Digest(JSON.parse(w.calls.filter(([m]) => m === "eth_signTypedData_v4").at(-1)[1][1])).toLowerCase();
const E = await import("../assets/idextras.js");
const TX = await import("../assets/transactions.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x2e7d000000000000000000000000000000004c19";
const MGR = "0x9b0e000000000000000000000000000000002f37";
const P = "0x" + "a1c4".repeat(16);
const PO = "0x" + "b7e2".repeat(16);
const ALL = "0x" + "88".repeat(20);
const MEMES = "0x33fd426905f149f8376e227d0c9d3340aad17af1";
const DAY = 86_400;
const TODAY = 20787; // Mon 30 Nov 2026
const NOW = (TODAY * DAY + 14 * 3600) * 1000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const NOW_S = NOW / 1000;
// real time too, not only turns: the page drafts a fee on a timer
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node's draft
const SMALL = (t) => /^u?int(8|16|32)$/.test(t);
const typedValue = (type, v) => (/^u?int\d+$/.test(type) ? (SMALL(type) ? Number(v) : String(v)) : type === "string" ? String(v ?? "") : String(v ?? "").toLowerCase());
function draftOf(req, change = (x) => x) {
  const spec = X.OPS[req.opType];
  const header = { ruleVersion: 9, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "220000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n])]));
  const fields = (list) => list.map(([name, type]) => ({ name, type }));
  const types = { EIP712Domain: fields([["name", "string"], ["version", "string"], ["salt", "bytes32"]]), [spec.primary]: fields([["header", "TxHeader"], ["body", `${spec.primary}Body`]]), TxHeader: fields(C.TX_HEADER), [`${spec.primary}Body`]: fields(spec.body) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  // the identity has nothing left of its own here, so its signing wallet pays (rule version 7's one payer)
  const feePayer = { kind: "wallet", account: req.signer };
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", feePayer, fee: { maxWork: "220000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 300 }, readAt: 57850 };
}

// ---------------------------------------------------------------- the chain and this identity
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES }, rule_version: 9 };
const NAMES = ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET"];
const RV9 = ["HANDLE_RELEASE", "IDENTITY_EXIT", "DELEGATION_MANAGER_SET", "DELEGATION_MANAGER_REVOKE", "DELEGATION_RENOUNCE"];
const OPS = (open = true) => ({ ruleVersion: open ? 9 : 8, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: [...NAMES, ...(open ? RV9 : [])].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const person = (principalId, handle, wallets, o = {}) => ({ principalId, kind: "person", status: "active", handle, anchor: wallets[0], primary: wallets[0], primarySource: "anchor", wallets, rep: { total: "900", raters: 3 }, nic: { total: "0", raters: 0 }, level: { level: 12, raw: "60900", rep: "900", tdh: "60000", tdhDay: TODAY }, mergedInto: null, ...o });
const ID = (o = {}) => person(P, "sample_holder", [ME, W2, W3], o);
const OTHER = person(PO, "sample_other", [OUT]);
const rec = (o) => ({ scope: "identity", holder: P, collection: ALL, delegate: MGR, useCase: 998, allTokens: true, tokenId: Z, expiry: String(NOW_S + 40 * DAY), expired: false, source: "set", setHeight: 100, ethBlock: null, logIndex: null, setBy: ME, ...o });
// this identity's manager MGR; sample_other made W2 its manager for The Memes; a delegation names W3
const DELEG = [rec({}), rec({ useCase: 2, delegate: OUT, expiry: String(NOW_S + 100 * DAY), setHeight: 90 })];
const XD = { [ME]: [], [W2]: [rec({ holder: PO, delegate: W2, collection: MEMES, expiry: String(NOW_S + 20 * DAY), setBy: OUT })], [W3]: [rec({ holder: PO, delegate: W3, useCase: 3, collection: MEMES, expiry: String(NOW_S + 50 * DAY), setBy: OUT })] };
const OTHER_RECORDS = [rec({ holder: PO, delegate: OUT, useCase: 2, collection: MEMES, setBy: OUT }), rec({ holder: PO, delegate: OUT, useCase: 4, collection: ALL, setBy: OUT }), rec({ holder: PO, delegate: OUT, useCase: 997, collection: MEMES })];
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const ASK = (o = {}) => known({ [`t:id:${PO}`]: OTHER, [`t:id:${P}`]: ID(), [`xh:${PO}`]: OTHER_RECORDS, [`b:${ME}`]: "3200000000000000000", [`b:${W2}`]: "3200000000000000000", [`b:${W3}`]: "3200000000000000000", ...o });
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  // a fresh tab: no change an earlier test sent is still on its way in it (pending.js)
  window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent");
  const w = o.wallet || wallet(o.account || ME);
  return { idPreMs: 0, path: o.path || E.RELEASE_PATH, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: o.ops || OPS(), membership: MB, mine: o.mine || ID(), mineFor: ME, balance: { available: "0", holdings: { identity: "0" } }, deleg: o.deleg || DELEG, wdeleg: {}, tx: {}, xd: o.xd || XD, released: o.released },
    idf: flowOf({ wallet: w, account: o.account || ME, form: o.form || {}, target: o.target || null, ask: o.ask || ASK() }) };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const signOff = (S) => all(view(S).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")).hasAttribute("disabled");
const press = (S, A, text) => { const b = all(view(S, A).main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
const signing = (txId) => {
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId, accepted: true } }];
};

// ---------------------------------------------------------------- the handle
test("Release your handle: typed again to confirm, what the cooldown means, then the checked draft", async () => {
  serve();
  signing("0x" + "7e".repeat(32));
  const w = wallet(ME);
  const S = state({ wallet: w });
  const A = actions();
  let t = words(S);
  assert.match(t, /^Release your handle\. Your identity gives up its handle\. For 30 days only your identity can take it back\./);
  assert.match(t, /Releasing sample_holder Only your identity can take it back, until .*\. After that anyone can claim it, and links to sample_holder will point at whoever does\. Your identity keeps its wallets, REP, NIC and TDH\. Type sample_holder to confirm/);
  assert.equal(signOff(S), true, "not until it is typed");
  S.idf.form.release = { confirm: "sample_holdr" };
  assert.match(words(S), /That isn't sample_holder\./);
  assert.equal(signOff(S), true);
  S.idf.form.release = { confirm: "@Sample_Holder" };
  view(S, A);
  await settle();
  t = words(S);
  assert.match(t, /sample_holder leaves your identity\. Only your identity can take sample_holder back, until Wed 30 Dec, 14:00 UTC\. After that anyone can claim it\. Fee: up to 0\.64 \$fake6529\. Paid by wallet 0x7a3f…c91e \(3\.20\)\./);
  assert.match(t, /Your wallet shows Means expectedCurrent sample_holder the handle you release/);
  assert.equal(signOff(S), false);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "HANDLE_RELEASE", principal: P, signer: ME, body: { expectedCurrent: "sample_holder" } });
  assert.equal(signsOf(w).length, 1);
  // followed by the change the page computed and the wallets signed, whatever the node answered
  const id = signedId(w);
  assert.equal(A.went, `/identity/tx/${id}`);
  S.path = A.went;
  S.idv.tx[id] = { status: "final", height: 57851 };
  assert.match(words(S), /^Handle released\. Signed In a block Block 57,851 Final Handle sample_holder Change ID/);
});

test("while it can still take back another name, a release or a rename says the name it gives up is gone for good (E14)", () => {
  const live = { handle: "old_name", reservedUntil: NOW + 20 * DAY * 1000 };
  const S = state({ mine: ID({ takeBack: live }), form: { release: { confirm: "sample_holder" } } });
  const t = words(S);
  assert.match(t, /Releasing sample_holder You can't take sample_holder back after this\. You can still take back old_name, until .*, and an identity can take back one name at a time\. Anyone can claim it after 30 days, and links to sample_holder will point at whoever does\./);
  assert.match(t, /sample_holder leaves your identity\. You can still take back old_name, so sample_holder can't be taken back: anyone can claim it after 30 days\./);
  // the rename says it too; without a right, the old name stays the identity's
  const free = { handle: "new_name", valid: true, available: true, status: "free" };
  const R = state({ path: "/identity/handle", mine: ID({ takeBack: live }), form: { handle: "new_name" }, ask: ASK({ [`hc:${P}`]: null, "h:new_name": free }) });
  assert.match(words(R), /You can still take back old_name, so sample_holder can't be taken back: anyone can claim it after 30 days\./);
  const N = state({ path: "/identity/handle", form: { handle: "new_name" }, ask: ASK({ [`hc:${P}`]: null, "h:new_name": free }) });
  assert.match(words(N), /Only your identity can take sample_holder back, until .*\. After that anyone can claim it\./);
});

test("Take your handle back: offered on Identity while the node names it, after a release or a rename, a stolen wallet's included", async () => {
  const tb = { handle: "sample_holder", reservedUntil: NOW + 29 * DAY * 1000 };
  // no handle now (released here, or by a stolen wallet: the node names it either way)
  const S = state({ path: "/identity", mine: ID({ handle: null, takeBack: tb }) });
  assert.match(words(S), /sample_holder is no longer your handle\. Only your identity can take it back, until .*\. Take it back/);
  const back = all(view(S).main, "a").find((x) => textOf(x) === "Take it back");
  assert.equal(back.getAttribute("href"), E.HANDLE_BACK_PATH);
  // after a rename: the old one
  assert.match(words(state({ path: "/identity", mine: ID({ handle: "new_name", takeBack: tb }) })), /sample_holder is no longer your handle\. Only your identity can take it back, until .*\. Take it back/);
  // the screen: HANDLE_CLAIM of that name; the one it has now goes to anyone
  serve();
  signing("0x" + "7c".repeat(32));
  const w = wallet(ME);
  const T = state({ path: E.HANDLE_BACK_PATH, wallet: w, mine: ID({ handle: "new_name", takeBack: tb }) });
  const A = actions();
  assert.match(words(T), /^Take your handle back\. A handle you released or renamed away from stays yours for 30 days\. .*Taking back sample_holder Taking it back uses your one take-back, so you can't take new_name back: anyone can claim it after 30 days\. new_name becomes sample_holder again\./);
  press(T, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "HANDLE_CLAIM", principal: P, signer: ME, body: { handle: "sample_holder", expectedCurrent: "new_name" } });
  // none when the node names none, or once it is over
  assert.doesNotMatch(words(state({ path: "/identity", mine: ID({ handle: null }) })), /take it back/i);
  assert.match(words(state({ path: E.HANDLE_BACK_PATH, mine: ID({ handle: null, takeBack: { ...tb, reservedUntil: NOW - 1 } }) })), /Your identity has no handle to take back now\./);
  // before the chain runs the identity extras, none of it
  assert.doesNotMatch(words(state({ path: "/identity", ops: OPS(false), mine: ID({ handle: null, takeBack: tb }) })), /take it back/i);
});

// ---------------------------------------------------------------- leaving
test("Leave this identity with the identity extras: the wallet signs as itself and pays its own fee", async () => {
  serve();
  signing("0x" + "7d".repeat(32));
  // Identity's Leave opens the exit screen with that wallet
  const I = state({ path: "/identity" });
  const A0 = actions();
  globalThis.history = { state: { from: "/identity" } };
  const leave = all(view(I, A0).main, "button").find((b) => /^Leave this identity/.test(b.getAttribute("aria-label") || ""));
  leave.click();
  assert.equal(A0.went, E.EXIT_PATH);
  assert.equal(I.idf.target, ME);
  const w = wallet(ME);
  const S = state({ path: E.EXIT_PATH, wallet: w, target: ME });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Leave this identity\. The wallet leaving signs this itself and pays its own fee\./);
  assert.match(t, /This wallet pays the fee from its own balance\. Your identity pays nothing and signs nothing\./);
  assert.match(t, /0x7a3f…c91e leaves sample_holder\. Fee: up to 0\.64 \$fake6529, from this wallet's balance \(3\.20\)\./);
  assert.match(t, /from ends …a1c4 sample_holder, the identity it leaves/);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "IDENTITY_EXIT", principal: null, signer: ME, body: { from: P } });
  assert.equal(signsOf(w).length, 1);
  // only that wallet signs; the last wallet never leaves
  const other = state({ path: E.EXIT_PATH, account: W2, target: ME });
  assert.match(words(other), /Only the wallet leaving, 0x7a3f…c91e, can sign this\./);
  assert.equal(signOff(other), true);
  const last = state({ path: E.EXIT_PATH, mine: ID({ wallets: [ME] }), target: ME });
  assert.match(words(last), /An identity keeps at least one wallet, so this one can't leave\./);
  assert.equal(signOff(last), true);
  delete globalThis.history;
});

test("Leave with signing rules: a wallet they list goes by their signers, one of the others first unless the rule needs it", () => {
  globalThis.history = { state: { from: "/identity" } };
  const ops = { ...OPS(), ops: [...OPS().ops, { name: "POLICY_SET" }] };
  const tree = (op, k, ms) => ({ op, ...(k ? { k } : {}), of: ms.map((m) => ({ op: "member", member: m })) });
  const rules = (policyTree, pending = null) => ({ shared: {}, wallets: {}, idFor: P, id: { account: P, kind: "identity", seq: "0", pending,
    policy: { version: 1, members: [ME, W2, W3].map((address, index) => ({ index, address })), recovery: false, rules: [{ class: "money", tree: tree("atLeast", 2, [0, 1, 2]), most: 2 }, { class: "policy", tree: policyTree, most: 2 }] } } });
  const at = (rv, o = {}) => { const S = state({ path: E.EXIT_PATH, ops, target: ME, ask: ASK({ ["hr:" + ME]: null, ["hr:" + W2]: null, ["hr:" + W3]: null }), ...o }); S.idv.wdeleg = { [ME]: [], [W2]: [], [W3]: [] }; S.rv = rv; return S; };
  // any 2 of the 3: the others can remove it, this wallet needn't sign
  const others = at(rules(tree("atLeast", 2, [0, 1, 2])));
  const A = actions();
  let t = words(others);
  assert.match(t, /This wallet is listed in the identity's signing rules\. It can leave only with the signers those rules ask for\. Another wallet the rule counts signs first, then the others it needs\. This wallet's signature isn't needed\. Remove it with those signers/);
  assert.equal(signOff(others), true);
  press(others, A, "Remove it with those signers");
  assert.equal(A.went, "/identity/rules/remove");
  assert.equal(others.rf.form.wallet, ME);
  // all of this wallet and another: it signs first, with as few others as the rule counts
  const self = at(rules(tree("all", null, [0, 1])));
  const B = actions();
  t = words(self);
  assert.match(t, /The rule for changing the wallets can't be met without this wallet\. This wallet signs first, then enough of the others the rules count\. Leave with those signers/);
  press(self, B, "Leave with those signers");
  assert.equal(B.went, "/identity/wallets/remove");
  assert.equal(self.idf.target, ME);
  // only a waiting change lists it: the others remove it
  const later = rules(tree("all", null, [1, 2]));
  later.id.policy.members = [W2, W3].map((address, index) => ({ index, address }));
  later.id.pending = { appliesAtMs: NOW + 86400000, policy: { members: [ME, W2, W3].map((address, index) => ({ index, address })), rules: [] } };
  assert.match(words(at(later)), /Another wallet the rule counts signs first/);
  // no rules, or a wallet they don't list: the one-tap exit
  assert.match(words(at({ shared: {}, wallets: {}, idFor: P, id: null })), /0x7a3f…c91e leaves sample_holder\./);
  const unlisted = rules(tree("atLeast", 2, [0, 1]));
  unlisted.id.policy.members = [W2, W3].map((address, index) => ({ index, address }));
  assert.match(words(at(unlisted)), /0x7a3f…c91e leaves sample_holder\./);
  // still reading: nothing to sign
  const reading = at({ shared: {}, wallets: {} });
  assert.match(words(reading), /Reading this identity's signing rules…/);
  assert.equal(signOff(reading), true);
  // the read failed: the one line every screen says then, nothing to sign
  const failed = at({ shared: {}, wallets: {}, idErr: P.toLowerCase() });
  assert.match(words(failed), /This page couldn't read your signing rules, so this wallet can't leave from here now\. It asks again in a moment\./);
  assert.equal(signOff(failed), true);
  delete globalThis.history;
});

test("a signing rule met without one wallet: member, all, any, at least k, and conditions that aren't signatures", () => {
  const m = (i) => ({ op: "member", member: i });
  assert.equal(E.metWithout({ op: "atLeast", k: 2, of: [m(0), m(1), m(2)] }, 0), true);
  assert.equal(E.metWithout({ op: "atLeast", k: 3, of: [m(0), m(1), m(2)] }, 0), false);
  assert.equal(E.metWithout({ op: "all", of: [m(0), m(1)] }, 1), false);
  assert.equal(E.metWithout({ op: "any", of: [m(0), m(1)] }, 1), true);
  assert.equal(E.metWithout(m(2), 2), false);
  assert.equal(E.metWithout({ op: "all", of: [m(0), { op: "delay", ms: "1" }] }, 1), true);
  assert.equal(E.listedIn(undefined, ME), "reading");
  assert.equal(E.listedIn(null, ME), "none");
});

// ---------------------------------------------------------------- managers
test("Appoint a delegation manager: one wallet, a collection chosen on purpose, an end date within a year", async () => {
  serve();
  signing("0x" + "7b".repeat(32));
  const w = wallet(ME);
  const S = state({ path: E.MANAGER_PATH, wallet: w, form: { manager: { delegate: MGR } } });
  const A = actions();
  let t = words(S);
  assert.match(t, /Choose one\. A manager of any collection can set delegations for all of them\./);
  assert.match(t, /Until 7 days 30 days 90 days A year A date Ends on Wed 30 Dec 2026\. A delegation lasts at most a year\./);
  assert.equal(signOff(S), true, "no collection yet");
  S.idf.form.manager.collection = MEMES;
  t = words(S);
  assert.match(t, /0x9b0e…2f37 can set and remove delegations for every wallet in sample_holder, in The Memes, until Wed 30 Dec 2026\. You can cancel it at any time\./);
  assert.match(t, /A manager can set and remove delegations such as minting and airdrops for you\. It can't add a primary address, give all rights, or name another manager\./);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "DELEGATION_SET", principal: P, signer: ME, body: { collection: MEMES, delegate: MGR, useCase: 998, allTokens: 1, tokenId: Z, expiry: String((TODAY + 30) * DAY) } });
  // past a year: refused before Sign
  const far = state({ path: E.MANAGER_PATH, form: { manager: { delegate: MGR, collection: MEMES, until: "date", date: "2027-12-02" } } });
  assert.match(words(far), /Pick Wed 1 Dec 2027 or earlier\. A delegation lasts at most a year\./);
  assert.equal(signOff(far), true);
});

test("Identity: managers with Cancel, the holders a wallet manages, and the delegations that name a wallet", () => {
  const S = state({ path: "/identity" });
  const A = actions();
  globalThis.history = { state: { from: "/identity" } };
  const t = words(S);
  assert.match(t, /Delegation managers Appoint a manager 0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027 · Every wallet You manage sample_other The Memes Add a delegation Remove one Until Sun 20 Dec 2026 · By your wallet 0x5eed…a1b2 Delegations that name you Airdrops from sample_other Refuse To your wallet 0x3c9e…71d4 · The Memes · Tue 19 Jan 2027 A manager can set delegations such as minting and airdrops\. It can never give all rights, choose your primary wallet or name another manager\. Cancel manager ends it at once\./);
  assert.doesNotMatch(t, /\b(2 to 16|998|997)\b/);
  // the managers are out of the general list
  const deleg = t.slice(t.lastIndexOf("Delegations Add a delegation"));
  assert.doesNotMatch(deleg, /Delegation Management/);
  assert.match(deleg, /Minting \/ Allowlist/);
  // Cancel is the 998 record's revoke
  all(view(S, A).main, "button").find((b) => b.getAttribute("aria-label") === "Cancel the manager 0x9b0e…2f37").click();
  assert.equal(A.went, "/identity/delegations/revoke");
  assert.equal(S.idf.target.useCase, 998);
  // a manager without an end date within a year appoints nobody: said so
  assert.match(words(state({ path: "/identity", deleg: [rec({ expiry: "64060588800", source: "set" })] })), /No end date within a year, so it manages nothing until you set it again/);
  // one imported from NFTDelegation never acts, whatever its end
  const imported = words(state({ path: "/identity", deleg: [rec({ expiry: "64060588800", source: "imported" }), rec({ delegate: OUT, source: "imported" })] }));
  assert.match(imported, /0x9b0e…2f37 Any collection Cancel manager Every wallet Brought over from the old delegation contract\. It can't act until you set it again\. 0x2e7d…4c19 Any collection Cancel manager Every wallet Brought over from the old delegation contract\. It can't act until you set it again\./);
  assert.doesNotMatch(imported, /No end date within a year/);
  delete globalThis.history;
});

// ---------------------------------------------------------------- managers and signing rules
// A manager can't act for a holder with signing rules: an identity's in
// force or waiting, or a wallet's own (the chain's 0x2122, field 2).
const RULED_OPS = { ...OPS(), ops: [...OPS().ops, { name: "POLICY_SET" }] };
const POLICY = { version: 1, members: [ME, W2].map((address, index) => ({ index, address })), recovery: false, rules: [{ class: "policy", tree: { op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] }, most: 2 }] };
const ownRv = (id) => ({ shared: {}, wallets: {}, idFor: P, id });
const ruledAt = (o, rv) => { const S = state({ ops: RULED_OPS, ...o }); S.rv = rv; return S; };

test("Appoint a manager with signing rules on: said plainly before Sign, and it may still appoint", async () => {
  const form = () => ({ manager: { delegate: MGR, collection: MEMES } });
  // rules in force
  const on = ruledAt({ path: E.MANAGER_PATH, form: form() }, ownRv({ account: P, policy: POLICY, pending: null }));
  let t = words(on);
  assert.match(t, /A manager can't act while your signing rules are on\./);
  assert.ok(t.indexOf("A manager can't act while your signing rules are on.") < t.indexOf("Sign with MetaMask"), "before Sign");
  assert.equal(signOff(on), false, "it may still appoint");
  // only a change waiting
  const waiting = ruledAt({ path: E.MANAGER_PATH, form: form() }, ownRv({ account: P, policy: null, pending: { kind: "change", appliesAtMs: String(NOW + 86400000), policy: POLICY } }));
  assert.match(words(waiting), /A manager can't act while your signing rules are on\./);
  // no rules: not said
  const none = ruledAt({ path: E.MANAGER_PATH, form: form() }, ownRv(null));
  assert.doesNotMatch(words(none), /can't act while your signing rules/);
  assert.equal(signOff(none), false);
  // the chain without signing rules: not said
  assert.doesNotMatch(words(state({ path: E.MANAGER_PATH, form: form() })), /can't act while your signing rules/);
  // still reading them: Sign waits
  const reading = ruledAt({ path: E.MANAGER_PATH, form: form() }, { shared: {}, wallets: {} });
  assert.match(words(reading), /Checking your signing rules…/);
  assert.equal(signOff(reading), true);
  // the read failed: said, and Sign stays off until it answers
  const failed = ruledAt({ path: E.MANAGER_PATH, form: form() }, { shared: {}, wallets: {}, idErr: P });
  assert.match(words(failed), /This page couldn't read your signing rules\. A manager can't act while they are on\. It asks again in a moment\./);
  assert.equal(signOff(failed), true);
});

test("Identity's managers: those that can't act while the holder's signing rules are on, and imported ones, are marked", () => {
  globalThis.history = { state: { from: "/identity" } };
  // the identity's rules in force: its appointment can't act
  const on = words(ruledAt({ path: "/identity", deleg: [rec({})] }, ownRv({ account: P, policy: POLICY, pending: null })));
  assert.match(on, /0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027 · Every wallet Can't act while your signing rules are on\./);
  // none: as before
  const off = words(ruledAt({ path: "/identity", deleg: [rec({})] }, ownRv(null)));
  assert.match(off, /0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027 · Every wallet/);
  assert.doesNotMatch(off, /Can't act/);
  // one wallet's appointment: that wallet's own rules decide
  const one = [rec({ scope: "wallet", holder: C.addressWord(W2) })];
  const walletRuled = ruledAt({ path: "/identity", deleg: one, ask: ASK({ ["hr:" + W2]: { wallet: W2, policy: { members: [] }, pending: null } }) }, ownRv(null));
  assert.match(words(walletRuled), /0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027 · Only 0x5eed…a1b2 Can't act while your signing rules are on\./);
  const walletFree = ruledAt({ path: "/identity", deleg: one, ask: ASK({ ["hr:" + W2]: null, ["hb:" + W2]: { wallet: W2, proven: true, boundTo: P } }) }, ownRv(null));
  assert.match(words(walletFree), /0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027 · Only 0x5eed…a1b2/);
  // its identity (this one) has rules: it can't act either
  const walletInRuled = ruledAt({ path: "/identity", deleg: one, ask: ASK({ ["hr:" + W2]: null, ["hb:" + W2]: { wallet: W2, proven: true, boundTo: P } }) }, ownRv({ account: P, policy: POLICY, pending: null }));
  assert.match(words(walletInRuled), /0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027 · Only 0x5eed…a1b2 Can't act while your signing rules are on\./);
  // imported: never acts, with or without rules
  assert.match(words(ruledAt({ path: "/identity", deleg: [rec({ source: "imported" })] }, ownRv({ account: P, policy: POLICY, pending: null }))), /Cancel manager Every wallet Brought over from the old delegation contract\. It can't act until you set it again\./);
  delete globalThis.history;
});

// The spec's "Protected holders: when it ends": leaving takes a wallet out
// from under its identity's signing rules, and the rules' last member
// leaving ends them; the managers that can act again are listed first.
test("Leave and Remove a wallet: the managers who can act for the wallet again once it leaves, each with Cancel", async () => {
  globalThis.history = { state: { from: "/identity" } };
  const RU = await import("../assets/rules.js");
  const m = (i) => ({ op: "member", member: i });
  const pol = (members, tree) => ({ version: 1, members: members.map((address, index) => ({ index, address })), recovery: false, rules: [{ class: "policy", tree, most: 1 }] });
  // this wallet's own appointments: one live; imported, ended, past the term and not a manager ones aren't listed
  const own = (o) => rec({ scope: "wallet", holder: C.addressWord(ME), setBy: ME, ...o });
  const WD = { [ME]: [own({}), own({ delegate: OUT, source: "imported" }), own({ delegate: W3, expired: true }), own({ delegate: W2, expiry: "64060588800" }), own({ delegate: OUT, useCase: 2 })] };
  const at = (path, policy, o = {}) => { const S = state({ path, ops: RULED_OPS, target: ME, ask: ASK({ ["hr:" + ME]: null }), ...o }); S.idv.wdeleg = WD; S.rv = ownRv(policy ? { account: P, policy, pending: null } : null); return S; };
  const FREED = /These managers can act for this wallet again once it leaves\. 0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027/;
  const others = pol([W2, W3], { op: "any", of: [m(0), m(1)] });
  // the rules list W2 and W3, not this wallet: it leaves by itself, and its manager can act again
  const S = at(E.EXIT_PATH, others);
  let t = words(S);
  assert.match(t, FREED);
  assert.doesNotMatch(t, /(0x2e7d…4c19|0x3c9e…71d4|0x5eed…a1b2) Any collection Cancel/, "only live appointments");
  assert.doesNotMatch(t, /act for your identity again/, "the rules stay");
  assert.ok(t.indexOf("These managers") < t.indexOf("Sign with MetaMask"), "before Sign");
  assert.equal(signOff(S), false, "it may still leave");
  // Cancel opens Revoke a delegation with that appointment chosen
  const A = actions();
  all(view(S, A).main, "button").find((b) => b.getAttribute("aria-label") === "Cancel the manager 0x9b0e…2f37").click();
  assert.equal(A.went, "/identity/delegations/revoke");
  assert.deepEqual([S.idf.target.scope, S.idf.target.delegate, S.idf.target.useCase], ["wallet", MGR, 998]);
  globalThis.history = { state: { from: E.EXIT_PATH } };
  S.path = "/identity/delegations/revoke";
  assert.match(words(S), /Revoke a delegation\..*Use Delegation Management/);
  globalThis.history = { state: { from: "/identity" } };
  // no rules: its leaving changes nothing for its managers
  assert.doesNotMatch(words(at(E.EXIT_PATH, null)), /These managers/);
  // its own wallet rules still protect it once it leaves
  assert.doesNotMatch(words(at(E.EXIT_PATH, others, { ask: ASK({ ["hr:" + ME]: { wallet: ME, policy: { members: [] }, pending: null } }) })), /These managers/);
  // until every read it needs has answered, Leave waits: Sign off, and what it waits for said
  const CHECKING = /Checking which managers this frees…/, UNSAID = /This validator didn't answer\. Try again in a moment\./;
  const unread = at(E.EXIT_PATH, others);
  unread.idv.wdeleg = {};
  assert.match(words(unread), CHECKING);
  assert.doesNotMatch(words(unread), /These managers/);
  assert.equal(signOff(unread), true);
  unread.idv.wdeleg = WD;
  assert.match(words(unread), FREED);
  assert.equal(signOff(unread), false, "then Sign");
  const asking = at(E.EXIT_PATH, others, { ask: ASK({}) });
  assert.match(words(asking), CHECKING);
  assert.equal(signOff(asking), true, "its own rules not read yet");
  for (const S2 of [at(E.EXIT_PATH, others, { ask: ASK({ ["hr:" + ME]: "?" }) }), (() => { const x = at(E.EXIT_PATH, others); x.idv.wdeleg = { [ME]: "?" }; return x; })()]) {
    assert.match(words(S2), UNSAID);
    assert.equal(signOff(S2), true);
  }
  // with no rules nothing is read and nothing waits
  const plain = at(E.EXIT_PATH, null, { ask: ASK({}) });
  plain.idv.wdeleg = {};
  assert.doesNotMatch(words(plain), /Checking which managers|These managers/);
  assert.equal(signOff(plain), false);
  // the rules' last member leaving ends them: the identity's own managers, and each other
  // wallet's of the identity without wallet rules of its own, each with Cancel
  const OTHERS = { ...WD, [W2]: [rec({ scope: "wallet", holder: C.addressWord(W2), delegate: OUT, setBy: W2 })], [W3]: [rec({ scope: "wallet", holder: C.addressWord(W3), delegate: OUT, setBy: W3 })] };
  const endsAt = (path, o = {}) => { const S2 = at(path, pol([ME], m(0)), { ask: ASK({ ["hr:" + ME]: null, ["hr:" + W2]: null, ["hr:" + W3]: { wallet: W3, policy: { members: [] }, pending: null } }), ...o }); S2.idv.wdeleg = OTHERS; return S2; };
  t = words(endsAt(E.EXIT_PATH));
  assert.match(t, /This wallet signs first/);
  assert.match(t, FREED);
  assert.match(t, /These managers can act for your identity again once its signing rules end\. 0x9b0e…2f37 Any collection Cancel manager Until Sat 9 Jan 2027/);
  assert.match(t, /These managers can act for 0x5eed…a1b2 again once the signing rules end\. 0x2e7d…4c19 Any collection Cancel manager Until Sat 9 Jan 2027/);
  assert.doesNotMatch(t, /act for 0x3c9e…71d4 again/, "its own wallet rules keep it");
  // another wallet's reads count too
  const otherUnread = endsAt(E.EXIT_PATH);
  otherUnread.idv.wdeleg = { ...OTHERS, [W2]: undefined };
  assert.match(words(otherUnread), CHECKING);
  assert.match(words(endsAt(E.EXIT_PATH, { ask: ASK({ ["hr:" + ME]: null, ["hr:" + W2]: "?", ["hr:" + W3]: null }) })), UNSAID);
  // Remove a wallet, signed by the wallet leaving: the same, and Sign waits the same; the
  // identity's and the other wallets' managers there are in the removal's own list
  // (rules.js managersNote), under the same words, and the card draws the wallet's own
  const rm = endsAt("/identity/wallets/remove");
  rm.rf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: MGR_ASK(), pre: null, path: null };
  t = words(rm);
  assert.match(t, FREED);
  assert.match(t, /act for your identity again once its signing rules end/);
  assert.match(t, /act for 0x5eed…a1b2 again once the signing rules end/);
  assert.doesNotMatch(t, /act for 0x3c9e…71d4 again/, "its own wallet rules keep it");
  rm.idv.wdeleg = { ...OTHERS, [W2]: "?" };
  assert.match(words(rm), UNSAID);
  assert.equal(signOff(rm), true);
  // the signing rules' Remove a wallet, for the wallet chosen
  const rr = at("/identity/rules/remove", pol([W2, ME], { op: "any", of: [m(0), m(1)] }), { account: W2 });
  rr.rf = { wallet: wallet(W2), account: W2, phase: "idle", msg: null, req: 0, form: { wallet: ME }, ask: {}, pre: null, path: "/identity/rules/remove" };
  t = textOf(RU.rulesPage(rr, actions()).main);
  assert.match(t, FREED);
  assert.doesNotMatch(t, /act for your identity again/);
  // ready once read: its fee is being drafted (the form's Sign then waits only on that)
  assert.match(t, /Fee: working it out…/);
  rr.idv.wdeleg = {};
  t = textOf(RU.rulesPage(rr, actions()).main);
  assert.match(t, CHECKING);
  assert.doesNotMatch(t, /Fee:/, "not ready while read");
  assert.ok(all(RU.rulesPage(rr, actions()).main, "button").find((b) => /^Sign with/.test(textOf(b))).hasAttribute("disabled"), "Sign off while read");
  delete globalThis.history;
});

// ---------------------------------------------------------------- one list
// On Leave and on the signing rules' Remove a wallet, the removal's own list
// (rules.js managersNote) revokes the identity's and the staying wallets'
// managers first; the card (idextras.js freedManagersCard, ownOnly) draws
// only the leaving wallet's own, each with Cancel. Its reads still hold
// Sign. idextras' own Leave screen keeps the whole card.
const MGR_ASK = () => known({
  [`mgr:${P}`]: [rec({})],
  [`mgr:${W2}`]: [rec({ scope: "wallet", holder: W2, delegate: OUT, setBy: W2 })],
  [`mgr:${W3}`]: [rec({ scope: "wallet", holder: W3, delegate: OUT, setBy: W3 })],
});
// ME, the rules' only member, leaves (or is removed): the rules end. ME's
// own appointment of MGR, W2's of OUT; W3's own wallet rules keep its OUT.
function oneList(path, o = {}) {
  const m0 = { op: "member", member: 0 };
  const policy = { version: 1, members: [{ index: 0, address: ME }], recovery: false, rules: [{ class: "policy", tree: m0, most: 1 }] };
  const S = state({ path, ops: RULED_OPS, target: ME, account: o.account || ME, ask: ASK({ ["hr:" + ME]: null, ["hr:" + W2]: null, ["hr:" + W3]: { wallet: W3, policy: { members: [] }, pending: null }, ...(o.ask || {}) }) });
  S.rv = ownRv({ account: P, policy, pending: null });
  S.idv.wdeleg = { [ME]: [rec({ scope: "wallet", holder: C.addressWord(ME), setBy: ME })], [W2]: [rec({ scope: "wallet", holder: C.addressWord(W2), delegate: OUT, setBy: W2 })], [W3]: [rec({ scope: "wallet", holder: C.addressWord(W3), delegate: OUT, setBy: W3 })] };
  S.rf = { wallet: o.account === W2 ? wallet(W2) : null, account: o.account || null, phase: "idle", msg: null, req: 0, form: { wallet: ME }, ask: o.mgr === undefined ? MGR_ASK() : o.mgr, pre: null, path };
  return S;
}
const leaveMain = (S) => view(S).main;
const rulesMain = async (S) => (await import("../assets/rules.js")).rulesPage(S, actions()).main;
const counts = (main) => ({
  revokes: all(main, "input").filter((x) => x.getAttribute("type") === "checkbox").map((x) => x.getAttribute("aria-label")),
  cancels: all(main, "button").map((x) => x.getAttribute("aria-label")).filter((x) => x && x.startsWith("Cancel the manager")),
});

test("one list on Leave and on the signing rules' Remove a wallet: each manager once, revoked first or, the wallet's own, with Cancel", async () => {
  globalThis.history = { state: { from: "/identity" } };
  for (const [name, main] of [["Leave", leaveMain(oneList("/identity/wallets/remove"))], ["the rules' Remove a wallet", await rulesMain(oneList("/identity/rules/remove", { account: W2 }))]]) {
    const t = textOf(main);
    const c = counts(main);
    // the identity's MGR and W2's OUT, each once, in the list that revokes them first
    assert.deepEqual(c.revokes, [`Revoke manager ${MGR}`, `Revoke manager ${OUT}`], name);
    // the leaving wallet's own MGR, once, on the card with Cancel; nothing of the identity's or W2's there
    assert.deepEqual(c.cancels, ["Cancel the manager 0x9b0e…2f37"], name);
    assert.equal(t.split("These managers can act for your identity again once its signing rules end.").length - 1, 1, `${name}: the identity's words once`);
    assert.equal(t.split("These managers can act for 0x5eed…a1b2 again once the signing rules end.").length - 1, 1, `${name}: W2's words once`);
    assert.equal(t.split("These managers can act for this wallet again once it leaves.").length - 1, 1, `${name}: the wallet's own once`);
    // W3's own wallet rules keep its manager from acting: in neither
    assert.doesNotMatch(t, /act for 0x3c9e…71d4 again/, name);
    assert.ok(!c.revokes.some((x) => x.includes(W3)), name);
  }
  delete globalThis.history;
});

test("one list: Sign stays off until every read answers, the card's and the list's, and says what it waits for", async () => {
  globalThis.history = { state: { from: "/identity" } };
  const CHECKING = /Checking which managers this frees…/, UNSAID = /This validator didn't answer\. Try again in a moment\./;
  // all answered: Sign waits only on its fee
  const ok = oneList("/identity/wallets/remove");
  assert.doesNotMatch(words(ok), CHECKING);
  // the card's read of a wallet's appointments not answered, or failed
  const unread = oneList("/identity/wallets/remove");
  unread.idv.wdeleg = { ...unread.idv.wdeleg, [W2]: undefined };
  assert.match(words(unread), CHECKING);
  assert.equal(signOff(unread), true);
  const failed = oneList("/identity/wallets/remove");
  failed.idv.wdeleg = { ...failed.idv.wdeleg, [W2]: "?" };
  assert.match(words(failed), UNSAID);
  assert.equal(signOff(failed), true);
  // the list's own reads: asked, or failed
  const asking = oneList("/identity/wallets/remove", { mgr: {} });
  assert.match(words(asking), /Reading the delegation managers this change would free…/);
  assert.equal(signOff(asking), true);
  const gone = oneList("/identity/wallets/remove", { mgr: known({ [`mgr:${P}`]: "?" }) });
  assert.match(words(gone), /couldn't read the delegation managers this change would free/);
  assert.equal(signOff(gone), true);
  // the rules' Remove a wallet the same
  const rr = oneList("/identity/rules/remove", { account: W2 });
  rr.idv.wdeleg = { ...rr.idv.wdeleg, [W2]: "?" };
  const main = await rulesMain(rr);
  assert.match(textOf(main), UNSAID);
  assert.ok(all(main, "button").find((b) => /^Sign with/.test(textOf(b))).hasAttribute("disabled"), "Sign off");
  delete globalThis.history;
});

test("one list: when only a waiting change ends the rules, Sign waits for each staying wallet's own rules read too", () => {
  globalThis.history = { state: { from: "/identity" } };
  // the rules in force name ME and W2; a waiting change names ME alone: the
  // card's own reads end there (its leaving ends no rules in force), so the
  // list's read of W2's wallet rules is what holds Sign
  const S = oneList("/identity/wallets/remove");
  const pol = (members) => ({ version: 1, members: members.map((address, index) => ({ index, address })), recovery: false, rules: [{ class: "policy", tree: { op: "member", member: 0 }, most: 1 }] });
  S.rv = ownRv({ account: P, policy: pol([ME, W2]), pending: { policy: pol([ME]), kind: "weakening", appliesAtMs: String(NOW + 3600000) } });
  // W2's read asked and not answered
  S.idf.ask["hr:" + W2] = { busy: true, value: undefined };
  let t = words(S);
  assert.match(t, /Reading the delegation managers this change would free…/);
  assert.equal(counts(view(S).main).revokes.length, 0, "no list before the read answers");
  assert.equal(signOff(S), true, "Sign off while W2's read is out");
  // W2's read failed
  S.idf.ask["hr:" + W2] = { at: Date.now(), value: "?" };
  t = words(S);
  assert.match(t, /This validator couldn't read the delegation managers this change would free, so nothing is offered to sign\./);
  assert.equal(signOff(S), true, "Sign off while W2's read failed");
  // answered, no wallet rules of its own: the list, W2's group included
  S.idf.ask["hr:" + W2] = { at: Date.now(), value: null };
  t = words(S);
  assert.doesNotMatch(t, /Reading the delegation managers|couldn't read the delegation managers/);
  assert.ok(counts(view(S).main).revokes.includes(`Revoke manager ${OUT}`), "W2's manager listed once W2's read answers");
  delete globalThis.history;
});

test("idextras' own Leave screen keeps the whole card: the wallet's own, the identity's and each other wallet's, each with Cancel", () => {
  globalThis.history = { state: { from: "/identity" } };
  const S = oneList(E.EXIT_PATH);
  const t = words(S);
  assert.match(t, /These managers can act for this wallet again once it leaves\. 0x9b0e…2f37 Any collection Cancel/);
  assert.match(t, /These managers can act for your identity again once its signing rules end\. 0x9b0e…2f37 Any collection Cancel/);
  assert.match(t, /These managers can act for 0x5eed…a1b2 again once the signing rules end\. 0x2e7d…4c19 Any collection Cancel/);
  assert.equal(counts(view(S).main).cancels.length, 3, "three appointments, each with Cancel");
  assert.equal(counts(view(S).main).revokes.length, 0, "no list of its own there");
  delete globalThis.history;
});

// A read the node didn't answer is "?" until one does, so Leave's wait ends
// in words; a 404 is none; an answer already held stays.
test("the delegation reads say when the node didn't answer, and keep what it said before", () => {
  const S = state({ path: "/identity" });
  S.idv.deleg = undefined;
  S.idv.wdeleg = { [W2]: [rec({})] };
  X.identityReads(S, (name, path, ms, apply, onErr) => {
    if (name === "id:deleg" || name === "id:wdeleg:" + ME || name === "id:wdeleg:" + W2) onErr({ status: 500 });
    if (name === "id:wdeleg:" + W3) onErr({ status: 404 });
  });
  assert.equal(S.idv.deleg, "?");
  assert.equal(S.idv.wdeleg[ME], "?");
  assert.equal(S.idv.wdeleg[W2].length, 1, "kept");
  assert.deepEqual(S.idv.wdeleg[W3], []);
  X.identityReads(S, (name, path, ms, apply, onErr) => { if (name === "id:deleg") onErr({ status: 404 }); });
  assert.equal(S.idv.deleg, null);
});

test("as a manager: a holder whose signing rules are on is checked before Sign, and Sign stays off", async () => {
  serve();
  const form = { managedSet: { delegate: OUT, useCase: "3", until: "7" } };
  const at = (path, hr, o = {}) => ruledAt({ path, account: W2, form: path === E.MANAGED_SET_PATH ? form : {}, ask: ASK(hr === undefined ? {} : { ["hr:" + PO]: hr }), ...o }, ownRv(null));
  const STOP = /This identity's signing rules stop managers from acting for it\./;
  // rules in force, or a change waiting: stopped
  for (const hr of [{ account: PO, policy: POLICY, pending: null }, { account: PO, policy: null, pending: { kind: "change", appliesAtMs: String(NOW + 1000), policy: POLICY } }]) {
    const S = at(E.MANAGED_SET_PATH, hr);
    const t = words(S);
    assert.match(t, STOP);
    assert.doesNotMatch(t, /As their manager you can set delegations/);
    assert.equal(signOff(S), true);
    const R = at(E.MANAGED_REVOKE_PATH, hr);
    assert.match(words(R), STOP);
    assert.equal(signOff(R), true);
  }
  assert.ok(!sent.some(([p]) => p.includes("/delegations/by-holder/")), "their delegations aren't asked for");
  assert.ok(!sent.some(([p]) => p.endsWith("/draft")), "no fee asked while stopped");
  // no rules (none in the record, or no record): the screen as before
  for (const hr of [{ account: PO, policy: null, pending: null }, null]) {
    const S = at(E.MANAGED_SET_PATH, hr);
    assert.doesNotMatch(words(S), STOP);
    assert.equal(signOff(S), false);
    assert.doesNotMatch(words(at(E.MANAGED_REVOKE_PATH, hr)), STOP);
  }
  // the chain without signing rules: nothing asked
  assert.equal(signOff(state({ path: E.MANAGED_SET_PATH, account: W2, form })), false);
  assert.ok(!sent.some(([p]) => p.includes("/policy/")));
  // asked of the node: its own path, Sign off until it answers
  const reading = at(E.MANAGED_SET_PATH, undefined);
  assert.match(words(reading), /Checking their signing rules…/);
  assert.equal(signOff(reading), true);
  assert.ok(sent.some(([p]) => p === "/api/v1/chain/id/policy/" + PO + "?at=head"));
  await settle();
  assert.equal(signOff(reading), false, "a 404: no rules");
  // the read failed: said, Sign off
  const failed = at(E.MANAGED_SET_PATH, "?");
  assert.match(words(failed), /This validator didn't say whether they have signing rules, so this can't be signed now\. Try again in a moment\./);
  assert.equal(signOff(failed), true);
  // a wallet holder: its own wallet rules (GET wallets/{w})
  const wxd = { [ME]: [], [W2]: [rec({ scope: "wallet", holder: C.addressWord(OUT), delegate: W2, collection: MEMES, expiry: String(NOW_S + 20 * DAY), setBy: OUT })], [W3]: [] };
  const wr = ruledAt({ path: E.MANAGED_SET_PATH, account: W2, form, xd: wxd, ask: ASK({ ["hr:" + OUT]: { wallet: OUT, policy: { members: [] }, pending: null } }) }, ownRv(null));
  assert.match(words(wr), /For wallet 0x2e7d…4c19 This wallet/);
  assert.match(words(wr), /This wallet's signing rules stop managers from acting for it\./);
  assert.equal(signOff(wr), true);
  const wfree = ruledAt({ path: E.MANAGED_SET_PATH, account: W2, form, xd: wxd }, ownRv(null));
  words(wfree);
  assert.ok(sent.some(([p]) => p === "/api/v1/chain/id/wallets/" + OUT + "?at=head"));
  assert.ok(sent.some(([p]) => p === "/api/v1/chain/id/policy/wallet/" + OUT + "?at=head"));
  // a wallet in an identity with signing rules (in force or waiting): stopped, said plainly
  const wform = { managedSet: { delegate: W3, useCase: "3", until: "7" } };
  const inId = (hr) => ruledAt({ path: E.MANAGED_SET_PATH, account: W2, form: wform, xd: wxd, ask: ASK({ ["hr:" + OUT]: null, ["hb:" + OUT]: { wallet: OUT, proven: true, boundTo: PO }, ["hr:" + PO]: hr }) }, ownRv(null));
  for (const hr of [{ account: PO, policy: POLICY, pending: null }, { account: PO, policy: null, pending: { kind: "change", appliesAtMs: String(NOW + 1000), policy: POLICY } }]) {
    const S = inId(hr);
    assert.match(words(S), /For wallet 0x2e7d…4c19 This wallet's identity has signing rules, so a manager can't act for it\./);
    assert.equal(signOff(S), true);
    const R = ruledAt({ path: E.MANAGED_REVOKE_PATH, account: W2, xd: wxd, ask: ASK({ ["hr:" + OUT]: null, ["hb:" + OUT]: { wallet: OUT, proven: true, boundTo: PO }, ["hr:" + PO]: hr }) }, ownRv(null));
    assert.match(words(R), /This wallet's identity has signing rules, so a manager can't act for it\./);
    assert.equal(signOff(R), true);
  }
  // its identity without rules, or a wallet in no identity: the screen as before
  for (const S of [inId({ account: PO, policy: null, pending: null }), inId(null),
    ruledAt({ path: E.MANAGED_SET_PATH, account: W2, form: wform, xd: wxd, ask: ASK({ ["hr:" + OUT]: null, ["hb:" + OUT]: { wallet: OUT, proven: false, boundTo: null } }) }, ownRv(null))]) {
    assert.doesNotMatch(words(S), /signing rules/);
    assert.equal(signOff(S), false);
  }
  // still asking where it is: Sign waits; the node didn't say: Sign off
  const asking = ruledAt({ path: E.MANAGED_SET_PATH, account: W2, form: wform, xd: wxd, ask: ASK({ ["hr:" + OUT]: null, ["hb:" + OUT]: { wallet: OUT, proven: true, boundTo: PO } }) }, ownRv(null));
  assert.match(words(asking), /Checking their signing rules…/);
  assert.equal(signOff(asking), true);
  const unsaid = ruledAt({ path: E.MANAGED_SET_PATH, account: W2, form: wform, xd: wxd, ask: ASK({ ["hr:" + OUT]: null, ["hb:" + OUT]: "?" }) }, ownRv(null));
  assert.match(words(unsaid), /This validator didn't say whether they have signing rules/);
  assert.equal(signOff(unsaid), true);
});

test("as a manager: set a delegation for the holder (uses 2 to 16), ending by the appointment, signed by the manager's wallet", async () => {
  serve();
  signing("0x" + "7a".repeat(32));
  const w = wallet(W2);
  const S = state({ path: E.MANAGED_SET_PATH, wallet: w, account: W2, form: { managedSet: { delegate: OUT, useCase: "3" } } });
  const A = actions();
  const t = words(S);
  assert.match(t, /^Set a delegation as a manager\./);
  assert.match(t, /For sample_other .*Collection The Memes .*As their manager you can set delegations such as minting and airdrops, ending by Sun 20 Dec 2026, when your appointment ends\. They show as set by you\./);
  assert.doesNotMatch(t, /\b2 to 16\b/);
  // the uses offered: 2 to 16 only
  const options = all(view(S).main, "option").map((o) => o.getAttribute("value")).filter(Boolean).map(Number);
  assert.deepEqual(options, [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  // 30 days would pass the appointment's end: a date before it
  assert.match(t, /Until 7 days A date/);
  S.idf.form.managedSet.until = "7";
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "DELEGATION_MANAGER_SET", principal: P, signer: W2, body: { scope: 1, holder: PO, collection: MEMES, delegate: OUT, useCase: 3, allTokens: 1, tokenId: Z, expiry: String((TODAY + 7) * DAY) } });
  // only the manager's wallet signs
  const other = state({ path: E.MANAGED_SET_PATH, account: ME, form: { managedSet: { delegate: OUT, useCase: "3", until: "7" } } });
  assert.match(words(other), /Only the manager's wallet, 0x5eed…a1b2, can sign this\./);
  assert.equal(signOff(other), true);
  // past the appointment
  const late = state({ path: E.MANAGED_SET_PATH, account: W2, form: { managedSet: { delegate: OUT, useCase: "3", until: "date", date: "2026-12-25" } } });
  assert.match(words(late), /Pick Sun 20 Dec 2026 or earlier, before the manager's own end\./);
});

test("as a manager: remove one of the holder's delegations in its collection, never a primary address or a manager", async () => {
  serve();
  signing("0x" + "79".repeat(32));
  const w = wallet(W2);
  const S = state({ path: E.MANAGED_REVOKE_PATH, wallet: w, account: W2 });
  const A = actions();
  const t = words(S);
  assert.match(t, /^Remove a delegation as a manager\./);
  // The Memes only (its appointment's collection), and no 997
  assert.match(t, /Minting \/ Allowlist To 0x2e7d…4c19, The Memes/);
  assert.doesNotMatch(t, /Voting|Primary Address/);
  S.idf.form.managedRevoke = { rec: JSON.stringify(E.recordKey(OTHER_RECORDS[0])) };
  assert.match(words(S), /The Minting \/ Allowlist delegation from sample_other to 0x2e7d…4c19 ends\./);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "DELEGATION_MANAGER_REVOKE", principal: P, signer: W2, body: { scope: 1, holder: PO, collection: MEMES, delegate: OUT, useCase: 2, allTokens: 1, tokenId: Z } });
});

test("Refuse a delegation that names you: signed by the wallet it names", async () => {
  serve();
  signing("0x" + "78".repeat(32));
  const w = wallet(W3);
  const S = state({ path: E.REFUSE_PATH, wallet: w, account: W3, target: { refuse: XD[W3][0] } });
  globalThis.history = { state: { from: "/identity" } };
  const A = actions();
  const t = words(S);
  assert.match(t, /^Refuse a delegation\. A delegation that names a wallet of yours ends\. That wallet signs\./);
  assert.match(t, /The Airdrops delegation from sample_other to 0x3c9e…71d4 ends\./);
  assert.match(t, /The one who set it can set it again, and you can refuse it again\./);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "DELEGATION_RENOUNCE", principal: P, signer: W3, body: { scope: 1, holder: PO, collection: MEMES, delegate: W3, useCase: 3, allTokens: 1, tokenId: Z } });
  const other = state({ path: E.REFUSE_PATH, account: ME, target: { refuse: XD[W3][0] } });
  assert.match(words(other), /Only the wallet it names, 0x3c9e…71d4, can refuse it\./);
  assert.equal(signOff(other), true);
  delete globalThis.history;
});

test("a draft that differs from the request never reaches the wallet", async () => {
  const body = { scope: 1, holder: PO, collection: MEMES, delegate: OUT, useCase: 3, allTokens: 1, tokenId: Z, expiry: String((TODAY + 7) * DAY) };
  const check = (draftBody) => { const d = draftOf({ opType: "DELEGATION_MANAGER_SET", principal: P, signer: W2, body: draftBody }); return X.checkIdentityDraft(d.typedData, { op: "DELEGATION_MANAGER_SET", body, principal: P, signer: W2, networkId: NET, txId: d.txId, maxFee: d.fee.maxFee, now: NOW }); };
  assert.deepEqual(check(body), []);
  for (const [k, v] of [["holder", P], ["useCase", 1], ["expiry", String((TODAY + 400) * DAY)], ["delegate", ME]]) assert.match(check({ ...body, [k]: v })[0] || "", new RegExp(`its ${k} isn't the one you chose`), k);
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf({ ...b, body: { from: PO } }) }];
  const S = state({ path: E.EXIT_PATH, wallet: w, target: ME });
  const A = actions();
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0, "the wallet never saw it");
  // the one sentence, the reason under Details
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.idf.why, "one of its details isn't the one you asked for");
});

// ---------------------------------------------------------------- Add a delegation with the identity extras
test("Add a delegation with the identity extras: a primary address is a wallet of this identity, covering every wallet; a manager by its own screen", () => {
  const form = (o) => ({ delegate: OUT, useCase: "2", collection: MEMES, ...o });
  const S = state({ path: "/identity/delegations/add", form: form({}) });
  assert.equal(signOff(S), false);
  // never a manager here: it has its own screen
  assert.ok(!all(view(S).main, "option").some((o) => o.getAttribute("value") === "998"));
  assert.ok(all(view(state({ path: "/identity/delegations/add", ops: OPS(false), form: form({}) })).main, "option").some((o) => o.getAttribute("value") === "998"));
  // 997: a wallet of this identity, every wallet
  const primary = state({ path: "/identity/delegations/add", form: form({ useCase: "997", delegate: OUT, covers: "wallet" }) });
  const t = words(primary);
  assert.match(t, /A primary address must be a wallet of this identity\./);
  assert.doesNotMatch(t, /Only 0x7a3f…c91e/);
  assert.equal(signOff(primary), true);
  assert.match(words(state({ path: "/identity/delegations/add", form: form({ useCase: "997", delegate: W2, covers: "wallet" }) })), /0x5eed…a1b2 becomes the primary wallet for every wallet in sample_holder/);
});

// ---------------------------------------------------------------- Transactions and Claim a handle
test("Transactions lists the extras in the Identity group while the chain runs them; a typed old handle says it's yours", () => {
  // GET ops with the extras' operations, or before them (DELEGATION_SET alone)
  const at = (extras, more = {}) => ({ idv: { ops: { ...more, ops: (extras ? ["HANDLE_RELEASE", "DELEGATION_SET", "DELEGATION_MANAGER_SET", "DELEGATION_MANAGER_REVOKE", "DELEGATION_RENOUNCE"] : ["DELEGATION_SET"]).map((name) => ({ name })) } } });
  const listed = (S2) => TX.pageGroups(S2, "$fake6529", X.hasScreen, { identity: P, v7: true, left: 0n }).find((g) => g.key === "identity").entries;
  const names = (S2) => listed(S2).map((e) => e.name);
  const open = names(at(true));
  for (const n of ["Release the handle", "Appoint a delegation manager", "Set a delegation as a manager", "Remove a delegation as a manager", "Refuse a delegation"]) assert.ok(open.includes(n), n);
  const entry = (n, S2 = at(true)) => listed(S2).find((e) => e.name === n);
  assert.equal(entry("Remove a delegation as a manager").line, "For someone who made a wallet of yours their manager. That wallet signs.");
  assert.equal(entry("Remove a delegation as a manager").route, E.MANAGED_REVOKE_PATH);
  // the release line names the chain's cooldown
  assert.equal(entry("Release the handle").line, "Gives up your identity's handle. Only your identity can take it back, for 30 days. A wallet in the identity signs.");
  assert.match(entry("Release the handle", at(true, { handleCooldownMs: 86_400_000 })).line, /for 1 day\./);
  for (const n of ["Release the handle", "Appoint a delegation manager", "Set a delegation as a manager", "Remove a delegation as a manager", "Refuse a delegation"]) assert.ok(!names(at(false)).includes(n), n);
  for (const p of E.EXTRAS_PATHS) assert.equal(X.hasScreen(p), true, p);
  const reserved = { handle: "sample_holder", valid: true, available: false, status: "reserved", principalId: P, since: NOW - 1000, reservedUntil: String(NOW + 29 * DAY * 1000) };
  const ask = ASK({ "h:sample_holder": reserved, [`hc:${P}`]: null });
  const S = state({ path: "/identity/handle", mine: ID({ handle: null, takeBack: { handle: "sample_holder", reservedUntil: NOW + 29 * DAY * 1000 } }), form: { handle: "sample_holder" }, ask });
  assert.match(words(S), /sample_holder is yours to take back, until /);
  // reserved but not this identity's take-back (E15): reserved, like any. The node shows a
  // reserved handle's holder only while that holder's take-back names it, else null; the page
  // reads the take-back from the identity (GET identities/{p} takeBack), never the handle's holder
  const anyone = ASK({ "h:sample_holder": { ...reserved, principalId: null }, ["hc:" + P]: null });
  assert.match(words(state({ path: "/identity/handle", mine: ID({ handle: null }), form: { handle: "sample_holder" }, ask: anyone })), /sample_holder is reserved\./);
  assert.match(words(state({ path: "/identity/handle", mine: ID({ handle: null, takeBack: { handle: "sample_holder", reservedUntil: NOW + 29 * DAY * 1000 } }), form: { handle: "sample_holder" }, ask: anyone })), /sample_holder is yours to take back, until /);
  const othersBack = ASK({ "h:sample_holder": { ...reserved, principalId: PO }, ["hc:" + P]: null });
  assert.match(words(state({ path: "/identity/handle", mine: ID({ handle: null }), form: { handle: "sample_holder" }, ask: othersBack })), /sample_holder is reserved\./);
  assert.equal(X.refusalWords({ data: { error: { message: "0x2123 DELEGATION_TERM" } } }), "The end date must be after today and within a year. A manager's must also be no later than its own end.");
  assert.equal(X.refusalWords({ data: { error: { message: "0x2212 POLICY_ON_MEMBER" } } }), "This wallet is listed in the identity's signing rules. It can leave only with the signers those rules ask for.");
});
