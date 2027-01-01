// Rule version 10 (Fri 4 Dec 2026), merging two identities
// (IDENTITY_MERGE 0x0113) and running more of a merge under way
// (IDENTITY_MERGE_STEP 0x0114; assets/identity.js). Before anything is
// signed: that it can't be undone, which identity stays and what moves,
// both identities, every wallet that signs, the money held at the start
// and who pays the fee; a vault or a short payer stops it. Then each
// wallet signs the same checked draft, held in sessionStorage under its
// txId, and it goes out once every one has. The finish screen, the banner
// and the records. Every identity and figure is made up.
//
//   node --test crates/node-ui/tools/merges10.test.mjs
//
// The made-up handles' at-signs are written \x40, and the made-up profile
// links and addresses built in code: the content check (scripts/scrub_check.py)
// takes no handle, profile link or e-mail address written out in the tree.

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

const { tab } = installDom();
const X = await import("../assets/identity.js");
const C = await import("../assets/chain.js");
// The ID a sent change is followed by: the digest of the typed data the
// wallet signed (the page's own), whatever the node answers.
const signedId = (w) => C.eip712Digest(JSON.parse(w.calls.filter(([m]) => m === "eth_signTypedData_v4").at(-1)[1][1])).toLowerCase();
const R = await import("../assets/records.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const Q1 = "0x3c9e0000000000000000000000000000000071d4";
const Q2 = "0x2e7d000000000000000000000000000000004c19";
const OUT = "0x1111111111111111111111111111111111111111";
const P = "0x" + "a1c4".repeat(16);
const Q = "0x" + "b7e2".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const TX = "0x" + "7e".repeat(32);
// real time too, not only turns: the page drafts a fee on a timer
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node's answers
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v) {
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  return String(v ?? "").toLowerCase();
}
// the draft as POST /v1/draft builds it; a merge's with its list of
// wallets (entry 0, the principal's other wallets as role 2, the other
// identity's as role 5, each ascending) and the money held at the start
const MERGE = { units: "72", unitFee: "400000000000000", reserve: "28800000000000000", payer: ME, maxUnits: 48 };
function draftOf(req, o = {}) {
  const spec = X.OPS[req.opType];
  const header = { ruleVersion: 10, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: Number(req.nonceLane ?? 0), nonce: String(req.nonce ?? 4), notBefore: String(NOW - 60000), expiresAt: String(NOW + (req.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "900000000000000000", maxWork: "3679100", tipPerRU: "0" };
  // a merge's maxUnits "max": the draft fills in the most that fit, 48 here
  // unless the test says fewer (o.units)
  const asked = { ...(req.body || {}) };
  if (req.opType === "IDENTITY_MERGE" && asked.maxUnits === "max") asked.maxUnits = o.units ?? 48;
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, asked[n])]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  const d = { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", fee: { maxWork: header.maxWork, worst: "600000000000000000", maxFee: header.maxFee, sizeBytes: 520 }, feePayer: req.principal ? { kind: "wallet", account: req.signer } : { kind: "wallet", account: req.signer }, readAt: 57850 };
  if (req.opType === "IDENTITY_MERGE") {
    const mine = req.cosigners ? [...req.cosigners].sort() : [ME, W2].filter((w) => w !== req.signer).sort();
    const theirs = req.mergeSources ? [...req.mergeSources].sort() : [Q1, Q2].sort();
    d.signatures = o.rows || [{ role: 0, keyType: 1, signer: req.signer }, ...mine.map((s) => ({ role: 2, keyType: 1, signer: s })), ...theirs.map((s) => ({ role: 5, keyType: 1, signer: s }))];
    d.merge = { ...MERGE, payer: req.signer, maxUnits: Number(asked.maxUnits) };
  }
  return d;
}

// ---------------------------------------------------------------- the screen's state
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 10, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS = (extra = ["IDENTITY_MERGE", "IDENTITY_MERGE_STEP"]) => ({ ruleVersion: 10, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "RATING_SET", ...extra].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: ME, primarySource: "anchor", wallets: [ME, W2], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 4, raw: "400", rep: "0", tdh: "400", tdhDay: 20777 }, mergedInto: null, merge: null, ...o });
const QID = (o = {}) => ({ principalId: Q, kind: "person", status: "active", handle: "sample_other", anchor: Q1, primary: Q1, primarySource: "anchor", wallets: [Q1, Q2], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 2, raw: "200", rep: "0", tdh: "200", tdhDay: 20777 }, mergedInto: null, merge: null, ...o });
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const ordinary = (ws) => Object.fromEntries(ws.map((w) => [`wk:${w}`, { address: w, is_contract: false }]));
const ASK = (o = {}) => known({ "t:handle:sample_other": QID(), ...ordinary([ME, W2, Q1, Q2]), [`b:${ME}`]: "2000000000000000000", ...o });
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
// a wallet app whose account the test switches, as a holder does in MetaMask
function walletApp(account, o = {}) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; if (o.refuse) throw Object.assign(new Error("no"), { code: 4001 }); return "0x" + w.account.slice(2, 4).repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  const w = o.wallet || walletApp(o.account || ME);
  return { idPreMs: 0, path: o.path || X.MERGE_PATH, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: o.ops || OPS(), membership: MB, mine: o.mine || ID(), mineFor: ME, balance: { available: "0" }, tx: {} },
    idf: flowOf({ wallet: w, account: o.account || ME, form: o.form || { who: "\x40sample_other" }, ask: o.ask || ASK() }) };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const button = (S, text, A) => all(view(S, A).main, "button").find((x) => textOf(x).includes(text));
const press = (S, A, text) => { const b = button(S, text, A); assert.ok(b && !b.hasAttribute("disabled"), `a button ${text}`); b.click(); };
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body, o.method || "GET"]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p.endsWith("/submit")).map(([, b]) => b);
// the background draft the screen asks for, ready (identity.js asked's key)
const REQ = (o = {}) => ({ opType: "IDENTITY_MERGE", principal: P, signer: ME, body: { from: Q, keepHandle: 0, maxUnits: "max" }, validForMs: 23 * 3600000, ...o });
const drafted = (req = REQ()) => ({ [`md:${JSON.stringify(req)}`]: draftOf(req) });

// ---------------------------------------------------------------- before anything is signed
test("before anything is signed: it can't be undone, which stays and what moves, both identities, who signs, the money held at the start, the fee", () => {
  const S = state({ ask: ASK(drafted()) });
  const t = words(S);
  assert.match(t, /^Merge two identities\. One identity stays\. The other one ends, and its wallets and ratings move to the one that stays\./);
  assert.match(t, /The other identity \x40sample_other, 2 wallets\. Which one stays \x40sample_holder stays \x40sample_other stays Its handle Keep \x40sample_holder Take \x40sample_other/);
  assert.match(t, /A merge can't be undone\. \x40sample_holder stays\. \x40sample_other ends, and its wallets and its ratings move to \x40sample_holder\. The handle \x40sample_other is released: after a wait, anyone can claim it\. You can't get it back\. Any \$fake6529 left in \x40sample_other itself goes to its main wallet, 0x3c9e…71d4\. Every wallet of both identities signs this change\. If one is lost, or can't sign in a browser, these identities can't merge yet\./);
  assert.match(t, /Stays \x40sample_holder · 2 wallets Ends \x40sample_other · 2 wallets 4 wallets sign: 0x7a3f…c91e \x40sample_holder 0x5eed…a1b2 \x40sample_holder 0x2e7d…4c19 \x40sample_other 0x3c9e…71d4 \x40sample_other/);
  // U x unitFee from the draft, from entry 0's wallet, and where what isn't used goes
  assert.match(t, /0\.0288 \$fake6529 is held from 0x7a3f…c91e at the start: 72 steps of work at 0\.0004 each, at most\. What the merge doesn't use goes back to that wallet\./);
  assert.match(t, /\x40sample_other merges into \x40sample_holder\. Fee: up to 0\.90 \$fake6529\. Paid by wallet 0x7a3f…c91e \(2\.00\)\./);
  assert.match(t, /Your wallet shows Means from ends …b7e2 \x40sample_other, the identity that ends keepHandle 0 the identity that stays keeps its own handle maxUnits 48 the most steps it runs now/);
  assert.match(t, /Start signing in MetaMask Cancel Nothing changes until every wallet signs\./);
  assert.equal(button(S, "Start signing in MetaMask").hasAttribute("disabled"), false);
  // the order: the warning before the facts, the facts before Sign
  assert.ok(t.indexOf("can't be undone") < t.indexOf("is held from") && t.indexOf("is held from") < t.indexOf("Start signing"));
});

test("which stays, and the handle: the other identity can stay, and the one that stays can take the other's handle", () => {
  const keepQ = REQ({ body: { from: Q, keepHandle: 1, maxUnits: "max" } });
  const S = state({ form: { who: "\x40sample_other", handle: "q" }, ask: ASK(drafted(keepQ)) });
  const t = words(S);
  assert.match(t, /A merge can't be undone\. \x40sample_holder stays\. \x40sample_other ends, and its wallets and its ratings move to \x40sample_holder\. \x40sample_holder takes the handle \x40sample_other\. The handle \x40sample_holder is released: after a wait, anyone can claim it\. You can't get it back\. Any \$fake6529 left in \x40sample_other itself goes to its main wallet, 0x3c9e…71d4\./);
  assert.match(t, /keepHandle 1 the identity that stays takes \x40sample_other/);
  // the other one stays: its wallet is entry 0 and puts the money down
  const other = REQ({ principal: Q, signer: Q1, body: { from: P, keepHandle: 0, maxUnits: "max" } });
  const S2 = state({ form: { who: "\x40sample_other", stays: "other" }, ask: ASK({ ...drafted(other), [`b:${Q1}`]: "5000000000000000000" }) });
  const t2 = words(S2);
  assert.match(t2, /\x40sample_other stays\. \x40sample_holder ends, and its wallets and its ratings move to \x40sample_other\. The handle \x40sample_holder is released: after a wait, anyone can claim it\. You can't get it back\. Any \$fake6529 left in \x40sample_holder itself goes to its main wallet, 0x7a3f…c91e\./);
  assert.match(t2, /is held from 0x3c9e…71d4 at the start/);
  assert.match(t2, /Not one of the wallets that sign\. After you start, switch in MetaMask to each of them\.|One of the wallets that sign\./);
  // no handle on either side: none released
  assert.equal(X.mergeWarning(ID({ handle: null }), QID({ handle: null }), 0), "A merge can't be undone. 0xa1c4…a1c4 stays. 0xb7e2…b7e2 ends, and its wallets and its ratings move to 0xa1c4…a1c4. Any $fake6529 left in 0xb7e2…b7e2 itself goes to its main wallet, 0x3c9e…71d4.");
  // the one that stays has none and takes the other's: none released
  assert.doesNotMatch(X.mergeWarning(ID({ handle: null }), QID(), 1), /released/);
});

test("the other identity, refused before Sign: nobody, this one, a shared account, one merging or under way, too many wallets", () => {
  const no = (who, ask, re, o = {}) => {
    const S = state({ form: { who }, ask: ASK(ask), ...o });
    assert.match(words(S), re, who);
    const b = button(S, "Start signing");
    assert.ok(!b || b.hasAttribute("disabled"), who);
  };
  no("\x40nobody_here", { "t:handle:nobody_here": false }, /No identity has the handle nobody_here\./);
  no("\x40sample_holder", { "t:handle:sample_holder": ID() }, /That's this identity\. Name the other one\./);
  no("\x40shared_one", { "t:handle:shared_one": QID({ kind: "shared" }) }, /That's a shared account\. Only a person's identities merge\./);
  no("\x40sample_other", { "t:handle:sample_other": QID({ status: "merging" }) }, /That identity can't merge now\./);
  no("\x40sample_other", { "t:handle:sample_other": QID({ merge: { from: Z, unitsLeft: "3", unitFee: "1", payer: Q1 } }) }, /A merge into that identity has started\. It has to finish first\./);
  const many = Array.from({ length: 15 }, (_, i) => "0x" + String(i + 10).padStart(40, "0"));
  // too many wallets together: by the chain's most where the node gives it
  // (GET ops maxWalletsPerIdentity, 16 or 4 as the rule set sets it)
  no("\x40sample_other", { "t:handle:sample_other": QID({ wallets: many }), ...ordinary(many) }, /Together they have 17 wallets\. An identity holds at most 16\./, { ops: { ...OPS(), maxWalletsPerIdentity: 16 } });
  const three = many.slice(0, 3);
  no("\x40sample_other", { "t:handle:sample_other": QID({ wallets: three }), ...ordinary(three) }, /Together they have 5 wallets\. An identity holds at most 4\./, { ops: { ...OPS(), maxWalletsPerIdentity: 4 } });
  // where it gives none: refused past 16, the most any
  // rule set allows, with no number said; 16 together still merge
  no("\x40sample_other", { "t:handle:sample_other": QID({ wallets: many }), ...ordinary(many) }, /Together they have 17 wallets\. That's more wallets than an identity can hold\./);
  assert.doesNotMatch(words(state({ form: { who: "\x40sample_other" }, ask: ASK({ "t:handle:sample_other": QID({ wallets: many }), ...ordinary(many) }) })), /holds at most|\b16\b/);
  const fourteen = many.slice(0, 14);
  assert.doesNotMatch(words(state({ form: { who: "\x40sample_other" }, ask: ASK({ "t:handle:sample_other": QID({ wallets: fourteen }), ...ordinary(fourteen) }) })), /Together they have|more wallets than/);
  no("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", {}, /One letter's case is wrong/);
  // this identity's own merge under way, and the chain's rules before 10
  assert.match(words(state({ mine: ID({ merge: { from: Q, unitsLeft: "9", unitFee: "1", payer: ME } }) })), /A merge into this identity has started\. Finish it before you start another\./);
  assert.match(words(state({ ops: OPS([]) })), /Merging opens with a chain update\./);
  // so does Finish a merge, opened by its address before the chain runs it
  assert.match(words(state({ path: X.MERGE_STEP_PATH, ops: OPS([]), mine: ID({ merge: { from: Q, unitsLeft: "9", unitFee: "1", payer: ME } }) })), /Merging opens with a chain update\./);
});

test("a vault, or a wallet the reserve can't come from, stops it before any wallet signs", () => {
  // a contract wallet, such as a Safe, can't sign on the chain yet
  const S = state({ ask: ASK({ ...drafted(), [`wk:${Q2}`]: { address: Q2, is_contract: true } }) });
  const t = words(S);
  assert.match(t, /0x2e7d…4c19 can't sign here: it is a vault, such as a Safe\. Vaults can't sign on the 6529 chain yet, so these identities can't merge yet\./);
  assert.doesNotMatch(t, /is held from|wallets sign:/, "nothing to sign: no draft");
  assert.equal(button(S, "Start signing in MetaMask").hasAttribute("disabled"), true);
  assert.ok(!Object.keys(S.idf.ask).some((k) => k.startsWith("md:") && S.idf.ask[k].busy), "no draft asked for");
  // entry 0's wallet holds less than the money held at the start and its fee
  const S2 = state({ ask: ASK({ ...drafted(), [`b:${ME}`]: "100000000000000000" }) });
  assert.match(words(S2), /0x7a3f…c91e holds 0\.10 \$fake6529, less than the 0\.6288 \$fake6529 this needs at the start\./);
  assert.equal(button(S2, "Start signing in MetaMask").hasAttribute("disabled"), true);
  // the node can't say what a wallet is: said, and not stopped
  const S3 = state({ ask: ASK({ ...drafted(), [`wk:${Q1}`]: null }) });
  assert.match(words(S3), /This validator couldn't check every wallet\. A vault, such as a Safe, can't sign yet\./);
  assert.equal(button(S3, "Start signing in MetaMask").hasAttribute("disabled"), false);
});

// ---------------------------------------------------------------- signing
test("signing: the checked draft held under its txId, each wallet in turn, sent once every one has signed, in the draft's order", async () => {
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  const S = state({ wallet: app, ask: ASK(drafted()) });
  const A = actions();
  press(S, A, "Start signing in MetaMask");
  await settle();
  // the signed draft asks the units the first draft filled in
  assert.deepEqual(drafts().at(-1), REQ({ body: { from: Q, keepHandle: 0, maxUnits: 48 } }));
  const d = draftOf(REQ());
  // held in this tab under the txId, the connected wallet's signature first
  const key = `validator.identity.merge.${d.txId}`;
  assert.equal(tab.getItem("validator.identity.merge"), d.txId);
  const held = JSON.parse(tab.getItem(key));
  assert.deepEqual(held.rows, [{ role: 0, signer: ME }, { role: 2, signer: W2 }, { role: 5, signer: Q2 }, { role: 5, signer: Q1 }]);
  assert.deepEqual(Object.keys(held.sigs), [ME]);
  assert.deepEqual(held.merge, MERGE);
  assert.equal(submits().length, 0);
  // the collecting screen: who has signed and who still has to
  let t = words(S);
  assert.match(t, /A merge can't be undone\. \x40sample_holder stays\. \x40sample_other ends, and its wallets and its ratings move to \x40sample_holder\. The handle \x40sample_other is released: after a wait, anyone can claim it\. You can't get it back\. Any \$fake6529 left in \x40sample_other itself goes to its main wallet, 0x3c9e…71d4\. 1 of 4 wallets have signed\. Every wallet can sign until/);
  assert.match(t, /0x7a3f…c91e Signed 0x5eed…a1b2 Needs to sign 0x2e7d…4c19 Needs to sign 0x3c9e…71d4 Needs to sign/);
  assert.match(t, /Next, switch in MetaMask to 0x5eed…a1b2 or one of the 2 others\./);
  // a reload of the page: the hold comes back from sessionStorage
  S.idf.mergeHold = null;
  assert.match(words(S), /1 of 4 wallets have signed/);
  // the next wallets, switched to in the wallet app, one by one
  for (const next of [W2, Q2]) {
    app.account = next;
    S.idf.account = next;
    press(S, A, `Sign with ${next.slice(0, 6)}`);
    await settle();
    assert.equal(submits().length, 0, "not before every wallet has signed");
  }
  assert.deepEqual(Object.keys(JSON.parse(tab.getItem(key)).sigs).sort(), [ME, W2, Q2].sort());
  assert.match(words(S), /3 of 4 wallets have signed/);
  // a wallet that doesn't sign this merge is told which one does
  app.account = OUT;
  S.idf.account = OUT;
  press(S, A, "Sign in MetaMask");
  await settle();
  assert.match(S.idf.msg, /^MetaMask is on 0x1111…1111, which doesn't need to sign\. Switch to 0x3c9e…71d4 in MetaMask, then sign again\.$/);
  // the last one: it goes out, every signature in the draft's order
  app.account = Q1;
  S.idf.account = Q1;
  press(S, A, "Sign with 0x3c9e");
  await settle();
  const sub = submits();
  assert.equal(sub.length, 1);
  assert.equal(sub[0].unsigned, d.unsigned);
  assert.deepEqual(sub[0].signatures.map((s) => [s.role, s.keyType, s.sig.slice(2, 6)]), [[0, 1, "7a7a"], [2, 1, "5e5e"], [5, 1, "2e2e"], [5, 1, "3c3c"]]);
  // followed by the change the page computed and the wallets signed, whatever the node answered
  const id = d.txId.toLowerCase();
  assert.equal(A.went, `/identity/tx/${id}`);
  assert.equal(tab.getItem("validator.identity.merge"), null, "the hold is dropped once sent");
  assert.equal(tab.getItem(key), null);
  // its page
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  assert.match(words(S), /^Merge started\. Signed In a block Block 57,851 Final Merge \x40sample_other into \x40sample_holder Change ID/);
  // one that fails in its block: only the fee was paid, by the wallet the
  // draft named (from rule version 7 the signing wallet, unless the
  // identity's leftover covers it), never "the identity's balance"
  S.idv.tx[id] = { txId: id, status: "failed", height: 57851, result: { name: "MERGE_RUNNING", feePaid: "500000000000000000" } };
  const failed = words(S);
  assert.match(failed, /Only the fee was paid: [\d.]+ \$fake6529 from wallet 0x7a3f…c91e, in block 57,851\./);
  assert.doesNotMatch(failed, /the identity's balance/);
});

test("the most steps the start runs: the draft's, as many as its wallets leave room for, and the signed draft asks those", async () => {
  serve();
  tab.clear(); clearNonces();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b, { units: 41 }) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  const S = state({ wallet: walletApp(ME), ask: ASK({ [`md:${JSON.stringify(REQ())}`]: draftOf(REQ(), { units: 41 }) }) });
  assert.match(words(S), /maxUnits 41 the most steps it runs now/);
  const A = actions();
  press(S, A, "Start signing in MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), REQ({ body: { from: Q, keepHandle: 0, maxUnits: 41 } }));
  // a draft from a node that doesn't fill it in: nothing to sign yet
  tab.clear(); clearNonces();
  const old = draftOf(REQ());
  delete old.merge.maxUnits;
  const S2 = state({ ask: ASK({ [`md:${JSON.stringify(REQ())}`]: old }) });
  const b = button(S2, "Start signing");
  assert.ok(!b || b.hasAttribute("disabled"), "nothing to sign yet");
});

test("a cancelled signature keeps the others; Start over drops the held draft", async () => {
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  const S = state({ wallet: app, ask: ASK(drafted()) });
  const A = actions();
  press(S, A, "Start signing in MetaMask");
  await settle();
  const refuse = walletApp(W2, { refuse: true });
  S.idf.wallet = refuse;
  S.idf.account = W2;
  press(S, A, "Sign with 0x5eed");
  await settle();
  assert.match(S.idf.msg, /^You cancelled in MetaMask\. The signatures so far are kept\.$/);
  assert.match(words(S), /1 of 4 wallets have signed/);
  press(S, A, "Start over");
  assert.equal(tab.getItem("validator.identity.merge"), null);
  assert.equal(S.idf.mergeHold, null);
  assert.match(words(S), /The other identity/);
});

test("a draft whose list of wallets isn't the merge's, or whose body differs, never reaches a wallet", async () => {
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  // entry 0 isn't the wallet asked for
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b, { rows: [{ role: 0, signer: W2 }, { role: 5, signer: Q1 }] }) }];
  const S = state({ wallet: app, ask: ASK(drafted()) });
  const A = actions();
  press(S, A, "Start signing in MetaMask");
  await settle();
  assert.equal(app.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
  // one sentence, the reason for Details
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.idf.why, "its list of wallets isn't the merge's");
  assert.equal(tab.getItem("validator.identity.merge"), null);
  // its body names another identity
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf({ ...b, body: { ...b.body, from: "0x" + "c3".repeat(32) } }) }];
  S.idf.phase = "idle";
  press(S, A, "Start signing in MetaMask");
  await settle();
  // one sentence, the reason for Details
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.idf.why, "one of its details isn't the one you asked for");
  assert.equal(app.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
});

test("the node's refusals of a merge in plain words", () => {
  const e = (message) => ({ status: 422, data: { error: { code: "inadmissible", message } } });
  assert.equal(X.refusalWords(e("0x2115 MERGE_NOT_ALL_SIGNED detail 512")), "Every wallet of both identities has to sign.");
  assert.equal(X.refusalWords(e("0x2114 MERGE_RUNNING field 1")), "One of these identities is already in a merge. Wait until it finishes.");
  assert.equal(X.refusalWords(e("0x2113 MERGE_OVER_CAP field 1")), "One of these identities gives more REP or NIC than its TDH covers. It has to give less first.");
  assert.equal(X.refusalWords(e("0x1007 INSUFFICIENT_BALANCE")), "The balance is too low.");
  // 0x2118 fails in a block: the failed card shows these words above the fee it paid
  const lent = "The identity that stays has granted some of its TDH as proxy TDH, and that TDH is in use. End that proxy TDH, or wait for it to end, before merging.";
  assert.equal(X.refusalWords(e("0x2118 MERGE_TDH_LENT")), lent);
  assert.equal(X.resultWords("MERGE_TDH_LENT"), lent);
});

// ---------------------------------------------------------------- finishing one
test("a merge under way: on Identity with the way to finish it; any wallet sends it at principal zero and pays its fee", async () => {
  serve();
  const under = ID({ merge: { from: Q, unitsLeft: "24", unitFee: "400000000000000", payer: ME } });
  const I0 = state({ path: "/identity", mine: under, ask: ASK({ [`t:id:${Q}`]: QID({ status: "merging", wallets: [] }) }) });
  assert.match(words(I0), /A merge into this identity has started\. Some of its steps are still to run\. Anyone can run them, for a fee\. Finish the merge/);
  assert.equal(all(view(I0).main, "a").find((a) => textOf(a) === "Finish the merge").getAttribute("href"), X.MERGE_STEP_PATH);
  const app = walletApp(OUT);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  const S = state({ path: X.MERGE_STEP_PATH, wallet: app, account: OUT, mine: under, ask: ASK({ [`t:id:${Q}`]: QID({ status: "merging", wallets: [] }), [`b:${OUT}`]: "3000000000000000000" }) });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Finish a merge\. Runs more of a merge that has started\. Anyone can send it\./);
  assert.match(t, /Merge \x40sample_other into \x40sample_holder Steps left At most 24 Anyone can send this\. It costs the sender a fee\. For each step it runs, 0\.0004 \$fake6529 of the money held at the start goes back to 0x7a3f…c91e, the wallet that started the merge\./);
  assert.match(t, /Up to 24 more steps of the merge run now\. Fee: up to 0\.90 \$fake6529, from this wallet's balance \(3\.00\)\./);
  assert.match(t, /Any wallet can send this\. It pays the fee\./);
  assert.match(t, /into ends …a1c4 your identity, the one that stays maxUnits 24 the most steps it runs/);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "IDENTITY_MERGE_STEP", principal: null, signer: OUT, body: { into: P, maxUnits: 24 } });
  assert.equal(submits().length, 1);
  // the change the page computed and the wallet signed, whatever the node answered
  const id = signedId(app);
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "final", height: 57900 };
  assert.match(words(S), /^More of the merge ran\. .* Merge \x40sample_other into \x40sample_holder Change ID/);
  // at most 48 steps at a time; none under way: nothing to send
  const big = state({ path: X.MERGE_STEP_PATH, mine: ID({ merge: { from: Q, unitsLeft: "300", unitFee: "1", payer: ME } }) });
  assert.match(words(big), /Up to 48 more steps of the merge run now\./);
  assert.match(words(state({ path: X.MERGE_STEP_PATH })), /No merge into this identity is under way\./);
});

test("the draft check knows both operations' bodies, and the step's principal may be none", () => {
  const body = { from: Q, keepHandle: 1, maxUnits: 48 };
  const check = (b, o = {}) => {
    const d = draftOf({ opType: "IDENTITY_MERGE", principal: P, signer: ME, body: b, validForMs: 23 * 3600000 });
    return X.checkIdentityDraft(d.typedData, { op: "IDENTITY_MERGE", body, principal: P, signer: ME, networkId: NET, txId: d.txId, maxFee: d.fee.maxFee, now: NOW, validMs: 23 * 3600000, ...o });
  };
  assert.deepEqual(check(body), []);
  for (const [f, v] of [["from", "0x" + "c3".repeat(32)], ["keepHandle", 0], ["maxUnits", 47]]) assert.match(check({ ...body, [f]: v })[0], new RegExp(`its ${f} isn't the one you chose`));
  const step = draftOf({ opType: "IDENTITY_MERGE_STEP", principal: null, signer: OUT, body: { into: P, maxUnits: 5 } });
  assert.deepEqual(X.checkIdentityDraft(step.typedData, { op: "IDENTITY_MERGE_STEP", body: { into: P, maxUnits: 5 }, principal: null, signer: OUT, networkId: NET, txId: step.txId, maxFee: step.fee.maxFee, now: NOW }), []);
  assert.deepEqual(X.OPS.IDENTITY_MERGE_STEP, { op: 0x0114, primary: "IdentityMergeStep", body: [["into", "bytes32"], ["maxUnits", "uint16"]] });
});

// ---------------------------------------------------------------- the records
test("a merge's records: who it took in, every wallet of both signing, and the step's identity, with the you forms", () => {
  const ctx = { unit: "$fake6529", mine: (a, own) => own === true || a === ME, name: (a) => (a === P ? { handle: "sample_holder", kind: "identity" } : a === Q ? { handle: "sample_other", kind: "identity" } : null) };
  const t = (o) => ({ id: TX, kind: "0x0113", from: P, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 9 }, result: { ok: true }, ...o });
  const said = (x) => R.sentence(R.txRecord(x, ctx), ctx);
  const op = { type: "identity_merge", merge: Z, into: P, from: Q, handles: "kept", max_units: 48 };
  assert.equal(said(t({ op })), "\x40sample_holder started merging identity \x40sample_other into its own.");
  assert.equal(said(t({ op, own: "out" })), "You started merging identity \x40sample_other into your own.");
  assert.equal(said(t({ op, own: "out", state: "failed", result: { ok: false } })), "You tried to start merging identity \x40sample_other into your own.");
  assert.equal(said(t({})), "\x40sample_holder started merging another identity into its own.");
  assert.equal(R.signerText(R.txRecord(t({ op }), ctx), ctx), "For identity \x40sample_holder, and by every wallet of both identities");
  assert.equal(R.txRecord(t({ op }), ctx).label, "Merge");
  const s = (o) => t({ kind: "0x0114", from: OUT, op: { type: "identity_merge_step", into: P, max_units: 48 }, ...o });
  assert.equal(said(s()), "0x1111…1111 helped finish the merge into identity \x40sample_holder.");
  assert.equal(said(s({ from: ME, own: "out" })), "You helped finish the merge into identity \x40sample_holder.");
  assert.equal(said(s({ op: { type: "identity_merge_step", into: P, max_units: 48 }, from: OUT, state: "waiting_for_block", block: null, result: null })), "0x1111…1111 asked to help finish the merge into identity \x40sample_holder.");
  // the identity merged into is this computer's: your identity
  const mine = { ...ctx, mine: (a, own) => own === true || a === P };
  assert.equal(R.sentence(R.txRecord(s(), mine), mine), "0x1111…1111 helped finish the merge into your identity.");
  assert.equal(said(s({ op: null })), "0x1111…1111 helped finish a merge.");
});

test("the words: identity, never profile or principal; no codes, no filler, no exclamation marks", () => {
  const shown = [words(state({ ask: ASK(drafted()) })), words(state({ path: X.MERGE_STEP_PATH, mine: ID({ merge: { from: Q, unitsLeft: "9", unitFee: "1", payer: ME } }) }))].join(" ");
  const outside = shown.replace(/Check this in MetaMask.*?(?=Sign with|Start signing|$)/g, "");
  assert.doesNotMatch(outside, /\bprofile\b|\bprincipal\b|\bunits?\b|reserve|0x0113|0x0114/i);
  assert.doesNotMatch(shown, /!|seamless|robust|leverage|unlock|journey/i);
});

// ---------------------------------------------------------------- a side under an identity policy
// The identity read's policy (chain-api reads.rs policy_of): its members and
// its POLICY rule as a tree.
const Q3 = "0x4d1a00000000000000000000000000000000e5f6";
const TWO_OF_THREE = { seq: 0, members: [Q1, Q2, Q3], signs: { atLeast: 2, of: [{ wallet: Q1 }, { wallet: Q2 }, { wallet: Q3 }] } };
const POLICY_Q = QID({ wallets: [Q1, Q2, Q3], policy: TWO_OF_THREE });

test("a side under an identity policy: its rule in words, the wallets the person picks, and only those in the draft", async () => {
  // q's rule takes 2 of its 3 wallets: at first the first two, named in
  // the draft as mergeSources; p, with no policy, signs with every wallet
  const req = REQ({ mergeSources: [Q2, Q1] });
  const S = state({ ask: ASK({ "t:handle:sample_other": POLICY_Q, ...ordinary([Q3]), ...drafted(req) }) });
  let t = words(S);
  assert.match(t, /Every wallet of \x40sample_holder signs\. The wallets you pick for \x40sample_other sign, as its rule says\. If one that has to sign is lost, or can't sign in a browser, these identities can't merge yet\./);
  assert.match(t, /Who signs for \x40sample_other Its rule: 2 of 3 wallets 0x3c9e…71d4 0x2e7d…4c19 0x4d1a…e5f6 These 2 wallets sign for \x40sample_other\./);
  assert.match(t, /4 wallets sign: 0x7a3f…c91e \x40sample_holder 0x5eed…a1b2 \x40sample_holder 0x2e7d…4c19 \x40sample_other 0x3c9e…71d4 \x40sample_other/);
  assert.equal(button(S, "Start signing in MetaMask").hasAttribute("disabled"), false);
  // a third: more than its rule takes, so no draft and no Sign
  const chip = (w) => all(view(S).main, "button.idchip").find((b) => textOf(b) === w);
  chip("0x4d1a…e5f6").click();
  t = words(S);
  assert.match(t, /Pick only 2\. Its rule takes no more\./);
  assert.doesNotMatch(t, /wallets sign:/);
  assert.equal(button(S, "Start signing in MetaMask").hasAttribute("disabled"), true);
  // one fewer: the rule's 2 again, the draft asked with those two
  chip("0x3c9e…71d4").click();
  assert.deepEqual(S.idf.form.sign[Q], [Q2, Q3]);
  assert.match(words(S), /These 2 wallets sign for \x40sample_other\./);
  assert.ok(Object.keys(S.idf.ask).some((k) => k === `md:${JSON.stringify(REQ({ mergeSources: [Q2, Q3] }))}`), "the draft asked with the picked wallets");
  // and one alone is too few
  chip("0x2e7d…4c19").click();
  assert.match(words(S), /Pick 1 more\./);
});

test("p's side under a policy: entry 0 one of the wallets picked for it, the others as cosigners", () => {
  // p's rule: either wallet; the connected one signs alone, no cosigners
  const anyOf = { seq: 2, members: [ME, W2], signs: { any: [{ wallet: ME }, { wallet: W2 }] } };
  const req = REQ({ cosigners: [] });
  const S = state({ mine: ID({ policy: anyOf }), ask: ASK(drafted(req)) });
  const t = words(S);
  assert.match(t, /Who signs for \x40sample_holder Its rule: 1 of 2 wallets 0x7a3f…c91e 0x5eed…a1b2 This wallet signs for \x40sample_holder\./);
  assert.match(t, /3 wallets sign: 0x7a3f…c91e \x40sample_holder 0x2e7d…4c19 \x40sample_other 0x3c9e…71d4 \x40sample_other/);
  // W2 picked instead: it is entry 0, and the connected wallet signs nothing
  S.idf.form.sign = { [P]: [W2] };
  view(S);
  assert.ok(Object.keys(S.idf.ask).some((k) => k === `md:${JSON.stringify(REQ({ signer: W2, cosigners: [] }))}`), "entry 0 the picked wallet");
});

test("a draft whose list for a policy side isn't the wallets picked never reaches a wallet", async () => {
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  const req = REQ({ mergeSources: [Q2, Q1] });
  // the node answers with all three of q's wallets
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf({ ...b, mergeSources: [Q1, Q2, Q3] }) }];
  const S = state({ wallet: app, ask: ASK({ "t:handle:sample_other": POLICY_Q, ...ordinary([Q3]), ...drafted(req) }) });
  const A = actions();
  press(S, A, "Start signing in MetaMask");
  await settle();
  // (an earlier test's background draft may land here too: the start's is the one with q's list)
  assert.ok(drafts().some((b) => JSON.stringify(b.mergeSources) === JSON.stringify([Q2, Q1])), "the start asked with the picked wallets");
  // one sentence, the reason for Details
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.idf.why, "its list of wallets isn't the merge's");
  assert.equal(app.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
});

test("a rule in words, met, needed whole, and a set it takes", () => {
  const A1 = "0x" + "a1".repeat(20), B1 = "0x" + "b1".repeat(20), C1 = "0x" + "c1".repeat(20);
  const nested = { atLeast: 2, of: [{ wallet: A1 }, { any: [{ wallet: B1 }, { wallet: C1 }] }] };
  assert.equal(X.ruleWords({ members: [A1, B1, C1], signs: nested }), "its own rule over 3 wallets");
  assert.equal(X.ruleWords({ members: [A1, B1, C1], signs: { all: [{ wallet: A1 }, { wallet: B1 }, { wallet: C1 }] } }), "all 3 wallets");
  assert.equal(X.ruleWords({ members: [A1], signs: { wallet: A1 } }), "1 wallet");
  assert.equal(X.ruleMet(nested, new Set([A1, C1])), true);
  assert.equal(X.ruleMet(nested, new Set([B1, C1])), false);
  assert.equal(X.ruleNeedsAll(nested, new Set([A1, B1, C1])), false, "B1 or C1 is spare");
  assert.equal(X.ruleNeedsAll(nested, new Set([A1, B1])), true);
  // the ones to keep first stay: C1 before B1
  assert.deepEqual(X.ruleSet(nested, [C1, B1, A1]), [C1, A1]);
  assert.equal(X.ruleSet(nested, [B1, C1]), null, "no set without A1");
});

// ---------------------------------------------------------------- a wallet's own rules (rule version 10 under wallet rules)
// Each wallet after the first signs with its own key; one with its own
// rules in force takes part only when that key alone meets their POLICY
// part (else 0x0205 or 0x2212, refused at no cost). The page reads each
// wallet's rules as the wallet screens do (wr:, wallet-api.js readWallet).
const OPS_WALLET_RULES = () => OPS(["IDENTITY_MERGE", "IDENTITY_MERGE_STEP", "POLICY_SET", "WALLET_LOCK"]);
const KEY2 = "0x9d0c000000000000000000000000000000003e5a";
const node = (op, inputs, arg) => ({ class: 2, op, inputs, arg });
// W2's rules: W2 and KEY2 as members; POLICY as given
const rulesOf = (policyNodes, o = {}) => ({ known: true, address: W2, balance: "0", lock: null, pending: null, ...o,
  policy: { version: 2, members: [W2, KEY2].map((a, index) => ({ index, kind: 1, id: C.addressWord(a), address: a })), nodes: policyNodes } });
const BOTH = rulesOf([node(1, [], "0x00"), node(1, [], "0x01"), node(2, [0, 1], "0x")]);
const W2_ALONE = rulesOf([node(1, [], "0x00"), node(1, [], "0x01"), node(3, [0, 1], "0x")]);
const NONE = (a) => ({ known: true, address: a, balance: "0", policy: null, lock: null, pending: null });
const ownRules = (w2) => ({ [`wr:${W2}`]: w2, [`wr:${Q1}`]: NONE(Q1), [`wr:${Q2}`]: NONE(Q2) });

test("a later wallet whose own rules need two keys stops the merge before any draft; one its own key meets goes ahead", async () => {
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  let S = state({ wallet: app, ops: OPS_WALLET_RULES(), ask: ASK(ownRules(BOTH)) });
  let t = words(S);
  await settle();
  t = words(S);
  assert.match(t, /0x5eed…a1b2 has its own signing rules, and its key alone can't approve this merge\. Nothing was sent\./);
  assert.equal(drafts().length, 0, "nothing drafted");
  assert.equal(button(S, "Start signing in MetaMask").hasAttribute("disabled"), true);
  assert.equal(app.calls.length, 0, "no wallet asked");
  // W2's own key alone meets its rules: drafted and ready, as before
  serve();
  S = state({ wallet: app, ops: OPS_WALLET_RULES(), ask: ASK({ ...ownRules(W2_ALONE), ...drafted() }) });
  t = words(S);
  assert.doesNotMatch(t, /has its own signing rules/);
  assert.match(t, /4 wallets sign:/);
  assert.equal(button(S, "Start signing in MetaMask").hasAttribute("disabled"), false);
  // not a member of its own rules, or a helper: the same words
  const notMember = rulesOf([node(1, [], "0x01")], {});
  notMember.policy.members = [KEY2, OUT].map((a, index) => ({ index, kind: 1, id: C.addressWord(a), address: a }));
  S = state({ wallet: app, ops: OPS_WALLET_RULES(), ask: ASK({ ...ownRules(notMember), ...drafted() }) });
  assert.match(words(S), /0x5eed…a1b2 has its own signing rules, and its key alone can't approve this merge\. Nothing was sent\./);
  const helper = rulesOf([node(1, [], "0x00")]);
  helper.policy.members[0].kind = 3;
  S = state({ wallet: app, ops: OPS_WALLET_RULES(), ask: ASK({ ...ownRules(helper), ...drafted() }) });
  assert.match(words(S), /0x5eed…a1b2 has its own signing rules, and its key alone can't approve this merge\./);
  // locked: this page doesn't ask it to approve a merge, and says where its
  // lock ends: on the computer that holds it, or Wallet's lock page here
  const LOCKED = ASK({ ...ownRules({ ...W2_ALONE, lock: { locker: KEY2, confirmed: true, sinceMs: NOW - 1000, lapseAtMs: null } }), ...drafted() });
  S = state({ wallet: app, ops: OPS_WALLET_RULES(), ask: LOCKED });
  assert.match(words(S), /0x5eed…a1b2 is locked\. If this merge is yours, end its lock first, under Wallet on the computer that holds it\. Nothing was sent\./);
  assert.equal(button(S, "Start signing in MetaMask").hasAttribute("disabled"), true);
  S = state({ wallet: app, ops: OPS_WALLET_RULES(), ask: LOCKED });
  S.wl = { mem: { wallets: [{ address: W2 }] }, reads: {}, flow: {}, req: 0, msg: null };
  assert.match(words(S), /0x5eed…a1b2 is locked\. If this merge is yours, end its lock first on Wallet's lock page\. Nothing was sent\./);
  const lockPage = all(view(S).main, "a").find((x) => textOf(x) === "Wallet's lock page");
  assert.equal(lockPage && lockPage.getAttribute("href"), "/wallet/lock");
  // the reads not in yet: nothing drafted, not even for the fee, until
  // every later wallet's rules are read; a wallet with none then goes ahead
  serve();
  S = state({ wallet: app, ops: OPS_WALLET_RULES() });
  words(S);
  assert.ok(sent.some(([p]) => p.startsWith(`/api/v1/chain/id/wallets/${W2}`)), "W2's rules asked");
  assert.equal(drafts().length, 0);
  await settle();
  words(S);
  await settle();
  assert.ok(drafts().length >= 1, "drafted once every wallet's rules are read");
  // the read failed: nothing drafted until it can be read
  serve();
  S = state({ wallet: app, ops: OPS_WALLET_RULES(), ask: ASK({ ...ownRules({ known: false, failed: true }) }) });
  t = words(S);
  await settle();
  assert.match(words(S), /This validator couldn't read every wallet's own signing rules\. Try again in a moment\./);
  assert.equal(drafts().length, 0, "not even for the fee");
  // the first wallet's own rules are the draft's to read: never asked here
  assert.ok(!Object.keys(S.idf.ask).includes(`wr:${ME}`));
  // before wallet rules run, no wallet's rules are read
  S = state({ wallet: app, ask: ASK(drafted()) });
  words(S);
  assert.ok(!Object.keys(S.idf.ask).some((k) => k.startsWith("wr:")));
  assert.equal(app.calls.length, 0);
});

test("a merge's 0x2212 names the wallet whose own rules its key alone doesn't meet", async () => {
  const W = await import("../assets/wallet-api.js");
  const e = (message) => ({ status: 422, data: { error: { code: "inadmissible", message } } });
  const rows = [{ role: 0, keyType: 1, signer: ME }, { role: 2, keyType: 1, signer: W2 }, { role: 5, keyType: 1, signer: Q2 }];
  const said = "0x5eed…a1b2 has its own signing rules, and its key alone can't approve this merge. Nothing was sent.";
  const refused = e(`0x2212 POLICY_ON_MEMBER, detail ${0x200 * 65536 + 2}`);
  assert.equal(X.refusalWords(refused, { op: "IDENTITY_MERGE", rows }), said);
  assert.equal(W.refusalWords(refused, undefined, { op: "IDENTITY_MERGE", rows }), said);
  assert.equal(W.refusalWords(refused, undefined, { op: "IDENTITY_MERGE" }), "A wallet that signs has its own signing rules, and its key alone can't approve this merge. Nothing was sent.");
  // any other 0x2212 keeps its words
  assert.equal(W.refusalWords(refused), "Your identity's own rules already cover this wallet, so it can't have rules of its own. Nothing was sent.");
  // the merge sent and refused: the wallet named from the list it went out with
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [422, { error: { code: "inadmissible", message: `0x2212 POLICY_ON_MEMBER, detail ${0x200 * 65536 + 2}` } }];
  const S = state({ wallet: app, ask: ASK(drafted()) });
  const A = actions();
  press(S, A, "Start signing in MetaMask");
  await settle();
  for (const next of [W2, Q2, Q1]) {
    app.account = next;
    S.idf.account = next;
    press(S, A, `Sign with ${next.slice(0, 6)}`);
    await settle();
  }
  assert.equal(submits().length, 1);
  assert.equal(S.idf.msg, said);
});

// ---------------------------------------------------------------- one change at a time in a nonce's namespace
// The node drafts the next nonce of (principal, entry 0's keyId, lane) as
// the head holds it; a second draft there before the first lands shares
// it, and only one lands (assets/pending.js).
const signs = (app) => app.calls.filter(([m]) => m === "eth_signTypedData_v4").length;
const signButton = (S, A) => all(view(S, A).main, "button").find((x) => textOf(x) === "Sign with MetaMask");

test("a held merge: no other change of this identity by the wallet that signs it first is drafted until it is cancelled or lapses", async () => {
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  const S = state({ wallet: app, ask: ASK(drafted()) });
  const A = actions();
  press(S, A, "Start signing in MetaMask");
  await settle();
  assert.ok(tab.getItem("validator.identity.merge"), "held, signed by its first wallet");
  // the same wallet leaves the identity meanwhile: same nonce, refused before any draft
  S.path = "/identity/wallets/remove";
  Object.assign(S.idf, { target: ME, msg: null, form: {} });
  view(S, A);
  await settle();
  const before = drafts().length, signed = signs(app);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.match(S.idf.msg, /^Finish or cancel your waiting merge first; a second change now wouldn't go through\. If you do neither, it lapses after .+\.$/);
  assert.equal(drafts().length, before, "no draft");
  assert.equal(signs(app), signed, "no wallet asked");
  // cancelled (Start over): the same change goes ahead
  S.path = X.MERGE_PATH;
  press(S, A, "Start over");
  S.path = "/identity/wallets/remove";
  Object.assign(S.idf, { target: ME, msg: null, form: {} });
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(drafts().at(-1).opType, "IDENTITY_REMOVE");
  assert.equal(signs(app), signed + 1, "drafted and signed once the merge was cancelled");
  assert.equal(submits().length, 1, "and sent");
});

test("Finish pressed twice drafts and sends once; held until it is in a block, a refused send never holds it", async () => {
  serve();
  tab.clear(); clearNonces();
  const under = ID({ merge: { from: Q, unitsLeft: "24", unitFee: "400000000000000", payer: ME } });
  const app = walletApp(OUT);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  const ask = ASK({ [`t:id:${Q}`]: QID({ status: "merging", wallets: [] }), [`b:${OUT}`]: "3000000000000000000" });
  const S = state({ path: X.MERGE_STEP_PATH, wallet: app, account: OUT, mine: under, ask });
  const A = actions();
  view(S, A);
  await settle();
  const before = drafts().length;
  // two presses on the same button before the first is done
  const b = signButton(S, A);
  b.click();
  b.click();
  await settle();
  assert.equal(drafts().length, before + 1, "one draft");
  assert.equal(submits().length, 1, "one send");
  assert.equal(signs(app), 1);
  // its record carries its namespace: principal zero, this wallet, lane 0
  // the change the page computed and the wallet signed, whatever the node answered
  const id = signedId(app);
  const kept = JSON.parse(tab.getItem("validator.identity.sent"))[id];
  assert.equal(kept.space, `0x${"0".repeat(64)}|${C.addressWord(OUT)}|0`);
  // back on Finish: held, with the reason, until it is in a block
  S.path = X.MERGE_STEP_PATH;
  Object.assign(S.idf, { msg: null, form: {} });
  assert.match(words(S), /Your last change from this wallet is still waiting for a block\. Sign this one once it's in, or after .+ if it doesn't land\./);
  assert.equal(signButton(S, A).hasAttribute("disabled"), true);
  // its status is read while it is on its way
  const asked = [];
  X.identityReads(S, (key, path) => { asked.push(path); });
  assert.ok(asked.includes(`/api/v1/chain/id/tx/${id}`));
  // the same wallet for an identity is another namespace: not held
  assert.equal((await import("../assets/pending.js")).pendingRefusal(S, { principal: P, signer: OUT, now: NOW }), null);
  // in a block: Finish is free again
  S.idv.tx[id] = { txId: id, status: "in_block", height: 57900 };
  assert.equal(signButton(S, A).hasAttribute("disabled"), false);
  // a send the node refuses holds nothing
  serve();
  tab.clear(); clearNonces();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [422, { error: { code: "inadmissible", message: "0x2114 MERGE_RUNNING, detail 0" } }];
  const R = state({ path: X.MERGE_STEP_PATH, wallet: walletApp(OUT), account: OUT, mine: under, ask });
  view(R, A);
  await settle();
  press(R, A, "Sign with MetaMask");
  await settle();
  assert.equal(submits().length, 1);
  Object.assign(R.idf, { msg: null });
  assert.equal(signButton(R, A).hasAttribute("disabled"), false, "refused: free at once");
});

test("a change on its way: the next one from the same wallet for the same identity takes the next number, and goes too", async () => {
  serve();
  tab.clear(); clearNonces();
  const app = walletApp(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  const S = state({ path: "/identity/wallets/remove", wallet: app, ask: ASK() });
  const A = actions();
  Object.assign(S.idf, { target: ME });
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(submits().length, 1);
  // pressed again before it lands: the node drafts its head's 4 again; the
  // page asks for 5, after the change on its way, and signs that draft
  S.path = "/identity/wallets/remove";
  Object.assign(S.idf, { target: ME, msg: null, form: {} });
  view(S, A);
  await settle();
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(S.idf.msg, null);
  assert.deepEqual(drafts().slice(-2).map((b) => b.nonce ?? null), [null, "5"]);
  assert.deepEqual(app.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]).message.header.nonce), ["4", "5"]);
  assert.equal(submits().length, 2);
});
