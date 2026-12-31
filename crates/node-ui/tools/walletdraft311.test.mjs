// Release 0.31.1: the Wallet tab checks the node's whole draft before a
// passkey, a recovery code or MetaMask signs its ID (wallet-api.js
// checkDraft). On 0.31.0 the check compared only the body fields the page
// asked for and three header fields, so a node could hand back another
// transaction, a payment or new rules, with the asked-for fields slipped
// in beside its own: the digest leaves out keys its types don't name, and
// the passkey signs the ID blind.
//
// The node's side here is tools/walletdraft.mjs: types read from chain-tx's
// own schema.rs, drafts built as chain-api builds them.
//
//   node --test crates/node-ui/tools/walletdraft311.test.mjs
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs the same tests against
// another release's page: against 0.31.0's (a git archive of c40ab6014's
// crates/node-ui/assets), the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import { chainTypes, primaryOf, honestDraft, ctx, CHAIN, NOW, NET, Z } from "./walletdraft.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";

const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const R = await import(DIR + "wallet-rules.js");
const WL = await import(DIR + "wallet.js");
const P256 = await import(DIR + "p256.js");
const K = await import(DIR + "passkey.js");
const K2 = await import(DIR + "cosign.js");
const SW = await import(DIR + "wallet-words.js");

const W = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20), H = "0x" + "c3".repeat(20), EVIL = "0x" + "ee".repeat(20);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const P6 = { keyType: 6, keyAddress: W, rpId: "localhost" };
const CODE = { keyType: 5, keyAddress: B };
const draftOf = (req, o) => honestDraft(req, o, C.eip712Digest);
const check = (d, req, o = {}) => API.checkDraft(d, req, ctx(o));
// A draft the node changed: its txId is the changed typed data's digest,
// as a lying node's would be.
const lying = (req, change, o = {}) => draftOf(req, { ...o, change });
const refused = (d, req, o, why) => { const p = check(d, req, o); assert.ok(p.length > 0, `${why}: accepted`); return p; };

const lockReq = (action = 1, o = {}) => API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: W, signer: P6, lane: API.LANE.SAFETY, body: { action }, ...o });
const payBody = (to = H, amount = 5n * R.BASE) => ({ assetId: Z, amount: amount.toString(), recipientKind: 2, recipient: word(to), memo: Z });
const payReq = (o = {}) => API.draftRequest({ op: API.OP.BALANCE_TRANSFER, wallet: W, signer: P6, lane: API.LANE.EVERYDAY, body: payBody(), ...o });
const limitReq = () => API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: P6, cosigners: [CODE], body: R.policyBody(R.defaultPolicy([W], B, H), { dailyLimit: (5n * R.BASE).toString() }) });
// A real BalanceTransfer of everything to someone else, with `extra`
// copied into its body: keys its types don't name, so its digest is the
// plain transfer's. The node labels it as the change asked for.
const stealing = (asked, extra = {}) => ({ ...lying(payReq({ body: payBody(EVIL, 1000n * R.BASE) }), (t) => { Object.assign(t.message.body, extra); }), opType: asked.opType, opVersion: asked.opVersion });

// ---------------------------------------------------------------- the 0.31.0 proof, ported (must fail on 0.31.0)
test("must fail on 0.31.0: a lock request never takes a payment with the lock's field slipped in", () => {
  const req = lockReq(2);
  const d = stealing(req, { action: 2 });
  assert.equal(d.txId, draftOf(payReq({ body: payBody(EVIL, 1000n * R.BASE) })).txId, "the slipped-in field leaves the digest as it was");
  const p = refused(d, req, {}, "a BalanceTransfer for a WALLET_LOCK");
  assert.equal(p[0], "it is another kind of change");
});

test("must fail on 0.31.0: new rules asked for never take a payment carrying the rules' fields", () => {
  const req = limitReq();
  const d = stealing(req, JSON.parse(JSON.stringify(req.body)));
  const p = refused(d, req, {}, "a BalanceTransfer for a POLICY_SET v2");
  assert.equal(p[0], "it is another kind of change");
});

test("must fail on 0.31.0: a payment never takes a tip or a fee limit far above the network's fees", () => {
  const req = payReq();
  assert.deepEqual(check(draftOf(req), req), [], "the honest payment passes");
  const tip = refused(lying(req, (t) => { t.message.header.tipPerRU = "1000000000000000000000"; }), req, {}, "a 1e21 tip");
  assert.deepEqual(tip, ["it adds a tip"]);
  const most = refused(lying(req, (t) => { t.message.header.maxFee = ((1n << 128n) - 1n).toString(); }), req, {}, "maxFee 2^128 - 1");
  assert.deepEqual(most, ["its fee limit is far above the network's fees"]);
});

test("control, 0.31.0 caught it too: a member changed inside the rules' list is refused", () => {
  const req = limitReq();
  refused(lying(req, (t) => { t.message.body.members[1].id = word(EVIL); }), req, {}, "a changed member");
});

// ---------------------------------------------------------------- the rest of the typed data (must fail on 0.31.0)
test("must fail on 0.31.0: a type the chain doesn't define, or one written another way, is refused", () => {
  const req = lockReq();
  const extra = lying(req, (t) => { t.types.Note = [{ name: "text", type: "string" }]; });
  assert.deepEqual(check(extra, req), ["it isn't written the way the chain writes this change"]);
  const renamed = lying(req, (t) => { t.types.WalletLockBody = [{ name: "action", type: "uint16" }]; });
  assert.deepEqual(check(renamed, req), ["it isn't written the way the chain writes this change"]);
  const header = lying(req, (t) => { t.types.TxHeader = t.types.TxHeader.filter((f) => f.name !== "tipPerRU"); delete t.message.header.tipPerRU; });
  assert.ok(check(header, req).includes("it isn't written the way the chain writes this change"));
});

test("must fail on 0.31.0: a domain that isn't this network's is refused", () => {
  const req = lockReq();
  assert.deepEqual(check(lying(req, (t) => { t.domain.salt = "0x" + "11".repeat(32); }), req), ["it is for another network"]);
  assert.deepEqual(check(lying(req, (t) => { t.domain.name = "6529 Netw0rk"; }), req), ["it isn't for the 6529 network"]);
  assert.deepEqual(check(lying(req, (t) => { t.domain.version = "2"; }), req), ["it isn't for the 6529 network"]);
  const chainId = lying(req, (t) => { t.domain.chainId = 1; });
  assert.deepEqual(check(chainId, req), ["it isn't for the 6529 network"]);
  assert.deepEqual(check(draftOf(req), req, { mainnet: true }), ["this validator names another network than the main one"]);
});

test("must fail on 0.31.0: a keyId left out of both the header and its type is refused", () => {
  const req = lockReq();
  const gone = lying(req, (t) => { t.types.TxHeader = t.types.TxHeader.filter((f) => f.name !== "keyId"); delete t.message.header.keyId; });
  assert.ok(C.eip712Digest(gone.typedData), "it still hashes");
  const p = refused(gone, req, {}, "no keyId");
  assert.ok(p.includes("it acts for another wallet"));
  // the keyId left out of the header alone doesn't even hash
  assert.ok(check(lying(req, (t) => { delete t.message.header.keyId; }), req).length > 0);
});

test("must fail on 0.31.0: a lock asked on a safety lane never goes on another lane", () => {
  const req = lockReq();
  assert.deepEqual(check(lying(req, (t) => { t.message.header.nonceLane = 0; }), req), ["it would wait in another line than the one asked"]);
});

test("control, 0.31.0 caught these too: a nested member or rule changed, added or moved is refused", () => {
  const req = limitReq();
  refused(lying(req, (t) => { t.message.body.nodes[2].inputs = [0, 0]; }), req, {}, "a rule's inputs");
  refused(lying(req, (t) => { t.message.body.members[2].kind = R.WALLET; }), req, {}, "a member's kind");
  refused(lying(req, (t) => { t.message.body.members.push({ kind: 1, id: word(EVIL) }); }), req, {}, "a member added");
  refused(lying(req, (t) => { t.message.body.members.reverse(); }), req, {}, "the members moved");
});

test("must fail on 0.31.0: a changed nested member or rule is named in plain words", () => {
  const req = limitReq();
  assert.deepEqual(check(lying(req, (t) => { t.message.body.nodes[2].inputs = [0, 0]; }), req), ["its rules aren't the ones you asked for"]);
  assert.deepEqual(check(lying(req, (t) => { t.message.body.members[1].id = word(EVIL); }), req), ["its signers aren't the ones you asked for"]);
  assert.deepEqual(check(lying(req, (t) => { t.message.body.members.reverse(); }), req), ["its signers aren't the ones you asked for"]);
});

test("must fail on 0.31.0: a stray key inside a member, the body, the header or the message is refused", () => {
  const req = limitReq();
  const inMember = lying(req, (t) => { t.message.body.members[0].note = "x"; });
  assert.deepEqual(check(inMember, req), ["its signers aren't the ones you asked for"]);
  const lock = lockReq();
  for (const [where, f] of [["body", (t) => { t.message.body.amount = "5"; }], ["header", (t) => { t.message.header.memo = Z; }], ["message", (t) => { t.message.extra = 1; }]]) {
    assert.deepEqual(check(lying(lock, f), lock), ["it carries something you didn't ask for, or leaves out part of the change"], where);
  }
});

test("must fail on 0.31.0: every header field is the one this wallet signs", () => {
  const req = lockReq();
  const cases = [
    ["feeMode", (h) => { h.feeMode = 1; }, "its fee isn't paid by this wallet"],
    ["sponsorRef", (h) => { h.sponsorRef = "0x" + "01".repeat(32); }, "its fee isn't paid by this wallet"],
    ["authRef", (h) => { h.authRef = "0x" + "01".repeat(32); }, "it would be signed with an Auto-approve key"],
    ["ethRefNumber", (h) => { h.ethRefNumber = "21000000"; }, "it depends on Ethereum"],
    ["ethRefHash", (h) => { h.ethRefHash = "0x" + "01".repeat(32); }, "it depends on Ethereum"],
    ["ruleVersion", (h) => { h.ruleVersion = 8; }, "it is for other rules than the chain's"],
    ["principal", (h) => { h.principal = "0x" + "77".repeat(32); }, "it acts for an identity, not this wallet"],
    ["keyType", (h) => { h.keyType = 1; }, "it would be signed by another kind of signer"],
    ["keyId", (h) => { h.keyId = word(EVIL); }, "it acts for another wallet"],
    ["window", (h) => { h.notBefore = String(NOW - 60_000); h.expiresAt = String(NOW + 2 * 86_400_000); }, "its time window is longer than the chain allows"],
    ["start", (h) => { h.notBefore = String(NOW + 3_600_000); h.expiresAt = String(NOW + 7_200_000); }, "its start time isn't the one asked for"],
    ["end", (h) => { h.expiresAt = String(NOW + 20 * 3_600_000); }, "its end time isn't the one asked for"],
    ["stale", (h) => { h.notBefore = String(NOW - 3_600_000); h.expiresAt = String(NOW + 60_000); }, "its end time isn't the one asked for"],
  ];
  for (const [name, f, words] of cases) assert.deepEqual(check(lying(req, (t) => f(t.message.header)), req), [words], name);
  // what the page pins is kept: the nonce, the window, the fee limit
  const pinned = { ...lockReq(), nonce: "4", notBefore: String(NOW + 600_000), expiresAt: String(NOW + 3_600_000), maxFee: "123456789" };
  assert.deepEqual(check(draftOf(pinned), pinned), []);
  assert.deepEqual(check(lying(pinned, (t) => { t.message.header.nonce = "5"; }), pinned), ["its number isn't the one asked for"]);
  assert.deepEqual(check(lying(pinned, (t) => { t.message.header.notBefore = String(NOW); }), pinned), ["its start time isn't the one asked for"]);
  assert.deepEqual(check(lying(pinned, (t) => { t.message.header.expiresAt = String(NOW + 3_000_000); }), pinned), ["its end time isn't the one asked for"]);
  assert.deepEqual(check(lying(pinned, (t) => { t.message.header.maxFee = "123456788"; }), pinned), ["its fee limit isn't the one asked for"]);
});

test("must fail on 0.31.0: the fee limit is at most what the page showed and within the work quoted at the chain's fees", () => {
  const req = payReq();
  const d = draftOf(req);
  const shown = API.maxFeeOf(d);
  assert.deepEqual(check(d, req, { mostFee: shown }), []);
  assert.deepEqual(check(lying(req, (t) => { t.message.header.maxFee = (shown + 1n).toString(); }), req, { mostFee: shown }), ["its fee limit is higher than this page showed"]);
  // the node's quote and the signed limit agree
  const quote = draftOf(req);
  quote.fee.maxWork = "1";
  assert.deepEqual(check(quote, req), ["its limits don't match your validator's own figures"]);
  // no fees read: nothing to bound the limit by, so nothing signs
  assert.deepEqual(check(d, req, { chain: { ...CHAIN, fees: undefined } }), ["its fee limit is far above the network's fees"]);
  // the most a draft may name: 4 x 2.25 x its worst case at the page's fees
  const most = API.feeCeiling(425300n, 1000, CHAIN.fees);
  assert.equal(most, ((425300n * 20000000000n + 1000n * 1000000000n) * 9n / 4n) * 4n);
});

test("must fail on 0.31.0: nothing signs before the chain's network and rules are known", () => {
  const req = lockReq();
  const d = draftOf(req);
  assert.ok(check(d, req, { chain: null }).includes("it is for another network"));
  assert.ok(check(d, req, { chain: { ...CHAIN, rule_version: null } }).includes("it is for other rules than the chain's"));
  assert.ok(API.checkDraft(d, req).length > 0, "no chain, no now: refused");
});

test("must fail on 0.31.0: an operation the Wallet tab doesn't draft is refused, and the words are plain", () => {
  const req = { ...lockReq(), opType: 0x0e01 };
  assert.deepEqual(API.checkDraft(draftOf(lockReq()), req, ctx()), ["this app doesn't sign that kind of change"]);
  assert.equal(API.draftWords(["it adds a tip"]), "What your validator prepared isn't what you asked for: it adds a tip. Nothing was signed.");
  const all = [];
  for (const f of [(t) => { t.primaryType = "BalanceTransfer"; }, (t) => { t.message.header.tipPerRU = "1"; }, (t) => { t.message.body.action = 3; }]) all.push(...check(lying(lockReq(), f), lockReq()));
  for (const p of all) assert.doesNotMatch(p, /primaryType|nonce|principal|keyType|sponsor|feeMode|EIP-712|typed data|lane|tip per|RU\b/i, p);
});

// ---------------------------------------------------------------- no false refusals
// Each request the Wallet tab drafts, built as its screens build it, and the
// node's honest draft of it: nothing refused.
// On 0.31.0 the sign-up's identity and the end of an Auto-approve were
// refused too: their optional field asked as null is drafted as zero.
test("must fail on 0.31.0 (it refused two of them): each change the Wallet tab drafts passes with its honest draft", () => {
  const au = { keyType: 6, keyAddress: W, rpId: "localhost" };
  const meBen = { keyType: 6, keyAddress: H, rpId: "localhost" };
  const fresh = { keyType: 5, keyAddress: "0x" + "d4".repeat(20) };
  const newP = { keyType: 6, keyAddress: "0x" + "e5".repeat(20), rpId: "localhost" };
  const pol = R.defaultPolicy([W], B, H);
  const two = R.twoSignerPolicy([W], B);
  const id = "0x" + "9a".repeat(16);
  const plan = WL.signupPlan({ pk: au, code: CODE, policy: two });
  const taking = WL.signupPlan({ pk: au, code: CODE, policy: two, take: ["0x" + "71".repeat(32), "0x" + "70".repeat(32)] });
  const reqs = {
    "sign-up: the rules": plan.rules.req,
    "sign-up: the identity": plan.identity("8").req,
    "sign-up: taking in money sent to the wallet": taking.claim.req,
    "sign-up: the rules after it": taking.rulesAt("8").req,
    "sign-up: the identity after it": taking.identity("9").req,
    "pay": payReq(),
    "pay a request": payReq({ body: { ...payBody(), memo: id + "0".repeat(32) } }),
    "pay above the limit with the code": payReq({ cosigners: [CODE] }),
    "pay later": payReq({ lane: API.LANE.HELD, notBefore: NOW + 3_600_000, expiresAt: NOW + 3_600_000 + 15 * 60_000 }),
    "pay a new address after the wait": payReq({ notBefore: NOW + 600_000, expiresAt: NOW + 600_000 + 15 * 60_000, maxFee: "2000000000000000" }),
    "lock": lockReq(1),
    "unlock with the code": lockReq(2, { cosigners: [CODE] }),
    "a stolen computer's lock by the code": API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: W, signer: CODE, lane: API.LANE.SAFETY_LOCK, body: { action: 1 } }),
    "a helper's lock": API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: W, signer: meBen, lane: API.LANE.SAFETY, body: { action: 1 } }),
    "the daily limit": limitReq(),
    "stop a change": API.draftRequest({ op: API.OP.POLICY_CANCEL, wallet: W, signer: CODE, lane: API.LANE.SAFETY, body: { kind: 1, proposalId: "0x" + "31".repeat(32) } }),
    "the solo stop": API.draftRequest({ op: API.OP.POLICY_CANCEL, wallet: W, signer: au, lane: API.LANE.SOLO_STOP, notBefore: NOW + 6 * 86_400_000, expiresAt: NOW + 6 * 86_400_000 + 3_600_000, body: { kind: 2, proposalId: Z } }),
    "a contact's approval (passkey)": WL.pinned(WL.contactRequest({ wallet: W, kt: 6, ka: W }, two, meBen, NOW), draftOf(WL.contactRequest({ wallet: W, kt: 6, ka: W }, two, meBen, NOW))),
    "a contact's approval (MetaMask)": WL.contactRequest({ wallet: W, kt: 1, ka: W }, two, meBen, NOW),
    "a recovery by the code": API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: CODE, newSigners: [newP], lane: API.LANE.SAFETY, body: { ...R.twoSignerPolicy([newP.keyAddress], B), starters: 1 << 1 } }),
    "a recovery by the code and the contact": API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: CODE, cosigners: [meBen], newSigners: [newP], lane: API.LANE.SAFETY, expiresAt: NOW + 23 * 3_600_000, body: { ...R.defaultPolicy([newP.keyAddress], B, H), starters: (1 << 1) | (1 << 2) } }),
    "a recovery by the contact alone": API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: meBen, newSigners: [newP, fresh], lane: API.LANE.SAFETY, expiresAt: NOW + 23 * 3_600_000, body: { ...R.defaultPolicy([newP.keyAddress], fresh.keyAddress, H), starters: 1 << 2 } }),
    "a new recovery code": API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: au, cosigners: [meBen], newSigners: [fresh], lane: API.LANE.EVERYDAY, expiresAt: NOW + 23 * 3_600_000, body: R.defaultPolicy([W], fresh.keyAddress, H) }),
    "protect a MetaMask wallet": API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: { keyType: 1, keyAddress: W }, newSigners: [CODE], body: two }),
    "end an Auto-approve": API.draftRequest({ op: API.OP.CAPABILITY_REVOKE, wallet: W, signer: au, principal: "0x" + "61".repeat(32), body: { grantId: "0x" + "62".repeat(32), expectedVersion: 3, p2pSeqCutoff: null } }),
  };
  const removal = WL.removalSteps({ policy: R.defaultPolicy([W, newP.keyAddress], B, H) }, { address: newP.keyAddress, grants: [{ grantId: "0x" + "63".repeat(32), version: 1, principalId: "0x" + "61".repeat(32) }] }, W);
  // each step's number as change() gives it: the next one only within the
  // same namespace, so the identity's revoke takes its own (none here)
  const hdOf = (stp, nonce) => ({ principal: stp.principal || "0x" + "0".repeat(64), keyId: "0x" + "0".repeat(24) + W.slice(2), nonceLane: stp.lane, nonce });
  removal.forEach((stp, i) => { reqs[`remove a device, step ${i + 1}`] = API.draftRequest({ op: stp.op, opVersion: stp.opVersion || 1, wallet: W, principal: stp.principal || null, signer: au, cosigners: stp.solo ? [] : [CODE], newSigners: [], lane: stp.lane, nonce: i === 0 ? "7" : WL.nonceAfter(hdOf(removal[i - 1], String(6 + i)), stp, W), batch: removal.length, body: stp.body }); });
  for (const [name, req] of Object.entries(reqs)) {
    assert.ok(primaryOf(req.opType, req.opVersion), `${name}: the chain has its type`);
    assert.deepEqual(check(draftOf(req), req), [], name);
  }
  const ops = new Set(Object.values(reqs).map((r) => `0x${Number(r.opType).toString(16).padStart(4, "0")}/${r.opVersion}`));
  assert.deepEqual([...ops].sort(), ["0x0101/1", "0x0105/2", "0x0106/2", "0x010b/1", "0x0140/1", "0x0303/1", "0x0901/1", "0x0903/1"], "every op the tab drafts");
});

test("an end of a permission drafted for another one is refused in words any screen that ends one can use", () => {
  // the Wallet tab's end of an Auto-approve, and the end of an app's or a
  // device's permission, check the same fields: never named after one
  const req = API.draftRequest({ op: API.OP.CAPABILITY_REVOKE, wallet: W, signer: { keyType: 6, keyAddress: W, rpId: "localhost" }, principal: "0x" + "61".repeat(32), body: { grantId: "0x" + "62".repeat(32), expectedVersion: 3, p2pSeqCutoff: null } });
  const words = "it ends a different permission than the one you chose";
  assert.deepEqual(check(draftOf(req), req), []);
  assert.deepEqual(check(lying(req, (t) => { t.message.body.grantId = "0x" + "64".repeat(32); }), req), [words]);
  assert.deepEqual(check(lying(req, (t) => { t.message.body.expectedVersion = 4; }), req), [words]);
  assert.doesNotMatch(readFileSync(new URL("wallet-api.js", DIR), "utf8"), /another Auto-approve than the one you chose/);
});

test("must fail on 0.31.0: a sign-up's identity with no legacy ID: null asked, zero drafted", () => {
  const req = WL.signupPlan({ pk: P6, code: CODE, policy: R.twoSignerPolicy([W], B) }).identity("3").req;
  const d = draftOf(req);
  assert.equal(d.typedData.message.body.legacyId, "0x" + "00".repeat(16));
  assert.deepEqual(check(d, req), []);
  assert.deepEqual(check(lying(req, (t) => { t.message.body.legacyId = "0x" + "01".repeat(16); }), req), ["its identity isn't the one you asked for"]);
});

// ---------------------------------------------------------------- the page's table is the chain's
test("must fail on 0.31.0: chain.js's one table of transaction types is schema.rs's, field for field", () => {
  const { structs, ops } = chainTypes();
  const cases = [...Object.entries(C.TX_TYPES).map(([k, x]) => [k, 1, x]), ...Object.entries(C.TX_TYPES_V2).map(([k, x]) => [k, 2, x])];
  for (const [name, v, x] of cases) {
    const op = ops.find((o) => o.name === name);
    assert.ok(op, `${name} is a chain operation`);
    assert.equal(x.op, op.code, `${name}'s code`);
    assert.equal(x.primary, primaryOf(op.code, v), `${name} v${v}'s primary type`);
    const body = structs[`${x.primary}Body`];
    assert.deepEqual(x.body, body.map(([n, t]) => [n, t]), `${name} v${v}'s body`);
    assert.deepEqual(x.optional || [], body.filter((f) => f[2]).map(([n]) => n), `${name} v${v}'s optional fields`);
    for (const [s, fields] of Object.entries(x.structs || {})) assert.deepEqual(fields, structs[s].map(([n, t]) => [n, t]), `${s}`);
    // every struct a field names, at any depth and under any array suffix
    // ([], [n], [][]), is one the entry declares (and so compared above),
    // and it declares no other; a type that is neither EIP-712's own nor a
    // struct schema.rs defines fails here rather than going unchecked
    const ELEMENTARY = /^(u?int\d+|bytes\d*|address|string|bool)$/;
    const named = new Set(), todo = x.body.map(([, t]) => t);
    while (todo.length) {
      const b = todo.pop().replace(/(\[\d*\])+$/, "");
      if (ELEMENTARY.test(b)) continue;
      assert.ok(structs[b], `${name} v${v}: ${b} is neither an EIP-712 type nor a struct schema.rs defines`);
      if (!named.has(b)) { named.add(b); todo.push(...structs[b].map(([, t]) => t)); }
    }
    assert.deepEqual(Object.keys(x.structs || {}).sort(), [...named].sort(), `${name} v${v}'s structs`);
    assert.equal(C.txTypeOf(op.code, v), x);
  }
  assert.deepEqual(C.TX_HEADER, structs.TxHeader.map(([n, t]) => [n, t]), "TxHeader");
  // one table: Sign a request's and the Identity page's are its entries
  const CO = readFileSync(new URL("cosign.js", DIR), "utf8"), ID = readFileSync(new URL("identity.js", DIR), "utf8");
  assert.doesNotMatch(CO, /primary: "/, "cosign.js keeps no table of its own");
  assert.doesNotMatch(ID, /primary: "/, "identity.js keeps no table of its own");
  // the money screens' too: escrow, fee sponsors and claims keep only
  // their fields' words; their types, domain and structs are the table's
  const FIELD = /\["\w+", "(u?int\d+|bytes\d*|address|string|bool)(\[\])?"\]/;
  for (const f of ["escrow.js", "sponsor.js", "held.js"]) {
    const s = readFileSync(new URL(f, DIR), "utf8");
    assert.doesNotMatch(s, /primary: "/, `${f} keeps no table of its own`);
    assert.doesNotMatch(s, FIELD, `${f} writes no field list of its own`);
    assert.doesNotMatch(s, /DOMAIN_TYPE = /, `${f} keeps no domain type of its own`);
  }
  for (const k of ["PENDING_CLAIM", "FEE_SPONSOR_SET", "FEE_SPONSOR_REVOKE", "ESCROW_CREATE", "ESCROW_FUND", "ESCROW_RELEASE", "ESCROW_REFUND", "ESCROW_CANCEL"]) assert.ok(C.TX_TYPES[k], `${k} is in the table`);
});

test("must fail on 0.31.0: every draft the Wallet tab makes goes through the checked helper", () => {
  const src = readFileSync(new URL("wallet.js", DIR), "utf8");
  const raw = src.match(/API\.draft\(/g) || [];
  assert.equal(raw.length, 1, "API.draft only inside draftFor");
  assert.match(src, /const draftFor = \(S, req, o = \{\}\) => [^\n]*API\.draft\(req, API\.draftCtx\(S, o\)\)/);
  assert.doesNotMatch(src, /postJson\(API\.DRAFT/, "no draft around the check");
  assert.doesNotMatch(src, /d\.fee\.worst \|\| d\.fee\.maxFee|d\.fee && d\.fee\.maxWork/, "no fee shown or pinned from the node's unsigned figures");
  assert.doesNotMatch(src, /approve\([^)]*\[d\.txId\]|\.sign\(d\.txId\)|fromHex\(d\.txId\)/, "no passkey or code signs a draft's txId as given: the page's own ID (idOf)");
});

// ---------------------------------------------------------------- the screens, end to end
// A software authenticator that signs as a browser does (as wallet.test.mjs's).
function authenticator(d, port = 3101) {
  const q = P256.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P256.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  const get = async (o) => {
    calls.push(o);
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:${port}","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [K.UP | K.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  const kd = K.keyDesc6(q, 1, "localhost");
  return { get, calls, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd), rpId: "localhost", label: "This computer" } };
}
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
// The screens' tests run at NOW by this computer's clock as well as the
// node's (the tab checks one against the other).
Date.now = () => NOW;
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
// The node: POST /draft answers `answer(req)`; every POST is kept.
function node(answer) {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) return reply(200, { data: answer(body) });
    if (path === API.SUBMIT) return reply(200, { data: { txId: "0x" + "00".repeat(32) } });
    return reply(200, {});
  };
  return sent;
}
test("Wallet checks the page's chain again before asking for a passkey", async () => {
  const S = { chain: { ...CHAIN, rule_version: 19 }, session: {}, now: () => NOW / 1000 };
  const sent = node((req) => draftOf(req, { change: (t) => { t.message.header.ruleVersion = 19; } }));
  const req = lockReq();
  const old = await WL.draftFor(S, req);
  assert.equal(API.idOf(old), old.txId);
  S.chain = { ...S.chain, rule_version: 20 };
  const signer = { keyType: 6, keyAddress: W, get passkey() { assert.fail("unexpected prompt"); } };
  const stale = (e) => e.mismatch && e.words.includes("review a new draft");
  await assert.rejects(API.approveDrafts([old], [{ signer }]), stale);
  assert.equal(sent.length, 1);
  await assert.rejects(WL.draftFor(S, req, { chain: CHAIN }), stale);
  S.chain = null;
  await assert.rejects(WL.draftFor(S, req));
  assert.deepEqual(sent.map(([path]) => path), [API.DRAFT, API.DRAFT]);
});

function walletOn(path, au, code = B) {
  // a fresh browser that made this wallet: its own record in its storage
  const mem = { address: au.kept.keyAddress, handle: null, signers: [au.kept, { keyType: 5, keyAddress: code, label: "Recovery code" }], codeCheckedMs: NOW, activity: [],
    rulesHere: NOW, rulesRec: { limit: R.DEFAULT_LIMIT.toString(), days: R.DEFAULT_RECOVERY_DAYS, solo: 0, kind: null, from: NOW, prev: null } };
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [mem] }));
  const S = { path, chain: CHAIN, session: { wallets: { wallets: [mem] } }, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, { rerender() {}, go() {}, flash() {} });
  S.wl.reads[au.kept.keyAddress.toLowerCase()] = { known: true, balance: (142n * R.BASE).toString(), policy: R.twoSignerPolicy([au.kept.keyAddress], B), lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  return S;
}
const press = (S, label) => {
  const A = { rerender() {}, go(p) { S.went = p; }, flash() {} };
  const b = all(WL.walletPage(S, A).main, "button").find((x) => textOf(x).trim() === label);
  assert.ok(b, `a ${label} button`);
  b.click();
  return A;
};

test("must fail on 0.31.0: the Lock screen: an honest draft is approved and sent; a payment in its place never reaches the passkey", async () => {
  const au = authenticator(7531n);
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: au.get } }, configurable: true });
  let S = walletOn("/wallet/lock", au);
  let sent = node((req) => draftOf(req));
  press(S, "Lock");
  await settle();
  assert.equal(au.calls.length, 1, "the passkey approved the honest lock");
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 1, "and it was sent");
  assert.equal(S.went, "/wallet");
  // a node that answers a payment of everything for the lock
  S = walletOn("/wallet/lock", au);
  sent = node((req) => ({ ...honestDraft({ ...payReq({ body: payBody(EVIL, 140n * R.BASE) }), signer: req.signer, keyType: req.keyType, nonceLane: req.nonceLane }, { change: (t) => { t.message.body.action = 1; } }, C.eip712Digest), opType: req.opType, opVersion: req.opVersion }));
  press(S, "Lock");
  await settle();
  assert.equal(au.calls.length, 1, "the passkey was never asked");
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 0, "nothing was sent");
  assert.equal(S.wl.msg[1], "What your validator prepared isn't what you asked for: it is another kind of change. Nothing was signed.");
});

test("must fail on 0.31.0: Pay: the fee shown is the signed limit, and the payment signs that limit", async () => {
  const au = authenticator(8642n);
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: au.get } }, configurable: true });
  const S = walletOn("/wallet/pay", au);
  const sent = node((req) => draftOf(req));
  S.wl.flow.pay = { to: H, amt: "5" };
  press(S, "Review");
  await settle();
  const review = sent.filter(([p]) => p === API.DRAFT)[0][1];
  const limit = API.maxFeeOf(draftOf(review));
  assert.equal(S.wl.flow.pay.fee, limit, "the fee the review shows is the draft's signed limit");
  const words = textOf(WL.walletPage(S, { rerender() {}, go() {}, flash() {} }).main);
  assert.match(words, new RegExp(`Fee at most ${C.feeAmount(limit.toString(), true).replace(".", "\\.")} \\$fake6529, paid from your wallet\\.`));
  press(S, "Approve");
  await settle();
  const pay = sent.filter(([p]) => p === API.DRAFT)[1][1];
  assert.equal(pay.maxFee, limit.toString(), "the payment's draft asks for the limit shown");
  assert.equal(au.calls.length, 1);
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 1);
});

// ---------------------------------------------------------------- the signer signs the page's own ID
// The safety auditor's cases: each refused before any passkey prompt or
// recovery code signature, on the Lock screen (this computer's passkey) and
// on a stolen computer's lock (the recovery code alone).
const lies = {
  "a swapped primaryType": null,
  "a stray key": (req) => lying(req, (t) => { t.message.body.note = "pay 0xee"; }),
  "a non-zero tip": (req) => lying(req, (t) => { t.message.header.tipPerRU = "1"; }),
  "a sponsor": (req) => lying(req, (t) => { t.message.header.sponsorRef = "0x" + "5b".repeat(32); }),
  "another network's domain": (req) => lying(req, (t) => { t.domain.salt = "0x" + "11".repeat(32); }),
  // its txId is the digest of its own altered types, not of the chain's
  "a txId that isn't the page's digest": (req) => lying(req, (t) => { t.types.TxHeader = t.types.TxHeader.filter((f) => f.name !== "tipPerRU"); delete t.message.header.tipPerRU; }),
};
// A node that answers `name`'s lie for each request. The swap is a payment
// of the wallet's money to someone else, signed by the request's own signer
// on its own lane, with the request's body slipped in and labelled as the
// change asked for.
const lieFor = (name) => (req) => {
  if (lies[name]) return lies[name](req);
  const pay = payReq({ body: payBody(EVIL, 140n * R.BASE) });
  const d = lying({ ...pay, signer: req.signer, member: req.member, keyType: req.keyType, nonceLane: req.nonceLane, cosigners: req.cosigners }, (t) => { Object.assign(t.message.body, req.body); });
  return { ...d, opType: req.opType, opVersion: req.opVersion };
};
const NAV = (au) => Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: au.get } }, configurable: true });
const REFUSED = /^What your validator prepared isn't what you asked for: .+\. Nothing was signed\.$/;

for (const name of Object.keys(lies)) {
  test(`must fail on 0.31.0: on the Lock screen, ${name} is refused before the passkey is asked`, async () => {
    const au = authenticator(4242n);
    NAV(au);
    const S = walletOn("/wallet/lock", au);
    const sent = node(lieFor(name));
    press(S, "Lock");
    await settle();
    assert.equal(au.calls.length, 0, "the passkey was asked");
    assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 0, "something was sent");
    assert.match(S.wl.msg[1], REFUSED);
  });
}

// A stolen computer's lock by the recovery code alone (the lost page's
// "Lock now, then recover"), against `answer`.
const BEN = "0x" + "be".repeat(20);
const CODE_RAW = Uint8Array.from({ length: 16 }, (_, i) => 7 * i + 1);
function codeLock(au, answer) {
  const sent = node(answer);
  window.localStorage.removeItem("6529.wallets.v1");
  const S = { path: "/wallet/lost", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  const A = { rerender() {}, go() {}, flash() {} };
  WL.walletPage(S, A);
  S.wl.flow.lost = { wallet: W, stolen: true, handle: "" };
  S.wl.reads[W] = { known: true, balance: "1", policy: R.defaultPolicy([au.kept.keyAddress], API.codeSigner(CODE_RAW).keyAddress, BEN), lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  const v = WL.walletPage(S, A);
  all(v.main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code").value = K.recoveryCode(CODE_RAW);
  all(v.main, "button").find((x) => textOf(x).trim() === "Lock now, then recover with your recovery contact (2 days)").click();
  return { S, sent };
}

test("control, 0.31.0 did it too: a stolen computer's lock by the recovery code alone: the honest draft is signed by the code, over its own ID, and sent", async () => {
  const au = authenticator(4343n);
  NAV(au);
  const { sent } = codeLock(au, (req) => draftOf(req));
  await settle();
  const first = sent.find(([p]) => p === API.DRAFT)[1];
  assert.equal(first.keyType, 5, "the code signs entry 0");
  assert.equal(first.nonceLane, API.LANE.SAFETY_LOCK);
  const subs = sent.filter(([p]) => p === API.SUBMIT);
  assert.equal(subs.length, 1, "the honest lock was sent");
  const sig = subs[0][1].signatures[0];
  assert.equal(K.verify5(P256.fromHex(draftOf(first).txId), P256.fromHex(sig.sig), P256.fromHex(sig.proof)), API.codeSigner(CODE_RAW).keyAddress);
});

for (const name of Object.keys(lies)) {
  test(`must fail on 0.31.0: a stolen computer's lock by the recovery code, ${name} is refused before the code signs`, async () => {
    const au = authenticator(4343n);
    NAV(au);
    const { S, sent } = codeLock(au, lieFor(name));
    await settle();
    assert.equal(sent.filter(([p]) => p === API.DRAFT).length, 1, "drafted once");
    assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 0, "the code signed and it was sent");
    assert.match(S.wl.msg[1], REFUSED);
    assert.equal(au.calls.length, 0);
  });
}

test("must fail on 0.31.0: new rules swapped for a payment are refused before the passkey or the code signs", async () => {
  const au = authenticator(4444n);
  NAV(au);
  const raw = Uint8Array.from({ length: 16 }, (_, i) => 3 * i + 2);
  const S = walletOn("/wallet/limit", au, API.codeSigner(raw).keyAddress);
  S.wl.reads[au.kept.keyAddress.toLowerCase()].policy = R.twoSignerPolicy([au.kept.keyAddress], API.codeSigner(raw).keyAddress);
  const sent = node(lieFor("a swapped primaryType"));
  S.wl.flow.limit = { amt: "50" };
  const A = { rerender() {}, go() {}, flash() {} };
  const v = WL.walletPage(S, A);
  all(v.main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code").value = K.recoveryCode(raw);
  all(v.main, "button").find((x) => textOf(x).trim() === "Approve").click();
  await settle();
  assert.equal(sent.find(([p]) => p === API.DRAFT)[1].opType, API.OP.POLICY_SET);
  assert.equal(au.calls.length, 0, "the passkey was never asked");
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 0);
  assert.equal(S.wl.msg[1], "What your validator prepared isn't what you asked for: it is another kind of change. Nothing was signed.");
});

test("must fail on 0.31.0: a payment with a huge tip or fee limit is refused before the passkey is asked", async () => {
  for (const [name, f] of [["tip", (t) => { t.message.header.tipPerRU = "1000000000000000000000"; }], ["maxFee", (t) => { t.message.header.maxFee = ((1n << 128n) - 1n).toString(); }]]) {
    const au = authenticator(4545n);
    NAV(au);
    const S = walletOn("/wallet/pay", au);
    const sent = node((req) => lying(req, f));
    S.wl.flow.pay = { to: H, amt: "5" };
    press(S, "Review");
    await settle();
    const ok = all(WL.walletPage(S, { rerender() {}, go() {}, flash() {} }).main, "button").find((x) => textOf(x).trim() === "Approve");
    if (ok) { ok.click(); await settle(); }
    assert.equal(au.calls.length, 0, `${name}: the passkey was asked`);
    assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 0, `${name}: it was sent`);
    assert.match(S.wl.msg[1], REFUSED, name);
  }
});

test("must fail on 0.31.0: a signer signs the ID the page computed, from the typed data it built, never the node's", async () => {
  const code = API.codeSigner(Uint8Array.from({ length: 16 }, (_, i) => i));
  const req = lockReq(1, { signer: { keyType: 5, keyAddress: code.keyAddress } });
  const honest = draftOf(req);
  node(() => honest);
  const d = await API.draft(req, ctx());
  assert.notEqual(d.typedData, honest.typedData, "the page's own typed data, not the node's object");
  assert.equal(d.txId, C.eip712Digest(d.typedData));
  assert.equal(API.idOf(d), d.txId);
  // a draft this page didn't check is never signed, by the code or a passkey
  let signed = 0;
  const inner = code.code.sign;
  code.code.sign = (id) => { signed++; return inner(id); };
  await assert.rejects(API.approveDrafts([honest], [{ signer: code }]), (e) => e.words === "This app didn't check that change, so nothing was signed.");
  await assert.rejects(API.approveDrafts([{ ...d }], [{ signer: code }]), "a copy of a checked draft isn't checked");
  assert.equal(signed, 0, "the code never signed");
  const [sigs] = await API.approveDrafts([d], [{ signer: code }]);
  assert.equal(signed, 1);
  assert.equal(K.verify5(P256.fromHex(d.txId), P256.fromHex(sigs[0].sig), P256.fromHex(sigs[0].proof)), code.keyAddress);
  code.code.forget();
});

test("control, 0.31.0 refused it too: a node's txId that isn't the digest of its own typed data is refused", () => {
  const req = lockReq();
  refused({ ...draftOf(req), txId: "0x" + "77".repeat(32) }, req, {}, "a txId of another change");
});

// 0.31.1's checkedTyped registered a request's typed data for signing after
// checking only its types and its digest (found 3 Dec): another network,
// an Auto-approve key, any line, any fee and
// an ended window all passed. It is gone; a request Sign a request reads
// goes through the whole check (checkDescribed, tools/txtypes312.test.mjs).
test("a request Sign a request read is signed by the page's own digest of it, after the whole check (checkDescribed)", async () => {
  assert.equal(API.checkedTyped, undefined, "no side door into the checked drafts");
  const req = payReq();
  const honest = draftOf(req, { realBytes: true });
  const read = (x, o = {}) => ({ typedData: x.typedData, txId: x.txId, unsigned: x.unsigned, ...o });
  const o = ctx({ walletRules: null });
  const code = API.codeSigner(Uint8Array.from({ length: 16 }, (_, i) => 9 * i));
  const d = API.checkDescribed(read(honest, { txId: honest.txId.toUpperCase().replace("0X", "0x") }), o);
  assert.equal(API.idOf(d), C.eip712Digest(honest.typedData));
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.typedData.message.body), "what is signed can't be changed");
  const [sigs] = await API.approveDrafts([d], [{ signer: code }]);
  assert.equal(K.verify5(P256.fromHex(d.txId), P256.fromHex(sigs[0].sig), P256.fromHex(sigs[0].proof)), code.keyAddress);
  const refusedFor = (why) => (e) => e.words === API.MISMATCH_WORDS && e.detail === why;
  assert.throws(() => API.checkDescribed(read(honest, { txId: "0x" + "77".repeat(32) }), o), refusedFor("what you would approve isn't this change"));
  // a stray body key, which leaves the digest as it was
  const stray = lying(req, (t) => { t.message.body.note = "x"; }, { realBytes: true });
  assert.equal(stray.txId, honest.txId, "the stray key leaves the digest as it was");
  assert.throws(() => API.checkDescribed(read(stray), o), refusedFor("it carries something you didn't ask for, or leaves out part of the change"));
  // another kind's name over a payment's types, no kind at all, a type more
  const renamed = lying(req, (t) => { t.primaryType = "PolicySet"; }, { realBytes: true });
  assert.throws(() => API.checkDescribed(read(renamed, { txId: honest.txId }), o), refusedFor("it isn't written the way the chain writes this change"));
  assert.throws(() => API.checkDescribed(read(honest, { typedData: { ...honest.typedData, primaryType: undefined } }), o), refusedFor("this app doesn't sign that kind of change"));
  const extraType = lying(req, (t) => { t.types.Note = [{ name: "x", type: "string" }]; }, { realBytes: true });
  assert.throws(() => API.checkDescribed(read(extraType), o), refusedFor("it isn't written the way the chain writes this change"));
  await assert.rejects(API.approveDrafts([{ txId: honest.txId }], [{ signer: code }]), "a bare txId is never signed");
  code.code.forget();
});

test("a pasted request is never a proposal's step, however well formed: those are signed on the proposal's own page", () => {
  // the one whole check of a reading (checkDescribed), which Sign a request
  // and the passkey approval sign through: its sentence, the reason as detail
  const words = (e) => e.words === API.MISMATCH_WORDS && e.detail === "a proposal's steps are signed only on the proposal's own page";
  const id = "0x" + "5a".repeat(32);
  const steps = {
    PROPOSAL_APPROVE: { proposalId: id, approvals: [] },
    PROPOSAL_EXECUTE: { proposalId: id, repReads: [] },
    PROPOSAL_CREATE: { account: word(W), expiresAt: String(NOW + 86_400_000), opType: 0x0901, action: payBody() },
  };
  assert.deepEqual(Object.keys(steps).sort(), [...C.SIGN_FIRST_ONLY].sort(), "every step the list names");
  for (const [op, body] of Object.entries(steps)) {
    const d = draftOf({ opType: C.TX_TYPES[op].op, signer: W, keyType: 6, body });
    assert.throws(() => API.checkDescribed({ typedData: d.typedData, txId: d.txId, unsigned: d.unsigned }, ctx({ walletRules: null })), words, op);
  }
  // the same list Sign a request keeps out
  assert.equal(K2.SIGN_FIRST_ONLY, C.SIGN_FIRST_ONLY);
});

// ---------------------------------------------------------------- the solo stop
// A recovery started with the recovery code alone, `appliesInMs` ahead: on
// the stop page, "Stop it with this computer alone".
function soloStopping(d, appliesInMs) {
  const au = authenticator(d);
  NAV(au);
  const S = walletOn("/wallet/stop", au);
  const W = au.kept.keyAddress.toLowerCase();
  const applies = NOW + appliesInMs;
  S.wl.reads[W].pending = { kind: "recovery", appliesAtMs: applies, id: "0x" + "ab".repeat(32) };
  const holds = [];
  const sent = node((req) => draftOf(req));
  const real = globalThis.fetch;
  globalThis.fetch = async (path, o = {}) => {
    if (path === API.HOLD) { holds.push(JSON.parse(o.body)); sent.push([path, JSON.parse(o.body)]); return { ok: true, status: 200, json: async () => ({ data: {} }) }; }
    return real(path, o);
  };
  const held = () => (API.walletOf(S.wl.mem, W).held || []).filter((x) => x.kind === "stop");
  return { S, W, au, applies, holds, sent, held };
}

test("the solo stop: \"Stop it with this computer alone\" asks this computer's passkey once, signs the stop and hands it to the node to send on the recovery's last day", async () => {
  // the recovery in 2 hours: its last day is now, so the stop goes now
  const s = soloStopping(8721n, 2 * 3_600_000);
  press(s.S, "Stop it with this computer alone");
  await settle();
  assert.equal(s.au.calls.length, 1, "the passkey is asked once");
  assert.ok(s.S.wl.msg && s.S.wl.msg[0] === false, `no failure: ${s.S.wl.msg && s.S.wl.msg[1]}`);
  const x = s.held()[0];
  assert.ok(x, "the stop is kept");
  assert.equal(s.holds.length, 1, "handed to the node");
  assert.equal(s.holds[0].txId, x.txId);
  assert.equal(x.byNode, true, "the node holds it");
  assert.equal(Number(x.sendAt), NOW);
  assert.equal(Number(x.until), s.applies - 30 * 60_000, "valid until half an hour before the recovery");
  assert.ok(API.walletOf(s.S.wl.mem, s.W).activity.some((a) => a.kind === "stopped" && a.txId === x.txId), "its record");
  // what was signed: the passkey signed this txId, the digest of the typed
  // data drafted for the stop asked: a stop of a recovery (kind 2) of this
  // proposal, in the solo stop's own line, valid until half an hour before
  // the recovery
  const asked = s.sent.filter(([path]) => path === API.DRAFT).map(([, body]) => body);
  assert.equal(asked.length, 1);
  const signed = draftOf(asked[0]);
  assert.equal(signed.txId, x.txId, "the held stop is the one drafted");
  assert.equal("0x" + Buffer.from(new Uint8Array(s.au.calls[0].publicKey.challenge)).toString("hex"), x.txId.toLowerCase(), "the passkey signed that txId");
  const { header, body } = signed.typedData.message;
  assert.equal(Number(body.kind), 2, "a recovery's stop");
  assert.equal(String(body.proposalId).toLowerCase(), "0x" + "ab".repeat(32), "this recovery");
  assert.equal(Number(header.nonceLane), API.LANE.SOLO_STOP, "the solo stop's own line");
  assert.equal(Number(header.notBefore), NOW, "sent on the recovery's last day");
  assert.equal(Number(header.expiresAt), s.applies - 30 * 60_000, "valid until half an hour before the recovery");
  // its words: the node holds it, so nothing asks to keep this computer on
  assert.equal(s.S.wl.msg[1], SW.soloStopWords(NOW, NOW + R.DEFAULT_RECOVERY_DAYS * R.DAY_MS, { byNode: true }, SW.devOf(API.walletOf(s.S.wl.mem, s.W))));
  assert.doesNotMatch(s.S.wl.msg[1], /leave it open/);
});

test("the solo stop's held entry keeps the recovery's own time, whether the node holds it now or it waits for its day", async () => {
  for (const [label, inMs, byNode] of [["its day now", 2 * 3_600_000, true], ["its day in 3 days", 4 * 86_400_000, false]]) {
    const s = soloStopping(8731n, inMs);
    press(s.S, "Stop it with this computer alone");
    await settle();
    const x = s.held()[0];
    assert.ok(x, `${label}: the stop is kept`);
    assert.equal(Number(x.recoveryAt), s.applies, `${label}: the recovery's own time`);
    assert.equal(x.byNode, byNode, label);
    assert.equal(s.holds.length, byNode ? 1 : 0, label);
    assert.equal(Number(x.sendAt), byNode ? NOW : s.applies - R.DAY_MS, `${label}: sent on the recovery's last day`);
    // its words: kept on only while this computer is the one to send it
    assert.equal(/leave it open on this computer/.test(s.S.wl.msg[1]), !byNode, label);
  }
});

test("the solo stop's words ask to keep this computer on only while it is the one to send the stop: once the node holds it, they say the validator sends it then, that a restart forgets it, and to look after that time and stop it again", () => {
  const stopAt = Date.UTC(2026, 11, 9, 12), next = Date.UTC(2026, 11, 16, 12), o = { utc: true };
  const own = SW.soloStopWords(stopAt, next, o);
  assert.match(own, / Open the 6529 app after .+ and leave it open on this computer until this record says it was sent\. Meanwhile, /);
  const held = SW.soloStopWords(stopAt, next, { ...o, byNode: true });
  const at = SW.when(stopAt, o);
  assert.doesNotMatch(held, /leave it open/);
  assert.ok(held.includes(`after ${at}`), held);
  assert.ok(held.includes("still waiting, stop it again"), held);
  assert.ok(held.includes(` Your validator sends it at ${at}. If it restarts before then, as it does to update, it forgets the stop. So after ${at}, open the 6529 app: if the recovery is still waiting, stop it again. Meanwhile, `), held);
  assert.equal(held, own.replace(/ Open the 6529 app after .+ until this record says it was sent\./, ` Your validator sends it at ${at}. If it restarts before then, as it does to update, it forgets the stop. So after ${at}, open the 6529 app: if the recovery is still waiting, stop it again.`));
});

// ---------------------------------------------------------------- the next number, and a payment confirmed
test("a change's steps carry the next number only within one namespace: a device removal's end of an identity's Auto-approve takes its own", () => {
  const W = "0x" + "a7".repeat(20), ID = "0x" + "61".repeat(32), Z0 = "0x" + "0".repeat(64);
  const word = "0x" + "0".repeat(24) + W.slice(2);
  const header = { principal: Z0, keyId: word, nonceLane: 0, nonce: "7" };
  // the rules, then the identity's revoke: another principal, so none
  assert.equal(WL.nonceAfter(header, { op: API.OP.CAPABILITY_REVOKE, lane: API.LANE.EVERYDAY, principal: ID }, W), undefined);
  // the same wallet, principal and line: the next number
  assert.equal(WL.nonceAfter(header, { op: API.OP.WALLET_LOCK, lane: API.LANE.EVERYDAY }, W), "8");
  // another line: none
  assert.equal(WL.nonceAfter(header, { op: API.OP.WALLET_LOCK, lane: API.LANE.SAFETY }, W), undefined);
  // two revokes of one identity: the second follows the first
  assert.equal(WL.nonceAfter({ ...header, principal: ID, nonce: "3" }, { op: API.OP.CAPABILITY_REVOKE, lane: API.LANE.EVERYDAY, principal: ID }, W), "4");
  // the change's own principal stands for a step that names none
  assert.equal(WL.nonceAfter({ ...header, principal: ID }, { op: API.OP.CAPABILITY_REVOKE, lane: API.LANE.EVERYDAY }, W, ID), "8");
  // the real removal: the rules then a revoke of the identity's grant
  const removal = WL.removalSteps({ policy: R.defaultPolicy([W, "0x" + "e5".repeat(20)], B, H) }, { address: "0x" + "e5".repeat(20), grants: [{ grantId: "0x" + "63".repeat(32), version: 1, principalId: ID }] });
  assert.equal(removal.length, 2);
  assert.equal(WL.nonceAfter(header, removal[1], W), undefined, "today's n+1 across principals would be refused or contest the identity's number");
});

test("Pay: the payment reads \"Sent. Confirming…\" until a block has it, and is a payment only then", async () => {
  const au = authenticator(8643n);
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: au.get } }, configurable: true });
  const S = walletOn("/wallet/pay", au);
  const sent = node((req) => draftOf(req));
  S.wl.flow.pay = { to: H, amt: "5" };
  press(S, "Review");
  await settle();
  press(S, "Approve");
  await settle();
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 1);
  const W = au.kept.keyAddress.toLowerCase();
  const rec = () => API.walletOf(S.wl.mem, W).activity.find((x) => x.kind === "payment");
  assert.equal(rec().state, "sent", "sent, not paid");
  const page = () => { S.path = "/wallet/activity"; return textOf(WL.walletPage(S, { rerender() {}, go() {}, flash() {} }).main); };
  assert.match(page(), /Sent\. Confirming the payment with the 6529 network…/);
  assert.doesNotMatch(page(), /^Paid /m);
  // a node that never reports a block: still confirming, nothing recorded as paid
  const answer = { v: null };
  const get = (key, path, ms, ok, err) => { if (path.startsWith(`${API.ID_API}/tx/`)) { if (answer.v) ok({ data: answer.v }); else err({ status: 404 }); } };
  WL.walletReads(S, get);
  assert.equal(rec().state, "sent", "no block yet: still sent");
  assert.match(page(), /Sent\. Confirming the payment/);
  // in a block: a payment
  answer.v = { txId: rec().txId, status: "in_block" };
  WL.walletReads(S, get);
  assert.equal(rec().state, "in");
  assert.doesNotMatch(page(), /Sent\. Confirming the payment/);
  // refused when it was run: its fee was still taken; gone and settled:
  // nothing paid; no "Pay again" while the wallet is locked
  const failed = { kind: "payment", state: "failed", why: "WALLET_LOCKED", txId: "0x1", sentAt: NOW, settled: true };
  assert.equal(WL.confirmWords(failed)[1], "The payment didn't go through: the wallet is locked. Its fee was still taken. Pay again.");
  assert.equal(WL.confirmWords(failed, NOW, null, { locked: true })[1], "The payment didn't go through: the wallet is locked. Its fee was still taken.");
  // refused in a block not yet final: no "Pay again" yet
  assert.equal(WL.confirmWords({ ...failed, settled: false })[1], "The payment didn't go through: the wallet is locked.");
  assert.equal(WL.confirmWords({ kind: "payment", state: "gone", settled: true, txId: "0x1", sentAt: NOW, until: NOW + 3_600_000 })[1], "The payment didn't go through: the 6529 network no longer has it, and its time to go through is over. Nothing was paid. Pay again.");
  // gone, not settled: it can still go through
  assert.match(WL.confirmWords({ kind: "payment", state: "gone", txId: "0x1", sentAt: NOW, until: NOW + 3_600_000 })[1], /^The payment can still go through: the 6529 network may still have it\. Check back after /);
  for (const r of [failed, { ...failed, why: null }, { kind: "payment", state: "gone", txId: "0x1", sentAt: NOW }, { kind: "payment", state: "sent", txId: "0x1", sentAt: NOW - 80 * 60_000 },
    ...Object.keys(WL.PAY_UNSURE).map((why) => ({ kind: "payment", state: "sent", txId: "0x1", sentAt: NOW, unsure: why })), { kind: "payment", state: "gone", txId: "0x1", sentAt: NOW - 3 * 3_600_000, until: NOW - 2 * 3_600_000 }]) {
    assert.doesNotMatch(WL.confirmWords(r, NOW, new Set(["0x1"]))[1], /block|validator/i, "plain words");
  }
  assert.doesNotMatch(WL.PAY_STUCK_WORDS, /block|validator/i);
});

test("a held payment: its own words while held; once sent at its time, \"Sent. Confirming…\" until a block has it", () => {
  const au = authenticator(8644n);
  const S = walletOn("/wallet/activity", au);
  const W = au.kept.keyAddress.toLowerCase();
  const txId = "0x" + "4e".repeat(32);
  const mem = API.walletOf(S.wl.mem, W);
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...mem, activity: [{ kind: "payment", amount: (5n * R.BASE).toString(), to: H, fee: "0", txId, at: NOW, sendAt: NOW + 3_600_000 }],
    held: [{ submit: {}, sendAt: NOW + 3_600_000, txId, kind: "payment", byNode: true, amount: (5n * R.BASE).toString(), to: "Ben" }] });
  const page = () => textOf(WL.walletPage(S, { rerender() {}, go() {}, flash() {} }).main);
  S.wl.flow.heldList = [{ txId, state: "waiting" }];
  assert.doesNotMatch(page(), /Sent\. Confirming/, "while held: its own words");
  // the node sent it at its time: the record is sent, and confirming
  S.wl.flow.heldList = [{ txId, state: "sent" }];
  assert.match(page(), /Sent\. Confirming the payment with the 6529 network…/);
  assert.equal(API.walletOf(S.wl.mem, W).activity[0].state, "sent");
});

// ---------------------------------------------------------------- a payment is settled only once it can't go through
// Its window: its signed header's expiresAt. A node that no longer has it
// (404) doesn't settle it while a peer's pool may still: not before the
// chain's head is past its window, with half a minute for the answer, and
// this computer's clock past it with the ten minutes it may run ahead; and
// only while the node's chain read is up, on two answers CHAIN_UP_MS apart.
const U = NOW + 3_600_000;
const T1 = "0x" + "71".repeat(32), T2 = "0x" + "72".repeat(32);
const RQ = "0x" + "9a".repeat(16);
const AA = { rerender() {}, go() {}, flash() {} };
// This computer's clock, and the node's, at `t` for `fn`.
const at = (S, t, fn) => { const real = Date.now; Date.now = () => t; S.now = () => t / 1000; try { return fn(); } finally { Date.now = real; S.now = () => NOW / 1000; } };
// The node's chain read with its head at `head`, last answered at `when`
// (null: its last answer was a failure, a 503 while it reads its chain).
// `fin`: its finalized block's time, where it has one.
const chainRead = (S, head, when, fin, finHeight = 80) => { S.chain = { ...CHAIN, head: { height: 90, slot: 90, time: head, root: Z }, ...(fin === undefined ? {} : { finalized: { height: finHeight, slot: finHeight, time: fin, root: Z, epoch: 10 } }) }; S.chainAt = when === null ? 0 : when; };
const persist = (S) => window.localStorage.setItem("6529.wallets.v1", JSON.stringify(S.wl.mem));
function paying(seed = {}) {
  const au = authenticator(8650n);
  const S = walletOn("/wallet/activity", au);
  const W = au.kept.keyAddress.toLowerCase();
  const mem = API.walletOf(S.wl.mem, W);
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...mem, paidRequests: [{ id: RQ, at: NOW, txId: T1 }],
    activity: [{ kind: "payment", amount: (5n * R.BASE).toString(), to: H, fee: "0", txId: T1, at: NOW, sendAt: null, requestId: RQ, until: U, state: "sent", sentAt: NOW, ...seed }] });
  const asked = [], answers = {};
  const reads = () => WL.walletReads(S, (key, path, ms, ok, err) => {
    if (!path.startsWith(`${API.ID_API}/tx/`)) return;
    const id = path.slice(path.lastIndexOf("/") + 1);
    asked.push(id);
    // 503: the node is busy, or has no chain read yet
    if (answers[id] === 503) err({ status: 503 }); else if (answers[id] && typeof answers[id] === "object") ok({ data: { txId: id, ...answers[id] } }); else if (answers[id]) ok({ data: { txId: id, status: answers[id] } }); else err({ status: 404 });
  });
  const rec = (id = T1) => API.walletOf(S.wl.mem, W).activity.find((x) => x.txId.toLowerCase() === id.toLowerCase());
  const marked = (id = T1) => (API.walletOf(S.wl.mem, W).paidRequests || []).some((x) => x.id === RQ && x.txId === id);
  const words = () => WL.confirmWords(rec(), Date.now(), S.wl.heard)[1];
  return { S, W, reads, asked, answers, rec, marked, words };
}

test("a payment the node no longer has stays paid while it can still go through: this computer's clock ten minutes ahead", () => {
  const p = paying();
  // this computer's clock 3 minutes past the window, the chain's head 3
  // minutes before it: gone from this node, not settled
  at(p.S, U + 180_000, () => {
    chainRead(p.S, U - 180_000, U + 180_000);
    p.reads();
    assert.equal(p.rec().state, "gone");
    assert.ok(!p.rec().settled, "not settled: a peer's pool may still have it");
    assert.ok(p.marked(), "its request is still taken");
    assert.match(p.words(), /^The payment can still go through: the 6529 network may still have it\. Check back after /);
    assert.doesNotMatch(p.words(), /block|validator/i);
  });
  // the chain's head past the window, this computer's clock not yet past it
  // with its ten minutes: still not settled
  at(p.S, U + 400_000, () => { chainRead(p.S, U + 60_000, U + 400_000); p.reads(); });
  at(p.S, U + 430_000, () => { chainRead(p.S, U + 90_000, U + 430_000); p.reads(); });
  assert.ok(!p.rec().settled, "within the ten minutes: not settled");
  assert.ok(p.marked());
  // it reached a block from a peer's pool: a payment, still paid, and the
  // "can still go through" line goes
  assert.equal(p.S.wl.msg[3], T1.toLowerCase());
  p.answers[T1] = "in_block";
  at(p.S, U + 460_000, () => { chainRead(p.S, U + 120_000, U + 460_000); p.reads(); });
  assert.equal(p.rec().state, "in");
  assert.ok(p.marked(), "in a block: paid");
  assert.equal(p.S.wl.msg, null, "the stale line is cleared");
});

test("a node that has just restarted answers 404 while its chain read is down: nothing is settled; once its read is up, the payment in a block is paid", () => {
  const p = paying({ state: "gone" });
  const late = U + 20 * 60_000;
  // past the window by both clocks, but the chain read's last answer was a
  // failure (a 503 while the node reads its chain again)
  at(p.S, late, () => { chainRead(p.S, late - 60_000, null); p.reads(); });
  at(p.S, late + 25_000, () => { chainRead(p.S, late - 60_000, null); p.reads(); });
  assert.ok(!p.rec().settled, "chain read down: not settled");
  assert.ok(p.marked(), "its request is still taken");
  at(p.S, late + 25_000, () => assert.equal(p.words(), "Checking the payment with the 6529 network…"));
  // a chain read older than CHAIN_UP_MS, or a node not answering at all: the same
  at(p.S, late + 50_000, () => { chainRead(p.S, late, late + 50_000 - WL.CHAIN_UP_MS - 1); p.reads(); });
  at(p.S, late + 80_000, () => { chainRead(p.S, late, late + 80_000); p.S.lost = true; p.reads(); p.S.lost = false; });
  at(p.S, late + 110_000, () => { chainRead(p.S, late, late + 110_000 - WL.CHAIN_UP_MS - 1); p.reads(); });
  assert.ok(!p.rec().settled);
  assert.ok(p.marked());
  assert.ok(p.asked.filter((x) => x === T1.toLowerCase()).length >= 5, "still asked about");
  // its read is back: it was in a block all along
  p.answers[T1.toLowerCase()] = "final";
  at(p.S, late + 140_000, () => { chainRead(p.S, late + 130_000, late + 140_000); p.reads(); });
  assert.equal(p.rec().state, "in");
  assert.ok(p.marked());
});

test("past its window by the chain and this computer, with the chain read up, a payment settles on the second answer CHAIN_UP_MS after the first; then it is asked no more; a later session reading it in a block makes it a payment again", () => {
  const p = paying({ state: "gone" });
  const t0 = U + 11 * 60_000, head = U + 60_000;
  at(p.S, t0, () => { chainRead(p.S, head, t0); p.reads(); });
  assert.ok(!p.rec().settled, "one answer: not yet");
  at(p.S, t0 + 5_000, () => { chainRead(p.S, head + 5_000, t0 + 5_000); p.reads(); });
  assert.ok(!p.rec().settled, "a second answer within CHAIN_UP_MS: not yet");
  assert.ok(p.marked());
  const t1 = t0 + WL.CHAIN_UP_MS + 1_000;
  at(p.S, t1, () => { chainRead(p.S, head + 20_000, t1); p.reads(); });
  assert.equal(p.rec().settled, true);
  assert.ok(!p.marked(), "settled: its request can be paid again");
  at(p.S, t1, () => assert.equal(p.words(), "The payment didn't go through: the 6529 network no longer has it, and its time to go through is over. Nothing was paid. Pay again."));
  assert.equal(p.S.wl.msg[0], true, "said at once");
  // settled: asked no more in this session
  const n = p.asked.length;
  at(p.S, t1 + 30_000, () => { chainRead(p.S, head + 50_000, t1 + 30_000); p.reads(); p.reads(); });
  assert.equal(p.asked.length, n, "no reads once settled");
  // a later session asks once: in a block after all, it is a payment, and
  // its request's mark is back
  p.S.wl.heard = new Set();
  p.answers[T1.toLowerCase()] = "in_block";
  at(p.S, t0 + 3_600_000, () => { chainRead(p.S, head + 3_600_000, t0 + 3_600_000); p.reads(); });
  assert.equal(p.rec().state, "in");
  assert.equal(p.rec().settled, false);
  assert.ok(p.marked(), "its request's mark is back");
  assert.equal(p.S.wl.msg, null, "the settled alert is cleared");
  const m = p.asked.length;
  at(p.S, t0 + 3_610_000, () => p.reads());
  assert.equal(p.asked.length, m, "in a block: asked no more");
});

test("P1 gone, the request paid again by P2, P2 in a block, then P1's window over: only P1's mark comes off, so the request still reads paid and isn't open for a P3", async () => {
  const au = authenticator(8651n);
  NAV(au);
  const S = walletOn("/wallet/pay", au);
  const W = au.kept.keyAddress.toLowerCase();
  node((req) => draftOf(req, { now: Date.now() }));
  const ask = { v: 1, ask: "pay", wallet: H, id: RQ, amount: (5n * R.BASE).toString(), until: NOW + 86_400_000 };
  const clockAt = (t) => { Date.now = () => t; S.now = () => t / 1000; };
  const payIt = async () => {
    S.path = "/wallet/pay";
    S.wl.flow.pay = { to: H, amt: "5", request: ask, reqCheck: { ok: true } };
    press(S, "Review");
    await settle();
    press(S, "Approve");
    await settle();
  };
  const card = () => { S.path = "/wallet/pay"; S.wl.flow.pay = { to: H, amt: "5", request: ask, reqCheck: { ok: true } }; return textOf(WL.walletPage(S, AA).main); };
  const mem = () => API.walletOf(S.wl.mem, W);
  const answers = {};
  const reads = () => WL.walletReads(S, (key, path, ms, ok, err) => {
    if (!path.startsWith(`${API.ID_API}/tx/`)) return;
    const id = path.slice(path.lastIndexOf("/") + 1);
    if (answers[id]) ok({ data: { txId: id, status: answers[id] } }); else err({ status: 404 });
  });
  try {
    clockAt(NOW);
    await payIt();
    const p1 = mem().activity.find((x) => x.kind === "payment");
    assert.equal(p1.requestId, RQ);
    assert.deepEqual(mem().paidRequests.map((x) => x.txId), [p1.txId], "the mark names its payment");
    assert.match(card(), /You sent a payment for this request\. It isn't paid until the 6529 network confirms it\./);
    // P1 gone from the node
    clockAt(NOW + 180_000);
    reads();
    assert.equal(mem().activity.find((x) => x.txId === p1.txId).state, "gone");
    // R paid again: P2
    clockAt(NOW + 240_000);
    await payIt();
    const p2 = mem().activity.find((x) => x.kind === "payment" && x.txId !== p1.txId);
    assert.ok(p2, "a second payment");
    assert.equal(mem().paidRequests.length, 2);
    // P2 in a block: the request is paid
    answers[p2.txId.toLowerCase()] = "in_block";
    clockAt(NOW + 300_000);
    reads();
    assert.equal(mem().activity.find((x) => x.txId === p2.txId).state, "in");
    assert.match(card(), /You paid this request on /);
    // P1's window over, by the chain and this computer, read twice with the chain read up
    const t0 = Number(p1.until) + 11 * 60_000;
    clockAt(t0);
    chainRead(S, Number(p1.until) + 60_000, t0);
    reads();
    clockAt(t0 + WL.CHAIN_UP_MS + 1_000);
    chainRead(S, Number(p1.until) + 90_000, t0 + WL.CHAIN_UP_MS + 1_000);
    reads();
    assert.equal(mem().activity.find((x) => x.txId === p1.txId).settled, true, "P1 settled");
    assert.deepEqual(mem().paidRequests.map((x) => x.txId), [p2.txId], "only P1's mark came off");
    const t = card();
    assert.match(t, /You paid this request on /, "still paid: not open for a third payment");
    assert.doesNotMatch(t, /asks for 5/);
  } finally {
    Date.now = () => NOW;
  }
});

test("a change's steps carry each namespace's own next number: revokes in ID1, ID2, then ID1 again: the third follows the first, through change()", async () => {
  const Wa = "0x" + "a7".repeat(20), ID1 = "0x" + "61".repeat(32), ID2 = "0x" + "62".repeat(32);
  const wd = "0x" + "0".repeat(24) + Wa.slice(2);
  const hd = (principal, nonce) => ({ principal, keyId: wd, nonceLane: 0, nonce });
  const rv = (principal) => ({ op: API.OP.CAPABILITY_REVOKE, lane: API.LANE.EVERYDAY, principal });
  assert.equal(WL.nonceFor([hd(ID1, "3"), hd(ID2, "5")], rv(ID1), Wa), "4");
  assert.equal(WL.nonceFor([hd(ID1, "3"), hd(ID2, "5"), hd(ID1, "4")], rv(ID2), Wa), "6");
  assert.equal(WL.nonceFor([hd(ID1, "3")], rv(ID2), Wa), undefined);
  assert.equal(WL.nonceFor([], rv(ID1), Wa), undefined);
  // change() itself, with a node that numbers each namespace from its own count
  const au = authenticator(8652n);
  NAV(au);
  const S = walletOn("/wallet/devices", au);
  const count = { [ID1]: 3, [ID2]: 5 };
  const sent = node((req) => draftOf({ ...req, nonce: req.nonce !== undefined ? req.nonce : String(count[String(req.principal).toLowerCase()]) }));
  const w = API.walletOf(S.wl.mem, au.kept.keyAddress.toLowerCase());
  const grant = (n) => ({ grantId: "0x" + n.repeat(32), expectedVersion: 1, p2pSeqCutoff: null });
  const ok = await WL.change(S, AA, w, { op: API.OP.CAPABILITY_REVOKE, principal: ID1, body: grant("63"), record: { kind: "autoapprove-ended" },
    extra: [{ op: API.OP.CAPABILITY_REVOKE, lane: API.LANE.EVERYDAY, solo: true, principal: ID2, body: grant("64") }, { op: API.OP.CAPABILITY_REVOKE, lane: API.LANE.EVERYDAY, solo: true, principal: ID1, body: grant("65") }] });
  assert.equal(ok, true, S.wl.msg && S.wl.msg[1]);
  const drafts = sent.filter(([pth]) => pth === API.DRAFT).map(([, b]) => b);
  assert.deepEqual(drafts.map((d) => [d.principal, d.nonce === undefined ? null : String(d.nonce)]), [[ID1, null], [ID2, null], [ID1, "4"]]);
  assert.equal(sent.filter(([pth]) => pth === API.SUBMIT).length, 3, "all three sent");
});

test("a request's card: confirming while its payment confirms, its time while held, paid once in a block; a held payment cancelled, missed or refused at its send leaves the request open", async () => {
  const au = authenticator(8653n);
  NAV(au);
  const S = walletOn("/wallet/activity", au);
  const W = au.kept.keyAddress.toLowerCase();
  const ask = { v: 1, ask: "pay", wallet: H, id: RQ, amount: (5n * R.BASE).toString(), until: NOW + 86_400_000 };
  const card = () => { const was = S.path; S.path = "/wallet/pay"; S.wl.flow.pay = { to: H, amt: "5", request: ask, reqCheck: { ok: true } }; const t = textOf(WL.walletPage(S, AA).main); S.path = was; return t; };
  const seed = (rec, held) => { const mem = API.walletOf(S.wl.mem, W); S.wl.mem = API.upsertWallet(S.wl.mem, { ...mem, paidRequests: [{ id: RQ, at: NOW, txId: rec.txId }], activity: [rec], held: held ? [held] : [] }); persist(S); };
  const marked = () => (API.walletOf(S.wl.mem, W).paidRequests || []).some((x) => x.id === RQ);
  const pay = (txId, extra = {}) => ({ kind: "payment", amount: (5n * R.BASE).toString(), to: H, fee: "0", txId, at: NOW, sendAt: null, requestId: RQ, until: U, ...extra });
  const OPEN = /asks for 5 \$fake6529/;
  // sent, confirming: not "You paid"
  seed(pay(T1, { state: "sent", sentAt: NOW }));
  assert.match(card(), /You sent a payment for this request\. It isn't paid until the 6529 network confirms it\./);
  assert.doesNotMatch(card(), /You paid this request/);
  // gone, not settled: still not paid, and not open
  seed(pay(T1, { state: "gone", sentAt: NOW }));
  assert.match(card(), /You sent a payment for this request\./);
  // in a block: paid
  seed(pay(T1, { state: "in", sentAt: NOW }));
  assert.match(card(), /You paid this request on /);
  // held for its time: says when
  const later = NOW + 3_600_000;
  const held = (extra = {}) => ({ submit: { unsigned: "0x00", signatures: [] }, sendAt: later, until: later + 15 * 60_000, txId: T2, kind: "payment", byNode: true, amount: (5n * R.BASE).toString(), to: "Ben", ...extra });
  seed(pay(T2, { sendAt: later, until: later + 15 * 60_000 }), held());
  assert.match(card(), /Your payment for this request is set to be sent on .+\. It isn't paid yet\./);
  // cancelled on Activity: the request is open again
  node(() => null);
  S.path = "/wallet/activity";
  S.wl.flow.heldList = [{ txId: T2, state: "waiting" }];
  press(S, "Cancel");
  await settle();
  assert.ok(!marked(), "cancelled: unmarked");
  assert.match(card(), OPEN);
  // the node's list no longer has it (a restart empties it): it may have
  // gone, so it is "sent", the request isn't open, and GET /tx decides
  seed(pay(T2, { sendAt: later, until: later + 15 * 60_000 }), held());
  const reads = () => WL.walletReads(S, (key, path, ms, ok) => { if (path === API.HOLD) ok({ data: [] }); });
  at(S, later + 10 * 60_000, () => reads());
  assert.ok(marked(), "after its time: still taken");
  assert.equal(API.walletOf(S.wl.mem, W).activity[0].state, "sent");
  at(S, later + 16 * 60_000, () => reads());
  assert.ok(marked(), "after its end: the list alone takes no mark off");
  assert.match(card(), /You sent a payment for this request\./);
  // the node's own "refused" (its hold says so for a timeout after its
  // pool took it, too): it may have gone, "sent", the request not open
  seed(pay(T2, { sendAt: later, until: later + 15 * 60_000 }), held());
  at(S, later + 60_000, () => WL.walletReads(S, (key, path, ms, ok) => { if (path === API.HOLD) ok({ data: [{ txId: T2, state: "refused" }] }); }));
  assert.ok(marked(), "refused by the node: still taken");
  assert.equal(API.walletOf(S.wl.mem, W).activity[0].state, "sent");
  // refused at its send by this page (a node with no hold route): the same
  seed(pay(T2, { sendAt: NOW - 1, until: NOW + 15 * 60_000 }), held({ byNode: false, noRoute: true, sendAt: NOW - 1, until: NOW + 15 * 60_000 }));
  globalThis.fetch = async () => ({ ok: false, status: 400, json: async () => ({ error: "refused" }) });
  WL.walletPage(S, AA);
  await settle();
  assert.ok(marked(), "refused at its send: still taken");
  assert.match(textOf(WL.walletPage(S, AA).main), /Checking whether the payment was sent…/);
});

test("a held payment this page sends at its time is \"sent\" from its send, so after the save drops its held entry it reads \"Sent. Confirming…\", never \"Paid\"; the node's own send is recorded by the reads, once", async () => {
  const au = authenticator(8654n);
  NAV(au);
  const S = walletOn("/wallet/activity", au);
  const W = au.kept.keyAddress.toLowerCase();
  const rec = (txId) => ({ kind: "payment", amount: (5n * R.BASE).toString(), to: H, fee: "0", txId, at: NOW - 60_000, sendAt: NOW - 1, until: NOW + 15 * 60_000 });
  const heldOf = (txId, extra) => ({ submit: { unsigned: "0x00", signatures: [] }, sendAt: NOW - 1, until: NOW + 15 * 60_000, txId, kind: "payment", amount: (5n * R.BASE).toString(), to: "Ben", ...extra });
  const mem0 = API.walletOf(S.wl.mem, W);
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...mem0, activity: [rec(T1)], held: [heldOf(T1, { byNode: false, noRoute: true })] });
  persist(S);
  const sent = node(() => null);
  WL.walletPage(S, AA);
  await settle();
  assert.equal(sent.filter(([pth]) => pth === API.SUBMIT).length, 1, "sent at its time");
  assert.equal(API.walletOf(S.wl.mem, W).activity[0].state, "sent");
  // the save dropped its held entry; what a reload reads has the record sent
  const kept = JSON.parse(window.localStorage.getItem("6529.wallets.v1")).wallets.find((x) => x.address.toLowerCase() === W);
  assert.equal((kept.held || []).length, 0, "the held entry is gone");
  assert.equal(kept.activity[0].state, "sent");
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...API.walletOf(S.wl.mem, W), held: [] });
  const t = textOf(WL.walletPage(S, AA).main);
  assert.match(t, /Sent\. Confirming the payment with the 6529 network…/);
  assert.doesNotMatch(t, /Paid 5/);
  // the node's own send, from its list: recorded by the reads, without the
  // Activity page
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...API.walletOf(S.wl.mem, W), activity: [rec(T2)], held: [heldOf(T2, { byNode: true })] });
  const reads = () => WL.walletReads(S, (key, path, ms, ok) => { if (path === API.HOLD) ok({ data: [{ txId: T2, state: "sent" }] }); });
  reads();
  const first = API.walletOf(S.wl.mem, W).activity[0];
  assert.equal(first.state, "sent");
  // once: a later read, and the Activity page, leave it as it is
  at(S, NOW + 30_000, () => { reads(); S.wl.flow.heldList = [{ txId: T2, state: "sent" }]; WL.walletPage(S, AA); });
  assert.equal(API.walletOf(S.wl.mem, W).activity[0].sentAt, first.sentAt, "written once");
});

// ---------------------------------------------------------------- a held payment is never taken as unpaid on a missing answer
// A held payment that may have gone (the node's list no longer has it, or
// this page's send got no answer) is "sent", and GET /tx decides: its
// request's mark comes off only once it can no longer go through.
function holding(heldExtra = {}, recExtra = {}) {
  const au = authenticator(8660n);
  const S = walletOn("/wallet/activity", au);
  const W = au.kept.keyAddress.toLowerCase();
  const mem = API.walletOf(S.wl.mem, W);
  const at9 = NOW + 3_600_000, end = at9 + 15 * 60_000;
  const seed = (txId, h = {}, r = {}) => {
    const m = API.walletOf(S.wl.mem, W);
    S.wl.mem = API.upsertWallet(S.wl.mem, { ...m, paidRequests: [{ id: RQ, at: NOW, txId }],
      activity: [{ kind: "payment", amount: (5n * R.BASE).toString(), to: H, fee: "0", txId, at: NOW, sendAt: at9, requestId: RQ, until: end, ...r }],
      held: [{ submit: { unsigned: "0x00", signatures: [] }, sendAt: at9, until: end, txId, kind: "payment", byNode: true, amount: (5n * R.BASE).toString(), to: "Ben", ...h }] });
    persist(S);
  };
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...mem });
  seed(T1, heldExtra, recExtra);
  const answers = {};
  const reads = (list) => WL.walletReads(S, (key, path, ms, ok, err) => {
    if (path === API.HOLD) return ok({ data: list });
    if (!path.startsWith(`${API.ID_API}/tx/`)) return;
    const id = path.slice(path.lastIndexOf("/") + 1);
    if (answers[id] === 503) err({ status: 503 }); else if (answers[id] && typeof answers[id] === "object") ok({ data: { txId: id, ...answers[id] } }); else if (answers[id]) ok({ data: { txId: id, status: answers[id] } }); else err({ status: 404 });
  });
  const rec = (id = T1) => API.walletOf(S.wl.mem, W).activity.find((x) => x.txId.toLowerCase() === id.toLowerCase());
  const marked = (id = T1) => (API.walletOf(S.wl.mem, W).paidRequests || []).some((x) => x.id === RQ && x.txId === id);
  const by = () => WL.requestPaidBy(API.walletOf(S.wl.mem, W), RQ);
  return { S, W, at9, end, seed, answers, reads, rec, marked, by };
}

test("Pay later at 09:00, sent by the node and in a block, then the node restarts (its list empty): in the evening the payment is \"sent\", GET /tx finds it, and its request stays paid", () => {
  const h = holding();
  const eve = h.at9 + 10 * 3_600_000;
  at(h.S, eve, () => { chainRead(h.S, eve - 60_000, eve); h.reads([]); });
  assert.equal(h.rec().state, "sent", "may have gone: sent");
  assert.ok(h.marked(), "its request is still taken");
  assert.equal(h.by().kind, "sending", "not open");
  h.answers[T1.toLowerCase()] = "final";
  at(h.S, eve + 5_000, () => { chainRead(h.S, eve - 55_000, eve + 5_000); h.reads([]); });
  assert.equal(h.rec().state, "in");
  assert.ok(h.marked());
  assert.equal(h.by().kind, "paid");
  // never sent (the restart came before its time): GET /tx never finds it,
  // and it is settled only past its window, on two answers with the chain
  // read up; then its request is open
  h.seed(T2);
  at(h.S, eve, () => { chainRead(h.S, eve - 60_000, eve); h.reads([]); });
  assert.equal(h.rec(T2).state, "sent");
  at(h.S, eve + 130_000, () => { chainRead(h.S, eve + 120_000, eve + 130_000); h.reads([]); });
  assert.equal(h.rec(T2).state, "gone");
  assert.ok(h.marked(T2), "one answer: still taken");
  at(h.S, eve + 151_000, () => { chainRead(h.S, eve + 140_000, eve + 151_000); h.reads([]); });
  assert.equal(h.rec(T2).settled, true);
  assert.ok(!h.marked(T2), "settled: the request can be paid again");
});

test("this page's send at its time gets a lost answer but lands: it is \"sent\" at once; the retry refused as an old number takes no mark off; GET /tx finds it", async () => {
  const h = holding({ byNode: false, noRoute: true, sendAt: NOW - 1, until: NOW + 15 * 60_000 }, { sendAt: NOW - 1, until: NOW + 15 * 60_000 });
  // the answer is lost
  globalThis.fetch = async (path) => { if (path === API.SUBMIT) throw new Error("connection reset"); return { ok: true, status: 200, json: async () => ({}) }; };
  WL.walletPage(h.S, AA);
  await settle();
  assert.equal(h.rec().state, "sent", "may have gone: sent");
  assert.ok(h.marked());
  // it landed; the retry is refused (an old number)
  const real = Date.now;
  Date.now = () => NOW + 16_000;
  h.S.now = () => (NOW + 16_000) / 1000;
  globalThis.fetch = async (path) => (path === API.SUBMIT ? { ok: false, status: 409, json: async () => ({ error: { message: "0x0104 NONCE" } }) } : { ok: true, status: 200, json: async () => ({}) });
  try {
    WL.walletPage(h.S, AA);
    await settle();
  } finally { Date.now = real; h.S.now = () => NOW / 1000; }
  assert.ok(h.marked(), "the refusal after a lost answer takes no mark off");
  assert.equal(h.rec().state, "sent");
  assert.doesNotMatch(textOf(WL.walletPage(h.S, AA).main), /Not paid: it was refused/);
  h.answers[T1.toLowerCase()] = "in_block";
  h.reads(null);
  assert.equal(h.rec().state, "in");
  assert.ok(h.marked());
  // the tab closed before its time and opened after its end: this page's
  // own held payment is "sent" too, never "missed"
  h.seed(T2, { byNode: false, noRoute: true, sendAt: NOW - 20 * 60_000, until: NOW - 5 * 60_000 }, { sendAt: NOW - 20 * 60_000, until: NOW - 5 * 60_000 });
  WL.walletPage(h.S, AA);
  h.reads(null);
  assert.equal(h.rec(T2).state, "sent");
  assert.ok(h.marked(T2), "not taken as missed");
});

test("a busy node (503) at this page's send is tried again while the window is open, and nothing is unmarked", async () => {
  const h = holding({ byNode: false, noRoute: true, sendAt: NOW - 1, until: NOW + 15 * 60_000 }, { sendAt: NOW - 1, until: NOW + 15 * 60_000 });
  let posts = 0;
  globalThis.fetch = async (path) => { if (path === API.SUBMIT) { posts++; return posts === 1 ? { ok: false, status: 503, json: async () => ({ error: "busy" }) } : { ok: true, status: 200, json: async () => ({}) }; } return { ok: true, status: 200, json: async () => ({}) }; };
  WL.walletPage(h.S, AA);
  await settle();
  assert.equal(posts, 1);
  assert.ok(h.marked(), "busy: not refused");
  assert.equal(h.rec().state, "sent", "it may have gone: GET /tx decides");
  const real = Date.now;
  Date.now = () => NOW + 16_000;
  h.S.now = () => (NOW + 16_000) / 1000;
  try {
    WL.walletPage(h.S, AA);
    await settle();
  } finally { Date.now = real; h.S.now = () => NOW / 1000; }
  assert.equal(posts, 2, "tried again");
  assert.equal(h.rec().state, "sent");
  assert.ok(h.marked());
});

test("settling waits for the chain's final block: this computer past the window and the head past it settle nothing while the finalized block is before it; the node not answering (S.lost) settles nothing", () => {
  // this computer's clock past the window with its ten minutes; the chain's head before it
  let p = paying({ state: "gone" });
  const t0 = U + 11 * 60_000;
  at(p.S, t0, () => { chainRead(p.S, U, t0); p.reads(); });
  at(p.S, t0 + 21_000, () => { chainRead(p.S, U + 10_000, t0 + 21_000); p.reads(); });
  assert.ok(!p.rec().settled, "the chain's head isn't past the window");
  // the head past it, the finalized block before it
  p = paying({ state: "gone" });
  at(p.S, t0, () => { chainRead(p.S, U + 120_000, t0, U - 60_000); p.reads(); });
  at(p.S, t0 + 21_000, () => { chainRead(p.S, U + 140_000, t0 + 21_000, U - 40_000); p.reads(); });
  assert.ok(!p.rec().settled, "the finalized block isn't past the window");
  assert.ok(p.marked());
  // the finalized block past it: settled
  at(p.S, t0 + 42_000, () => { chainRead(p.S, U + 160_000, t0 + 42_000, U + 60_000); p.reads(); });
  at(p.S, t0 + 63_000, () => { chainRead(p.S, U + 180_000, t0 + 63_000, U + 80_000); p.reads(); });
  assert.equal(p.rec().settled, true);
  assert.ok(!p.marked());
  // the node not answering its status (S.lost), with every other condition met
  p = paying({ state: "gone" });
  p.S.lost = true;
  at(p.S, t0, () => { chainRead(p.S, U + 120_000, t0); p.reads(); });
  at(p.S, t0 + 21_000, () => { chainRead(p.S, U + 140_000, t0 + 21_000); p.reads(); });
  p.S.lost = false;
  assert.ok(!p.rec().settled, "S.lost: not settled");
  assert.ok(p.marked());
});

test("a settled payment's one read in a later session isn't used up by a 503; long past its window and unsettled, it says the network hasn't caught up", () => {
  const p = paying({ state: "gone", settled: true });
  p.answers[T1.toLowerCase()] = 503;
  p.reads();
  p.answers[T1.toLowerCase()] = "in_block";
  p.reads();
  assert.equal(p.rec().state, "in", "read again after the 503");
  // stuck
  const gone = { kind: "payment", state: "gone", txId: T1, sentAt: NOW, until: U };
  const late = U + 30_000 + 10 * 60_000 + WL.PAY_STUCK_MS + 1;
  assert.equal(WL.confirmWords(gone, late, new Set([T1.toLowerCase()]))[1], WL.PAY_STUCK_WORDS);
  assert.equal(WL.confirmWords(gone, late, new Set())[1], "Checking the payment with the 6529 network…", "only after an answer this session");
  assert.equal(WL.PAY_STUCK_WORDS, "The 6529 network hasn't caught up yet, so this app can't tell whether the payment went through. It keeps checking.");
  assert.equal(WL.confirmWords(gone, U + 30_000 + 10 * 60_000 + 1)[1], "Checking the payment with the 6529 network…");
});

// ---------------------------------------------------------------- a request's mark comes off for two reasons only
// "settled" (the payment can no longer go through) and "cancelled" (a
// cancel made before it was sent). Every path, with every kind of answer:
// only those two take the mark off.
const reply = (status, data = {}) => ({ ok: status < 400, status, json: async () => data });
const routeFetch = (routes) => { globalThis.fetch = async (path, o = {}) => { const r = routes[path]; if (r === "throw") throw new Error("connection reset"); return r ? r() : reply(200, {}); }; };

test("a request's mark comes off only when its payment is settled or a cancel was made before it was sent; every other answer on every path keeps it", async () => {
  const seen = [];
  const KEPT = /^(Sent\. Confirming the payment|Checking|The payment can still go through|Too late to cancel)/;
  const wordsOf = (h, id = T1) => { const r = h.rec(id); return r && r.state ? (WL.confirmWords(r, Date.now(), h.S.wl.heard) || [])[1] || "" : ""; };
  const expect = (label, h, want, id = T1) => {
    seen.push(label);
    assert.equal(h.marked(id), want, label);
    const words = wordsOf(h, id);
    if (want && !h.rec(id).state) assert.equal(h.by().kind, "held", `${label}: still held for its time`);
    else if (want) {
      assert.match(words, KEPT, `${label}: ${words}`);
      assert.doesNotMatch(words, /didn't go through|Pay again|You paid/, label);
    } else assert.match(String(h.S.wl.msg && h.S.wl.msg[1]), /^Cancelled/, `${label}: the cancel says so`);
  };
  // the node's list of held payments, past each one's time
  for (const [label, list] of [["the node's list says sent", [{ txId: T1, state: "sent" }]], ["the node's list says refused", [{ txId: T1, state: "refused", answer: "0x0217" }]],
    ["the node's list says waiting", [{ txId: T1, state: "waiting" }]], ["the node's list doesn't have it", []]]) {
    const h = holding();
    at(h.S, h.at9 + 60_000, () => h.reads(list));
    at(h.S, h.end + 60 * 60_000, () => h.reads(list));
    expect(`list: ${label}`, h, true);
  }
  {
    const h = holding();
    at(h.S, h.end + 60 * 60_000, () => WL.walletReads(h.S, (key, path, ms, ok, err) => { if (path === API.HOLD) err({ status: 503 }); }));
    expect("list: the node's list can't be read", h, true);
  }
  // this page's own send at its time, every answer
  for (const [label, r] of [["200", () => reply(200)], ["400", () => reply(400, { error: "bad" })], ["401", () => reply(401)], ["403", () => reply(403)], ["409", () => reply(409, { error: { message: "0x0104 NONCE" } })],
    ["503", () => reply(503)], ["504", () => reply(504)], ["no answer", "throw"]]) {
    const h = holding({ byNode: false, noRoute: true, sendAt: NOW - 1, until: NOW + 15 * 60_000 }, { sendAt: NOW - 1, until: NOW + 15 * 60_000 });
    routeFetch({ [API.SUBMIT]: r });
    WL.walletPage(h.S, AA);
    await settle();
    expect(`send: ${label}`, h, true);
    assert.equal(h.rec().state, "sent", `send: ${label}: GET /tx decides`);
  }
  // a cancel of one the node holds, every answer
  for (const [label, r, want] of [["200 (cancelled before it was sent)", () => reply(200), false], ["404 (not found, or sent already)", () => reply(404), true], ["409 (being sent now)", () => reply(409), true], ["500", () => reply(500), true]]) {
    const h = holding();
    routeFetch({ [`${API.HOLD}/cancel`]: r });
    h.S.path = "/wallet/activity";
    h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
    press(h.S, "Cancel");
    await settle();
    expect(`cancel: ${label}`, h, want);
  }
  // a cancel of this page's own: before any tab tried to send it, or after
  for (const [label, tried, want] of [["this page's own, never tried", false, false], ["this page's own, tried", true, true]]) {
    const h = holding({ byNode: false, noRoute: true, ...(tried ? { attempted: true } : {}) });
    routeFetch({});
    await API.saveMemory(h.S, h.S.wl.mem);
    h.S.path = "/wallet/activity";
    h.S.wl.flow.heldList = null;
    press(h.S, "Cancel");
    await settle();
    expect(`cancel: ${label}`, h, want);
  }
  // GET /tx, every answer, past the window with the chain read up
  for (const [label, answer, want] of [["in a block", "in_block", true], ["final", "final", true], ["in the pool", "pending", true], ["503", 503, true],
    ["refused in a block not yet final", { status: "failed", height: 95, result: { name: "WALLET_LOCKED" } }, true],
    ["refused in a block that is final", { status: "failed", height: 70, result: { name: "WALLET_LOCKED" } }, false],
    ["not found, twice, past its window", undefined, false]]) {
    const p = paying({ state: "gone" });
    if (answer !== undefined) p.answers[T1.toLowerCase()] = answer;
    const t0 = U + 11 * 60_000;
    at(p.S, t0, () => { chainRead(p.S, U + 120_000, t0, U + 60_000); p.reads(); });
    at(p.S, t0 + 21_000, () => { chainRead(p.S, U + 140_000, t0 + 21_000, U + 80_000); p.reads(); });
    seen.push(`tx: ${label}`);
    assert.equal(p.marked(), want, `tx: ${label}`);
    const words = p.rec().state === "in" ? "" : (WL.confirmWords(p.rec(), Date.now(), p.S.wl.heard) || [])[1] || "";
    if (want && p.rec().state !== "in") assert.doesNotMatch(words, /Pay again|Its fee was still taken/, `tx: ${label}: ${words}`);
    if (!want) assert.match(words, /^The payment didn't go through: .+ Pay again\.$/, `tx: ${label}: ${words}`);
  }
  {
    const p = paying({ state: "gone" });
    const t0 = U + 11 * 60_000;
    at(p.S, t0, () => { chainRead(p.S, U + 120_000, t0, U + 60_000); p.reads(); });
    seen.push("tx: not found once");
    assert.ok(p.marked(), "tx: not found once");
  }
  assert.equal(seen.length, 27, "every case ran");
});

test("an unknown reason never takes a mark off; a payment refused in a block settles once that block is final, with no Pay again until then", () => {
  const p = paying({ state: "sent" });
  assert.equal(WL.unmarkRequest(p.S, p.W, T1, "refused"), false);
  assert.equal(WL.unmarkRequest(p.S, p.W, T1, undefined), false);
  assert.ok(p.marked(), "kept");
  // refused in block 95, the final height 80: not settled
  p.answers[T1.toLowerCase()] = { status: "failed", height: 95, result: { name: "WALLET_LOCKED" } };
  at(p.S, NOW + 60_000, () => { chainRead(p.S, NOW + 50_000, NOW + 60_000, NOW, 80); p.reads(); });
  assert.equal(p.rec().state, "failed");
  assert.ok(!p.rec().settled);
  assert.ok(p.marked());
  assert.equal(WL.confirmWords(p.rec())[1], "The payment didn't go through: the wallet is locked.");
  // asked again; the final height reaches 95: settled, and the request open
  at(p.S, NOW + 120_000, () => { chainRead(p.S, NOW + 110_000, NOW + 120_000, NOW + 60_000, 95); p.reads(); });
  assert.equal(p.rec().settled, true);
  assert.ok(!p.marked());
  assert.equal(WL.confirmWords(p.rec())[1], "The payment didn't go through: the wallet is locked. Its fee was still taken. Pay again.");
  assert.equal(WL.unmarkRequest(p.S, p.W, T1, "settled"), false, "nothing left to take off");
});

test("two tabs: one starts sending this page's held payment at its time; the other's Cancel, drawn before, takes no mark off", async () => {
  const h = holding({ byNode: false, noRoute: true, sendAt: NOW + 60_000, until: NOW + 16 * 60_000 }, { sendAt: NOW + 60_000, until: NOW + 16 * 60_000 });
  routeFetch({});
  await API.saveMemory(h.S, h.S.wl.mem);
  // tab B reads the same storage, and draws its Cancel before the time
  const B = { path: "/wallet/activity", chain: CHAIN, session: { wallets: { wallets: [] } }, now: () => NOW / 1000 };
  WL.resetWallet(B);
  WL.walletPage(B, AA);
  B.wl.reads[h.W] = { known: true, balance: (142n * R.BASE).toString(), policy: R.twoSignerPolicy([h.W], "0x" + "b2".repeat(20)), lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  B.wl.flow.heldList = null;
  const cancel = all(WL.walletPage(B, AA).main, "button").find((x) => textOf(x).trim() === "Cancel");
  assert.ok(cancel, "tab B's Cancel");
  // tab A's time comes: it starts sending (its node never answers)
  routeFetch({ [API.SUBMIT]: () => new Promise(() => {}) });
  const real = Date.now;
  Date.now = () => NOW + 61_000;
  h.S.now = () => (NOW + 61_000) / 1000;
  try {
    WL.walletPage(h.S, AA);
    await settle();
    // tab B's Cancel, clicked now
    cancel.click();
    await settle();
  } finally { Date.now = real; h.S.now = () => NOW / 1000; }
  const bMem = API.walletOf(B.wl.mem, h.W);
  assert.ok((bMem.paidRequests || []).some((x) => x.id === RQ), "tab B kept the mark");
  assert.equal(bMem.activity[0].state, "sent", "tab B: it may have gone");
  assert.ok(!(bMem.held || []).some((x) => x.cancelled), "not cancelled");
  assert.equal(B.wl.msg && B.wl.msg[1], WL.PAY_UNSURE.cancel);
});

// ---------------------------------------------------------------- forks, and tabs that share this browser's storage
test("a refusal from a block that left the chain is gone once the node no longer has it, and settles only past its window", () => {
  const p = paying({ state: "failed", why: "WALLET_LOCKED", height: 95, failRoot: "0x" + "aa".repeat(32), failAt: NOW });
  const t0 = U + 11 * 60_000;
  // the node has left that branch: 404
  at(p.S, t0, () => { chainRead(p.S, U + 120_000, t0, U + 60_000); p.reads(); });
  assert.equal(p.rec().state, "gone", "gone, not refused");
  assert.ok(p.marked(), "one answer: still taken");
  at(p.S, t0 + 21_000, () => { chainRead(p.S, U + 140_000, t0 + 21_000, U + 80_000); p.reads(); });
  assert.equal(p.rec().settled, true);
  assert.ok(!p.marked(), "settled past its window: the request can be paid again");
});

test("a refusal settles only on two answers naming the same block, CHAIN_UP_MS apart, with that block final; a stale answer from another branch settles nothing", () => {
  const p = paying({ state: "sent" });
  const A = "0x" + "aa".repeat(32), B = "0x" + "bb".repeat(32);
  const failed = (root) => ({ status: "failed", height: 90, block: root, result: { name: "WALLET_LOCKED" } });
  // refused in block A at 90, and the final height already 95: one answer settles nothing
  p.answers[T1.toLowerCase()] = failed(A);
  at(p.S, NOW + 60_000, () => { chainRead(p.S, NOW + 50_000, NOW + 60_000, NOW, 95); p.reads(); });
  assert.equal(p.rec().state, "failed");
  assert.ok(!p.rec().settled, "one answer");
  // the next answer names another block (the node moved branches): it starts over
  p.answers[T1.toLowerCase()] = failed(B);
  at(p.S, NOW + 90_000, () => { chainRead(p.S, NOW + 80_000, NOW + 90_000, NOW + 30_000, 95); p.reads(); });
  assert.ok(!p.rec().settled, "another block: not settled");
  assert.ok(p.marked());
  // the same block again, too soon: still not settled
  at(p.S, NOW + 100_000, () => { chainRead(p.S, NOW + 90_000, NOW + 100_000, NOW + 40_000, 95); p.reads(); });
  assert.ok(!p.rec().settled, "same block, within CHAIN_UP_MS");
  // the same block, CHAIN_UP_MS on, final: settled
  at(p.S, NOW + 115_000, () => { chainRead(p.S, NOW + 105_000, NOW + 115_000, NOW + 55_000, 95); p.reads(); });
  assert.equal(p.rec().settled, true);
  assert.ok(!p.marked());
});

test("a tab opened before another tab cancelled this page's held payment reads the stored copy before sending, and doesn't send it", async () => {
  const h = holding({ byNode: false, noRoute: true, sendAt: NOW + 60_000, until: NOW + 16 * 60_000 }, { sendAt: NOW + 60_000, until: NOW + 16 * 60_000 });
  // tab B, from the same storage, cancels it before its time
  const B = { path: "/wallet/activity", chain: CHAIN, session: { wallets: { wallets: [] } }, now: () => NOW / 1000 };
  WL.resetWallet(B);
  WL.walletPage(B, AA);
  B.wl.reads[h.W] = { known: true, balance: (142n * R.BASE).toString(), policy: R.twoSignerPolicy([h.W], "0x" + "b2".repeat(20)), lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  B.wl.flow.heldList = null;
  routeFetch({});
  press(B, "Cancel");
  await settle();
  assert.ok(!(API.walletOf(B.wl.mem, h.W).paidRequests || []).some((x) => x.id === RQ), "tab B: cancelled, its request open");
  // tab A, opened before the cancel, reaches the time
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  const real = Date.now;
  Date.now = () => NOW + 61_000;
  h.S.now = () => (NOW + 61_000) / 1000;
  try {
    WL.walletPage(h.S, AA);
    await settle();
  } finally { Date.now = real; h.S.now = () => NOW / 1000; }
  assert.equal(posts, 0, "tab A didn't send it");
});

test("two tabs saving: an older tab's save keeps a payment and its mark another tab made; a mark taken off stays off, and one put back stays", async () => {
  const p = paying({ state: "sent" });
  routeFetch({});
  await API.saveMemory(p.S, p.S.wl.mem);
  // tab B, from the same storage, records P2 and its mark
  const B = { path: "/wallet/activity", chain: CHAIN, session: { wallets: { wallets: [] } }, now: () => NOW / 1000 };
  WL.resetWallet(B);
  WL.walletPage(B, AA);
  const bm = API.walletOf(B.wl.mem, p.W);
  B.wl.mem = API.upsertWallet(B.wl.mem, { ...bm, activity: [{ kind: "payment", amount: "1", to: H, fee: "0", txId: T2, at: NOW + 1_000, requestId: RQ, until: U, state: "sent", sentAt: NOW + 1_000 }, ...bm.activity],
    paidRequests: [...bm.paidRequests, { id: RQ, at: NOW + 1_000, txId: T2 }] });
  await API.saveMemory(B, B.wl.mem);
  // tab A, older, saves a change of its own
  await API.saveMemory(p.S, p.S.wl.mem);
  const stored = () => API.walletOf(API.ownMemory(), p.W);
  assert.ok(stored().activity.some((x) => x.txId === T2), "tab B's payment kept");
  assert.ok(stored().paidRequests.some((x) => x.txId === T2), "tab B's mark kept");
  // tab A settles P1 (taking its mark off); tab B, which still has it, saves after
  const t0 = U + 11 * 60_000;
  at(p.S, t0, () => { chainRead(p.S, U + 120_000, t0, U + 60_000); p.S.wl.mem = API.upsertWallet(p.S.wl.mem, { ...API.walletOf(p.S.wl.mem, p.W), activity: API.walletOf(p.S.wl.mem, p.W).activity.map((x) => (x.txId === T1 ? { ...x, state: "gone" } : x)) }); p.reads(); });
  at(p.S, t0 + 21_000, () => { chainRead(p.S, U + 140_000, t0 + 21_000, U + 80_000); p.reads(); });
  assert.ok(!p.marked(), "tab A: settled");
  await settle();
  await API.saveMemory(B, B.wl.mem);
  assert.ok(!stored().paidRequests.some((x) => x.txId === T1), "the mark taken off stays off");
  assert.ok(stored().paidRequests.some((x) => x.txId === T2), "the other payment's mark stays");
  // P1 in a block after all, in tab A: its mark is back, and an older save keeps it
  p.S.wl.heard = new Set();
  p.answers[T1.toLowerCase()] = "in_block";
  at(p.S, t0 + 3_600_000, () => { chainRead(p.S, U + 3_600_000, t0 + 3_600_000, U + 3_500_000); p.reads(); });
  assert.ok(p.marked(), "tab A: back");
  await settle();
  await API.saveMemory(B, B.wl.mem);
  assert.ok(stored().paidRequests.some((x) => x.txId === T1), "the mark put back stays");
  assert.equal(WL.unmarkRequest(p.S, p.W, T1, "anything else"), false);
});

test("a mark put back while the passkey prompt is open stays after Pay; a record written while the change's prompt is open stays after it", async () => {
  const au = authenticator(8680n);
  const S = walletOn("/wallet/pay", au);
  const W = au.kept.keyAddress.toLowerCase();
  node((req) => draftOf(req));
  // during the prompt, the reads put a mark back
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: async (o) => {
    const m = API.walletOf(S.wl.mem, W);
    S.wl.mem = API.upsertWallet(S.wl.mem, { ...m, paidRequests: [...(m.paidRequests || []), { id: RQ, at: NOW, txId: T1, back: NOW }] });
    return au.get(o);
  } } }, configurable: true });
  S.wl.flow.pay = { to: H, amt: "5" };
  press(S, "Review");
  await settle();
  press(S, "Approve");
  await settle();
  const after = API.walletOf(S.wl.mem, W);
  assert.ok(after.activity.some((x) => x.kind === "payment"), "the payment recorded");
  assert.ok((after.paidRequests || []).some((x) => x.txId === T1), "the mark put back meanwhile stays");
  // change(): a record written during its prompt stays
  const S2 = walletOn("/wallet/devices", au);
  node((req) => draftOf(req));
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: async (o) => {
    const m = API.walletOf(S2.wl.mem, W);
    S2.wl.mem = API.upsertWallet(S2.wl.mem, { ...m, activity: [{ kind: "payment", txId: T2, at: NOW, state: "in" }, ...(m.activity || [])] });
    return au.get(o);
  } } }, configurable: true });
  const ok = await WL.change(S2, AA, API.walletOf(S2.wl.mem, W), { op: API.OP.CAPABILITY_REVOKE, principal: "0x" + "61".repeat(32), body: { grantId: "0x" + "63".repeat(32), expectedVersion: 1, p2pSeqCutoff: null }, record: { kind: "autoapprove-ended" } });
  assert.equal(ok, true);
  assert.ok(API.walletOf(S2.wl.mem, W).activity.some((x) => x.txId === T2), "the record written meanwhile stays");
});

// ---------------------------------------------------------------- saving over another tab's copy
// Tab B: another tab reading the same storage now.
function otherTab(W) {
  const B = { path: "/wallet/activity", chain: CHAIN, session: { wallets: { wallets: [] } }, now: () => NOW / 1000 };
  WL.resetWallet(B);
  WL.walletPage(B, AA);
  B.wl.reads[W] = { known: true, balance: (142n * R.BASE).toString(), policy: R.twoSignerPolicy([W], "0x" + "b2".repeat(20)), lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  B.wl.flow.heldList = null;
  return B;
}
const storedWallet = (W) => API.walletOf(API.ownMemory(), W);
const T3 = "0x" + "73".repeat(32);

test("a mark taken off stays off however often an older tab saves: one tombstone per payment, and another tab's tombstone is kept", async () => {
  const p = paying({ state: "sent" });
  routeFetch({});
  await API.saveMemory(p.S, p.S.wl.mem);
  const B = otherTab(p.W);
  // tab B takes off a mark of its own (T3); tab A takes off P1's
  const bm = API.walletOf(B.wl.mem, p.W);
  B.wl.mem = API.upsertWallet(B.wl.mem, { ...bm, paidRequests: [...bm.paidRequests, { id: RQ, at: NOW, txId: T3 }] });
  assert.equal(WL.unmarkRequest(B, p.W, T3, "cancelled"), true);
  await API.saveMemory(B, B.wl.mem);
  assert.equal(WL.unmarkRequest(p.S, p.W, T1, "settled"), true);
  for (let i = 0; i < 101; i++) await API.saveMemory(p.S, p.S.wl.mem);
  const s = storedWallet(p.W);
  assert.deepEqual(s.unmarked.map((x) => x.txId).sort(), [T1, T3].map((x) => x.toLowerCase()).sort(), "one tombstone each, both kept");
  // tab B, older, still holds P1's mark: 101 saves of its own don't put it back
  const bm2 = API.walletOf(B.wl.mem, p.W);
  B.wl.mem = API.upsertWallet(B.wl.mem, { ...bm2, paidRequests: [...bm2.paidRequests, { id: RQ, at: NOW, txId: T1 }] });
  for (let i = 0; i < 101; i++) await API.saveMemory(B, B.wl.mem);
  assert.ok(!storedWallet(p.W).paidRequests.some((x) => x.txId === T1), "P1's mark stays off");
  assert.equal(storedWallet(p.W).unmarked.length, 2);
  // unmarkRequest itself keeps one tombstone per payment
  const m = API.walletOf(p.S.wl.mem, p.W);
  p.S.wl.mem = API.upsertWallet(p.S.wl.mem, { ...m, paidRequests: [...m.paidRequests, { id: RQ, at: NOW, txId: T1, back: NOW + 1 }] });
  WL.unmarkRequest(p.S, p.W, T1, "settled");
  assert.equal(API.walletOf(p.S.wl.mem, p.W).unmarked.filter((x) => x.txId === T1.toLowerCase()).length, 1);
});

test("an older tab's save never takes a payment back a step, never puts back a held payment another tab cancelled, and keeps another tab's attempt", async () => {
  // further along wins: tab B has P1 in a block; tab A, older, has it sent
  const p = paying({ state: "sent" });
  routeFetch({});
  await API.saveMemory(p.S, p.S.wl.mem);
  const B = otherTab(p.W);
  const bm = API.walletOf(B.wl.mem, p.W);
  B.wl.mem = API.upsertWallet(B.wl.mem, { ...bm, activity: bm.activity.map((x) => (x.txId === T1 ? { ...x, state: "in" } : x)) });
  await API.saveMemory(B, B.wl.mem);
  await API.saveMemory(p.S, p.S.wl.mem);
  assert.equal(storedWallet(p.W).activity.find((x) => x.txId === T1).state, "in", "not taken back to sent");
  // tab B cancels this page's held payment (never tried); tab A, older, still holds it
  const h = holding({ byNode: false, noRoute: true }, {});
  await API.saveMemory(h.S, h.S.wl.mem);
  const B2 = otherTab(h.W);
  press(B2, "Cancel");
  await settle();
  assert.ok(!(storedWallet(h.W).held || []).some((x) => x.txId === T1), "cancelled in tab B");
  await API.saveMemory(h.S, h.S.wl.mem);
  assert.ok(!(storedWallet(h.W).held || []).some((x) => x.txId === T1), "tab A's save doesn't put it back");
  assert.ok((storedWallet(h.W).doneHeld || []).includes(T1.toLowerCase()));
  // an attempt in one tab survives an older tab's save, so the older tab's Cancel sees it
  const g = holding({ byNode: false, noRoute: true }, {});
  await API.saveMemory(g.S, g.S.wl.mem);
  const B3 = otherTab(g.W);
  const x = API.walletOf(g.S.wl.mem, g.W).held[0];
  x.attempted = true;
  await API.saveMemory(g.S, g.S.wl.mem);
  await API.saveMemory(B3, B3.wl.mem);
  assert.equal(storedWallet(g.W).held[0].attempted, true, "the attempt is kept");
  press(B3, "Cancel");
  await settle();
  assert.ok((API.walletOf(B3.wl.mem, g.W).paidRequests || []).some((y) => y.id === RQ), "tab B3's cancel takes no mark off");
});

test("a wallet another tab added stays; a send in flight isn't stored; with storage that can't be read, a held payment is sent from this tab's own copy", async () => {
  // a wallet tab B added
  const p = paying({ state: "sent" });
  routeFetch({});
  await API.saveMemory(p.S, p.S.wl.mem);
  const B = otherTab(p.W);
  const other = "0x" + "d4".repeat(20);
  B.wl.mem = API.upsertWallet(B.wl.mem, { address: other, handle: null, signers: [], activity: [] });
  await API.saveMemory(B, B.wl.mem);
  await API.saveMemory(p.S, p.S.wl.mem);
  const ws = API.ownMemory().wallets.map((w) => w.address.toLowerCase());
  assert.ok(ws.includes(other), "tab B's wallet stays");
  assert.equal(ws[0], p.W, "this tab's wallet stays first");
  // a send in flight: its flag isn't stored
  const h = holding({ byNode: false, noRoute: true, sendAt: NOW - 1, until: NOW + 15 * 60_000 }, { sendAt: NOW - 1, until: NOW + 15 * 60_000 });
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return new Promise(() => {}); } });
  WL.walletPage(h.S, AA);
  await settle();
  assert.equal(posts, 1);
  await API.saveMemory(h.S, h.S.wl.mem);
  const kept = (storedWallet(h.W).held || []).find((y) => y.txId === T1);
  assert.ok(kept && kept.attempted && !("posting" in kept), "attempted is stored, posting isn't");
  // storage that can't be read: this tab's own copy stands, and it is sent
  const g = holding({ byNode: false, noRoute: true, sendAt: NOW - 1, until: NOW + 15 * 60_000 }, { sendAt: NOW - 1, until: NOW + 15 * 60_000 });
  let sent2 = 0;
  routeFetch({ [API.SUBMIT]: () => { sent2++; return reply(200); } });
  const ls = window.localStorage;
  const realGet = ls.getItem;
  ls.getItem = () => { throw new Error("blocked"); };
  try {
    WL.walletPage(g.S, AA);
    await settle();
  } finally { ls.getItem = realGet; }
  assert.equal(sent2, 1, "sent from this tab's own copy");
  // storage with no record of this wallet (cleared): the same
  const c = holding({ byNode: false, noRoute: true, sendAt: NOW - 1, until: NOW + 15 * 60_000 }, { sendAt: NOW - 1, until: NOW + 15 * 60_000 });
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [] }));
  let sent3 = 0;
  routeFetch({ [API.SUBMIT]: () => { sent3++; return reply(200); } });
  WL.walletPage(c.S, AA);
  await settle();
  assert.equal(sent3, 1, "sent from this tab's own copy");
});

// ---------------------------------------------------------------- the node's held states and cancel answers
const W8 = await import(DIR + "wallet-words.js");
test("a held payment's line for each state the node gives: sent and not confirmed, not landed by its end, failed, cancelled", () => {
  const x = { kind: "payment", txId: T1, sendAt: NOW - 60_000, until: NOW + 14 * 60_000, amount: (5n * R.BASE).toString(), to: "Ben" };
  const st = (state) => W8.heldState(x, [{ txId: T1, state }], NOW);
  for (const state of ["unconfirmed", "not_landed"]) {
    assert.match(st(state).words, /^Sent: 5 \$fake6529 to Ben, at .+\. It may still go through; this app is checking\.$/, state);
    assert.equal(st(state).sent, true, `${state}: it was sent, GET /tx decides`);
    assert.ok(!st(state).again, `${state}: no Send now`);
  }
  assert.equal(st("failed").words, "Not paid: 5 $fake6529 to Ben didn't go through.");
  assert.equal(st("failed").sent, true);
  assert.match(st("cancelled").words, /^Cancelled: 5 \$fake6529 to Ben\. Nothing was sent/);
  for (const state of ["unconfirmed", "not_landed", "failed", "cancelled"]) assert.doesNotMatch(st(state).words, /this computer was off|Send now/, state);
  const stop = { ...x, kind: "stop", amount: undefined };
  assert.equal(W8.heldState(stop, [{ txId: T1, state: "unconfirmed" }], NOW).words, "The stop was sent. It may still go through; this app is checking.");
  assert.equal(W8.heldState(stop, [{ txId: T1, state: "failed" }], NOW).words, "The stop didn't go through.");
});

test("the node's list: sent and not confirmed, or not landed, or failed, is \"sent\" and keeps its request's mark; cancelled at the node, by a cancel a tab here began, takes it off", () => {
  for (const [state, want, why] of [["unconfirmed", true, "lost"], ["not_landed", true, "lost"], ["failed", true, undefined], ["cancelled", false, undefined]]) {
    const h = holding();
    // another tab here began the cancel the node confirmed
    if (state === "cancelled") storeHeld(h.W, { cancelling: NOW - 1_000 });
    at(h.S, h.at9 + 60_000, () => h.reads([{ txId: T1, state }]));
    assert.equal(h.marked(), want, state);
    if (want) {
      assert.equal(h.rec().state, "sent", `${state}: GET /tx decides`);
      assert.equal(h.rec().unsure, why, state);
    } else assert.ok(API.walletOf(h.S.wl.mem, h.W).held[0].cancelled, "cancelled");
  }
});

test("a cancel of one the node holds: each answer the node gives has its own words; only a cancel made before it was sent takes the mark off", async () => {
  for (const [label, r, want, words] of [
    ["200", () => reply(200), false, /^Cancelled: /],
    ["409 already_cancelled", () => reply(409, { error: { code: "already_cancelled", message: "words" } }), false, /^Cancelled: /],
    ["409 already_sent", () => reply(409, { error: { code: "already_sent", message: "words" } }), true, WL.CANCEL_TOO_LATE.already_sent],
    ["409 already_refused", () => reply(409, { error: { code: "already_refused", message: "words" } }), true, WL.CANCEL_TOO_LATE.already_refused],
    ["409 sending", () => reply(409, { error: { code: "sending", message: "words" } }), true, WL.CANCEL_TOO_LATE.sending],
    ["409 with no code", () => reply(409, {}), true, WL.CANCEL_TOO_LATE.sending],
    ["404 not_held", () => reply(404, { error: { code: "not_held", message: "words" } }), true, WL.CANCEL_TOO_LATE.not_held],
  ]) {
    const h = holding();
    routeFetch({ [`${API.HOLD}/cancel`]: r });
    h.S.path = "/wallet/activity";
    h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
    press(h.S, "Cancel");
    await settle();
    assert.equal(h.marked(), want, label);
    const msg = String(h.S.wl.msg && h.S.wl.msg[1]);
    if (words instanceof RegExp) assert.match(msg, words, label); else assert.equal(msg, words, label);
    if (want) assert.equal(h.rec().state, "sent", `${label}: GET /tx decides`);
    else assert.ok(API.walletOf(h.S.wl.mem, h.W).held[0].cancelled, `${label}: cancelled`);
  }
  // another answer: nothing changes
  const h = holding();
  routeFetch({ [`${API.HOLD}/cancel`]: () => reply(500, { error: { code: "internal", message: "words" } }) });
  h.S.path = "/wallet/activity";
  h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  press(h.S, "Cancel");
  await settle();
  assert.ok(h.marked());
  assert.ok(!h.rec().state, "still held");
  for (const w of Object.values(WL.CANCEL_TOO_LATE)) assert.doesNotMatch(w, /block|validator/i, "plain words");
});

test("the solo stop's line: unconfirmed may still go through; past its end with no block it didn't, with the recovery's time; failed didn't; no longer listed, sending it again is offered", () => {
  const recoveryAt = NOW + 40 * 60_000;
  const stop = { kind: "stop", txId: T1, sendAt: NOW - 60_000, until: NOW + 10 * 60_000, recoveryAt, byNode: true };
  const st = (list, t = NOW) => W8.heldState(stop, list, t);
  assert.equal(st([{ txId: T1, state: "unconfirmed" }]).words, "The stop was sent. It may still go through; this app is checking.");
  const nl = st([{ txId: T1, state: "not_landed" }]).words;
  assert.match(nl, /^The stop didn't go through, and it can't now\. The recovery goes through on .+ unless it's stopped another way\.$/);
  assert.ok(nl.includes(W8.when(recoveryAt)), "the recovery's time");
  assert.doesNotMatch(nl, /may still go through|checking/);
  assert.equal(st([{ txId: T1, state: "failed" }]).words, "The stop didn't go through.");
  // the node no longer lists it, its end ahead: no "this computer was off"
  const gone = st([]);
  assert.equal(gone.words, "This app can't tell whether the stop was sent. Send it now to be sure?");
  assert.equal(gone.again, true, "Send now, safe: the same signed stop");
  // past its end: no Send now
  assert.ok(!st([], NOW + 11 * 60_000).again);
  for (const x of [nl, gone.words]) assert.doesNotMatch(x, /block|validator/i);
});

test("a tab opened before another tab cancelled this page's held payment doesn't hand it to the node: the node would hold it again and send it", async () => {
  const later = NOW + 2 * 3_600_000;
  const h = holding({ byNode: false, noRoute: false, sendAt: later, until: later + 15 * 60_000 }, { sendAt: later, until: later + 15 * 60_000 });
  // tab B cancels it (never tried, never handed over)
  const B = otherTab(h.W);
  routeFetch({});
  press(B, "Cancel");
  await settle();
  assert.ok(!(API.walletOf(B.wl.mem, h.W).paidRequests || []).some((x) => x.id === RQ), "tab B: cancelled");
  // tab A, opened before, would hand it to the node now
  let holds = 0;
  routeFetch({ [API.HOLD]: () => { holds++; return reply(200, { data: {} }); } });
  WL.walletPage(h.S, AA);
  await settle();
  assert.equal(holds, 0, "not handed to the node");
});

test("a cancel the node answers not_held, then one it confirms: the cancel wins, the record says so, and GET /tx stops asking; Activity's own \"sent\" carries its end and why", async () => {
  const h = holding();
  h.S.path = "/wallet/activity";
  h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  routeFetch({ [`${API.HOLD}/cancel`]: () => reply(404, { error: { code: "not_held", message: "words" } }) });
  press(h.S, "Cancel");
  await settle();
  assert.equal(h.rec().state, "sent");
  assert.ok(h.marked());
  routeFetch({ [`${API.HOLD}/cancel`]: () => reply(409, { error: { code: "already_cancelled", message: "words" } }) });
  h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  press(h.S, "Cancel");
  await settle();
  assert.equal(h.rec().state, "cancelled", "the cancel wins");
  assert.ok(!h.marked(), "its request is open");
  assert.equal(WL.confirmWords(h.rec())[1], "Cancelled before it was sent. Nothing was paid.");
  const asked = [];
  WL.walletReads(h.S, (key, path) => { if (path.startsWith(`${API.ID_API}/tx/`)) asked.push(path); });
  assert.equal(asked.length, 0, "GET /tx not asked");
  // Activity's own heldSent: its end and why
  const g = holding();
  g.S.path = "/wallet/activity";
  g.S.wl.flow.heldList = [{ txId: T1, state: "unconfirmed" }];
  at(g.S, g.at9 + 60_000, () => WL.walletPage(g.S, AA));
  assert.equal(g.rec().state, "sent");
  assert.equal(g.rec().unsure, "lost");
  assert.equal(Number(g.rec().until), g.end);
});

// ---------------------------------------------------------------- handing this page's own held payment to the node
// A page-held payment, its time within a day: this page hands it to the
// node. `stall`: the node's answer to the hold, held back until let go.
function handing(o = {}) {
  const later = NOW + 2 * 3_600_000;
  return holding({ byNode: false, noRoute: false, sendAt: later, until: later + 15 * 60_000, ...o }, { sendAt: later, until: later + 15 * 60_000 });
}

test("a cancel in another tab while this tab's hand-over to the node is in flight goes through the node, and the request stays paid until the node confirms the cancel", async () => {
  // its time a day and an hour ahead: neither tab hands it over yet
  const sendAt = NOW + 25 * 3_600_000;
  const h = holding({ byNode: false, noRoute: false, sendAt, until: sendAt + 15 * 60_000 }, { sendAt, until: sendAt + 15 * 60_000 });
  const B = otherTab(h.W);
  // two hours later, tab A hands it over; the node holds its answer back
  let letGo;
  const holdAnswer = new Promise((r) => { letGo = r; });
  let cancels = 0, cancelAnswer = () => reply(404, { error: { code: "not_held", message: "words" } });
  routeFetch({ [API.HOLD]: () => holdAnswer, [`${API.HOLD}/cancel`]: () => { cancels++; return cancelAnswer(); } });
  at(h.S, NOW + 2 * 3_600_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.ok(API.handingActive(API.walletOf(API.ownMemory(), h.W).held[0]), "the hand-over is written to storage first");
  // tab B's cancel: it writes its intent, reads the hand-over, and asks the node
  press(B, "Cancel");
  await settle();
  assert.equal(cancels, 1, "cancelled through the node");
  const bMarked = () => (API.walletOf(B.wl.mem, h.W).paidRequests || []).some((x) => x.id === RQ);
  assert.ok(bMarked(), "the node doesn't hold it yet: the request stays paid");
  assert.equal(B.wl.msg[1], WL.CANCEL_TOO_LATE.handing);
  assert.equal(API.walletOf(B.wl.mem, h.W).activity[0].state, "sent", "GET /tx decides");
  // the hand-over reaches the node; tab B cancels again, and the node confirms
  letGo(reply(200, { data: {} }));
  await settle();
  assert.ok(API.walletOf(API.ownMemory(), h.W).held[0].byNode, "the node holds it");
  cancelAnswer = () => reply(200, { data: {} });
  B.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  press(B, "Cancel");
  await settle();
  assert.equal(cancels, 2);
  assert.ok(!bMarked(), "confirmed by the node: the request is open");
});

test("a cancel of a payment being handed over goes through the node: its 200 takes the mark off; not_held keeps it", async () => {
  for (const [label, r, want] of [["200", () => reply(200, { data: {} }), false], ["404 not_held", () => reply(404, { error: { code: "not_held", message: "words" } }), true]]) {
    const h = handing({ handing: NOW - 1_000 });
    let cancels = 0;
    routeFetch({ [`${API.HOLD}/cancel`]: () => { cancels++; return r(); } });
    h.S.path = "/wallet/activity";
    h.S.wl.flow.heldList = null;
    press(h.S, "Cancel");
    await settle();
    assert.equal(cancels, 1, `${label}: through the node`);
    assert.equal(h.marked(), want, label);
    if (want) assert.equal(h.S.wl.msg[1], WL.CANCEL_TOO_LATE.handing, label);
  }
});

test("a hand-over the node refuses outright ends it, and this page sends the payment itself at its time; one with no answer stays handing, is tried again, and is sent by this page at its time when the node doesn't list it", async () => {
  // refused (400): the hand-over ends, the page's own send at its time
  let h = handing();
  routeFetch({ [API.HOLD]: () => reply(400, { error: { code: "bad_request", message: "words" } }) });
  WL.walletPage(h.S, AA);
  await settle();
  let x = API.walletOf(h.S.wl.mem, h.W).held[0];
  assert.ok(!API.handingActive(x), "the hand-over ended");
  assert.equal(x.noRoute, true, "this page sends it");
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  at(h.S, x.sendAt + 1_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(posts, 1, "sent at its time");
  // no answer: still handing; its line says when it goes, with a Cancel
  h = handing();
  routeFetch({ [API.HOLD]: () => { throw new Error("connection reset"); } });
  WL.walletPage(h.S, AA);
  await settle();
  x = API.walletOf(h.S.wl.mem, h.W).held[0];
  assert.ok(API.handingActive(x), "still handing");
  assert.ok(Number(x.holdRetryAt) > NOW, "tried again later");
  h.S.path = "/wallet/activity";
  h.S.wl.flow.heldList = [];
  const t = textOf(WL.walletPage(h.S, AA).main);
  assert.match(t, /Paying 5 \$fake6529 to Ben at /, "its line: when it goes");
  assert.ok(all(WL.walletPage(h.S, AA).main, "button").some((b) => textOf(b).trim() === "Cancel"), "a Cancel");
  // at its time, not in the node's list: this page sends it
  posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  at(h.S, x.sendAt + 1_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(posts, 1, "sent by this page at its time");
  // at its time, in the node's list: the node holds it, and this page doesn't send
  h = handing({ handing: NOW - 1_000 });
  posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  at(h.S, NOW + 2 * 3_600_000 + 1_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(posts, 0, "the node sends it");
  assert.ok(API.walletOf(h.S.wl.mem, h.W).held[0].byNode);
});

// another tab's save of T1's held entry: `patch` over the stored copy
const storeHeld = (W, patch) => {
  const m = API.ownMemory();
  const w = API.walletOf(m, W);
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify(API.upsertWallet(m, { ...w, held: w.held.map((x) => (x.txId === T1 ? { ...x, ...patch } : x)) })));
};
const sendNowOf = (S, t) => all(at(S, t, () => WL.walletPage(S, AA)).main, "button").find((b) => textOf(b).trim() === "Send now");

test("this tab's own hand-over got no answer, or was refused, while another tab handed the payment to the node: a Cancel here goes through the node, and only the node's confirmed cancel opens its request", async () => {
  for (const [label, holdAnswer] of [["no answer", () => { throw new Error("connection reset"); }], ["refused", () => reply(400, { error: { code: "bad_request", message: "words" } })]]) {
    for (const [r, open] of [["200", true], ["not_held", false]]) {
      const tag = `${label}, ${r}`;
      const h = handing();
      routeFetch({ [API.HOLD]: holdAnswer });
      WL.walletPage(h.S, AA);
      await settle();
      const mine = API.walletOf(h.S.wl.mem, h.W).held[0];
      if (label === "no answer") assert.ok(API.handingActive(mine), `${tag}: this tab's copy is still handing`);
      else assert.ok(!API.handingActive(mine) && mine.noRoute && !mine.byNode, `${tag}: this tab's copy: no route, this page would send it`);
      // another tab's hand-over reached the node: its save
      storeHeld(h.W, { byNode: true, handOut: NOW + 1 });
      let cancels = 0;
      routeFetch({ [`${API.HOLD}/cancel`]: () => { cancels++; return r === "200" ? reply(200, { data: {} }) : reply(404, { error: { code: "not_held", message: "words" } }); } });
      h.S.wl.flow.heldList = null;
      press(h.S, "Cancel");
      await settle();
      assert.equal(cancels, 1, `${tag}: through the node`);
      assert.equal(h.marked(), !open, tag);
      if (open) assert.equal(h.rec().state, "cancelled", tag);
      else {
        assert.equal(h.rec().state, "sent", `${tag}: GET /tx decides`);
        assert.equal(h.S.wl.msg[1], label === "no answer" ? WL.CANCEL_TOO_LATE.handing : WL.CANCEL_TOO_LATE.not_held, tag);
      }
    }
  }
});

test("a payment whose cancel the node confirmed is never offered Send now once the node stops listing it, here or in a tab opened before the cancel; a Send now drawn before the cancel sends nothing; nor one a block has, or refused, or cancelled", async () => {
  const h = holding();
  const B = otherTab(h.W);
  // tab B, drawn past its time with the node's list empty: Send now
  B.wl.flow.heldList = [];
  const stale = sendNowOf(B, h.at9 + 60_000);
  assert.ok(stale, "before the cancel: Send now");
  // tab A cancels it through the node, which confirms
  routeFetch({ [`${API.HOLD}/cancel`]: () => reply(200, { data: {} }) });
  h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  press(h.S, "Cancel");
  await settle();
  assert.ok(!h.marked(), "its request is open");
  // the node stops listing it
  h.S.wl.flow.heldList = [];
  assert.ok(!sendNowOf(h.S, h.at9 + 60_000), "this tab: no Send now");
  assert.ok(!sendNowOf(B, h.at9 + 60_000), "the tab opened before: no Send now");
  // the Send now tab B drew before sends nothing
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  stale.click();
  await settle();
  assert.equal(posts, 0, "not sent again");
  assert.equal(B.wl.msg[1], WL.RESEND_REFUSED.done);
  // its record in a block, refused in one, or cancelled: no Send now
  for (const r of [{ state: "in" }, { state: "failed" }, { state: "cancelled" }]) {
    const g = holding({}, r);
    g.S.wl.flow.heldList = [];
    assert.ok(!sendNowOf(g.S, g.at9 + 60_000), r.state);
  }
});

test("Send now refused by the node: a stop may have gone through already and a payment may have been paid already, never \"failed\"; a payment stays paid and is \"sent\"; a busy node says so", async () => {
  // a payment the node held and no longer lists, its end ahead
  let h = holding();
  h.S.wl.flow.heldList = [];
  routeFetch({ [API.SUBMIT]: () => reply(409, { error: { code: "nonce_used", message: "words" } }) });
  sendNowOf(h.S, h.at9 + 60_000).click();
  await settle();
  assert.equal(h.S.wl.msg[1], WL.RESEND_REFUSED.payment);
  assert.ok(h.marked(), "its request stays paid");
  assert.equal(h.rec().state, "sent", "GET /tx decides");
  // a busy node: its own words
  h = holding();
  h.S.wl.flow.heldList = [];
  routeFetch({ [API.SUBMIT]: () => reply(503, { error: { code: "busy", message: "words" } }) });
  sendNowOf(h.S, h.at9 + 60_000).click();
  await settle();
  assert.notEqual(h.S.wl.msg[1], WL.RESEND_REFUSED.payment);
  assert.ok(h.marked());
  // the solo stop
  h = holding();
  const m = API.walletOf(h.S.wl.mem, h.W);
  h.S.wl.mem = API.upsertWallet(h.S.wl.mem, { ...m, paidRequests: [], activity: [{ kind: "stopped", by: "this computer alone", txId: T1, at: NOW, sendAt: h.at9 }],
    held: [{ submit: { unsigned: "0x00", signatures: [] }, sendAt: h.at9, until: h.end, recoveryAt: h.end + 40 * 60_000, txId: T1, kind: "stop", byNode: true }] });
  persist(h.S);
  h.S.wl.flow.heldList = [];
  routeFetch({ [API.SUBMIT]: () => reply(409, { error: { code: "nonce_used", message: "words" } }) });
  sendNowOf(h.S, h.at9 + 60_000).click();
  await settle();
  assert.equal(h.S.wl.msg[1], WL.RESEND_REFUSED.stop);
  for (const w of [WL.RESEND_REFUSED.stop, WL.RESEND_REFUSED.payment, WL.RESEND_REFUSED.done]) assert.doesNotMatch(w, /fail|block|validator/i, "plain words, never failed");
});

test("a cancel the node confirms leaves a payment's record alone once a block has refused it or it is settled, and its request's mark to the chain's answer; one a block has offers no Cancel or Send now", async () => {
  for (const r of [{ state: "failed" }, { state: "gone", settled: true }]) {
    const h = holding({}, r);
    const before = h.marked();
    let cancels = 0;
    routeFetch({ [`${API.HOLD}/cancel`]: () => { cancels++; return reply(200, { data: {} }); } });
    h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
    press(h.S, "Cancel");
    await settle();
    assert.equal(cancels, 1, r.state);
    assert.equal(h.rec().state, r.state, `${r.state}: the record stands`);
    assert.equal(h.marked(), before, `${r.state}: its mark is left to the chain's answer`);
  }
  const h = holding({}, { state: "in" });
  for (const list of [[{ txId: T1, state: "waiting" }], []]) {
    h.S.wl.flow.heldList = list;
    const labels = all(at(h.S, h.at9 + 60_000, () => WL.walletPage(h.S, AA)).main, "button").map((b) => textOf(b).trim());
    assert.ok(!labels.includes("Cancel") && !labels.includes("Send now"), `in a block: ${labels}`);
  }
  assert.ok(h.marked(), "in a block: its request stays paid");
});

test("a stop the node held, listed as not landed, then no longer listed past its end, keeps the not-landed words; one never seen listed can't be told, and neither offers Send now", () => {
  const recoveryAt = NOW + 40 * 60_000;
  const stop = { kind: "stop", txId: T1, sendAt: NOW - 60_000, until: NOW + 10 * 60_000, recoveryAt, byNode: true };
  const past = NOW + 11 * 60_000;
  const nl = W8.heldState({ ...stop, lastState: "not_landed" }, [], past);
  assert.match(nl.words, /^The stop didn't go through, and it can't now\. The recovery goes through on .+ unless it's stopped another way\.$/);
  assert.ok(!nl.again);
  const unseen = W8.heldState(stop, [], past);
  assert.equal(unseen.words, "This app can't tell whether the stop went through, and its time is over.");
  assert.ok(!unseen.again);
  // the Activity screen keeps the node's last state on the held entry, and
  // saves it
  const h = holding();
  const m = API.walletOf(h.S.wl.mem, h.W);
  h.S.wl.mem = API.upsertWallet(h.S.wl.mem, { ...m, paidRequests: [], activity: [{ kind: "stopped", by: "this computer alone", txId: T1, at: NOW, sendAt: h.at9 }],
    held: [{ submit: { unsigned: "0x00", signatures: [] }, sendAt: h.at9, until: h.end, recoveryAt: h.end + 40 * 60_000, txId: T1, kind: "stop", byNode: true }] });
  persist(h.S);
  h.S.wl.flow.heldList = [{ txId: T1, state: "not_landed" }];
  at(h.S, h.end + 60_000, () => WL.walletPage(h.S, AA));
  assert.equal(API.walletOf(h.S.wl.mem, h.W).held[0].lastState, "not_landed");
  assert.equal(storedWallet(h.W).held[0].lastState, "not_landed", "saved");
  h.S.wl.flow.heldList = [];
  const t = textOf(at(h.S, h.end + 120_000, () => WL.walletPage(h.S, AA)).main);
  assert.match(t, /The stop didn't go through, and it can't now\./);
});

test("a payment being handed over that this page sent itself at its time (the node's list didn't show it): a Cancel from a tab opened before, which the node confirms, leaves the request paid and the payment \"sent\"", async () => {
  const h = handing();
  // the hand-over gets no answer; it may still have reached the node
  routeFetch({ [API.HOLD]: () => { throw new Error("connection reset"); } });
  WL.walletPage(h.S, AA);
  await settle();
  assert.ok(API.handingActive(API.walletOf(h.S.wl.mem, h.W).held[0]));
  // tab B, opened now: its Cancel is drawn before the time
  const B = otherTab(h.W);
  const sendAt = API.walletOf(h.S.wl.mem, h.W).held[0].sendAt;
  // at its time the node's list doesn't show it: this page sends it
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); }, [API.HOLD]: () => { throw new Error("connection reset"); } });
  h.S.wl.flow.heldList = [];
  at(h.S, sendAt + 1_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(posts, 1, "this page sent it");
  // tab B's Cancel, pressed after: the node had the hand-over and confirms
  let cancels = 0;
  routeFetch({ [`${API.HOLD}/cancel`]: () => { cancels++; return reply(200, { data: {} }); } });
  press(B, "Cancel");
  await settle();
  assert.equal(cancels, 1, "the node's copy is cancelled all the same");
  const bw = () => API.walletOf(B.wl.mem, h.W);
  assert.ok((bw().paidRequests || []).some((x) => x.id === RQ), "the request stays paid");
  assert.equal(bw().activity[0].state, "sent", "GET /tx decides");
  assert.equal(B.wl.msg[1], WL.PAY_UNSURE.cancel);
  assert.ok(!bw().held.some((x) => x.cancelled), "never \"cancelled\"");
  assert.ok((storedWallet(h.W).paidRequests || []).some((x) => x.id === RQ), "stored: still paid");
});

test("Send now on a payment the node no longer listed, then a Cancel drawn before in another tab that the node confirms: the request stays paid and the payment \"sent\"", async () => {
  const h = holding();
  // tab A draws its Cancel while the node lists the payment as waiting
  h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  const cancelBtn = all(WL.walletPage(h.S, AA).main, "button").find((b) => textOf(b).trim() === "Cancel");
  assert.ok(cancelBtn);
  // tab B, past its time, the node's list empty: Send now
  const B = otherTab(h.W);
  B.wl.flow.heldList = [];
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  sendNowOf(B, h.at9 + 60_000).click();
  await settle();
  assert.equal(posts, 1, "sent by tab B");
  // tab A's Cancel, pressed now: the node confirms it cancelled its copy
  let cancels = 0;
  routeFetch({ [`${API.HOLD}/cancel`]: () => { cancels++; return reply(200, { data: {} }); } });
  cancelBtn.click();
  await settle();
  assert.equal(cancels, 1);
  assert.ok(h.marked(), "the request stays paid");
  assert.equal(h.rec().state, "sent", "GET /tx decides");
  assert.equal(h.S.wl.msg[1], WL.PAY_UNSURE.cancel);
  assert.ok(!API.walletOf(h.S.wl.mem, h.W).held[0].cancelled);
});

test("the node's list says cancelled for a payment another tab sent itself (stored, not in this tab's copy): the request stays paid and the payment is \"sent\"; one no page sent is cancelled", async () => {
  const h = holding();
  const B = otherTab(h.W);
  B.wl.flow.heldList = [];
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  sendNowOf(B, h.at9 + 60_000).click();
  await settle();
  assert.equal(posts, 1, "sent by tab B");
  assert.ok(!API.walletOf(h.S.wl.mem, h.W).held[0].sentByPage, "not in tab A's copy");
  at(h.S, h.at9 + 60_000, () => h.reads([{ txId: T1, state: "cancelled" }]));
  assert.ok(h.marked(), "the request stays paid");
  assert.equal(h.rec().state, "sent");
  assert.equal(h.rec().unsure, "cancel");
  assert.ok(!API.walletOf(h.S.wl.mem, h.W).held[0].cancelled);
  // its line in tab A: sent, never "Cancelled"
  h.S.wl.flow.heldList = [{ txId: T1, state: "cancelled" }];
  assert.doesNotMatch(textOf(at(h.S, h.at9 + 60_000, () => WL.walletPage(h.S, AA)).main), /Cancelled|Nothing was (sent|paid)/);
  // control: no page sent it, the node's cancel takes the mark off
  const g = holding();
  storeHeld(g.W, { cancelling: NOW - 1_000 });
  at(g.S, g.at9 + 60_000, () => g.reads([{ txId: T1, state: "cancelled" }]));
  assert.ok(!g.marked());
  assert.equal(g.rec().state, "cancelled");
});

// holding()'s wallet with a held solo stop in place of the payment
function stopHeld(h, extra = {}) {
  const m = API.walletOf(h.S.wl.mem, h.W);
  h.S.wl.mem = API.upsertWallet(h.S.wl.mem, { ...m, paidRequests: [], activity: [{ kind: "stopped", by: "this computer alone", txId: T1, at: NOW, sendAt: h.at9 }],
    held: [{ submit: { unsigned: "0x00", signatures: [] }, sendAt: h.at9, until: h.end, recoveryAt: h.end + 40 * 60_000, txId: T1, kind: "stop", byNode: true, ...extra }] });
  persist(h.S);
}

test("a stop the node held and no longer lists, its end ahead: known failed is said, with no Send now; refused, unknown or sent keeps Send now; past its end, a known last state is said", () => {
  const stop = { kind: "stop", txId: T1, sendAt: NOW - 60_000, until: NOW + 10 * 60_000, recoveryAt: NOW + 40 * 60_000, byNode: true };
  const st = (lastState, t = NOW) => W8.heldState({ ...stop, ...(lastState ? { lastState } : {}) }, [], t);
  assert.equal(st("failed").words, "The stop didn't go through.");
  assert.equal(st("refused").words, "Not sent: the stop was refused. Send it again?");
  assert.equal(st("refused").again, true, "refused: Send now");
  for (const k of ["failed", "not_landed", "cancelled"]) assert.ok(!st(k).again, `${k}: no Send now`);
  for (const k of [undefined, "waiting", "sent", "unconfirmed"]) {
    assert.equal(st(k).words, "This app can't tell whether the stop was sent. Send it now to be sure?", String(k));
    assert.equal(st(k).again, true, `${k}: Send now, the same signed stop`);
  }
  // past its end
  const past = NOW + 11 * 60_000;
  assert.equal(st("failed", past).words, "The stop didn't go through.");
  assert.equal(st("refused", past).words, "Not sent: the stop was refused.");
  assert.equal(st("sent", past).words, "The stop was sent.");
  assert.equal(st("unconfirmed", past).words, "The stop was sent, and this app can't tell whether it went through.");
  assert.match(st("not_landed", past).words, /^The stop didn't go through, and it can't now\./);
  assert.equal(st(undefined, past).words, "This app can't tell whether the stop went through, and its time is over.");
  for (const k of [undefined, "failed", "refused", "sent", "unconfirmed", "not_landed"]) assert.ok(!st(k, past).again, `${k}: past its end, no Send now`);
  // a payment known failed: no Send now either
  const pay = { ...stop, kind: "payment", amount: (5n * R.BASE).toString(), to: "Ben", lastState: "failed" };
  assert.equal(W8.heldState(pay, [], NOW).words, "Not paid: 5 $fake6529 to Ben didn't go through.");
  assert.ok(!W8.heldState(pay, [], NOW).again);
});

test("the reads ask the node's list for a held stop alone and keep its last state; a stop known failed, then pruned, reads \"didn't go through\" with no Send now", () => {
  const h = holding();
  stopHeld(h);
  let asked = 0;
  const read = (list) => at(h.S, h.at9 + 60_000, () => WL.walletReads(h.S, (key, path, ms, ok) => { if (path === API.HOLD) { asked++; ok({ data: list }); } }));
  read([{ txId: T1, state: "unconfirmed" }]);
  assert.equal(asked, 1, "read for the stop");
  assert.equal(API.walletOf(h.S.wl.mem, h.W).held[0].lastState, "unconfirmed");
  read([{ txId: T1, state: "failed" }]);
  assert.equal(asked, 2);
  assert.equal(API.walletOf(h.S.wl.mem, h.W).held[0].lastState, "failed");
  assert.equal(storedWallet(h.W).held[0].lastState, "failed", "saved");
  // its state final: not asked again
  read([]);
  assert.equal(asked, 2, "not asked once final");
  // the node prunes it, its end still ahead
  h.S.wl.flow.heldList = [];
  const page = at(h.S, h.at9 + 2 * 60_000, () => WL.walletPage(h.S, AA)).main;
  assert.match(textOf(page), /The stop didn't go through\./);
  assert.ok(!all(page, "button").some((b) => textOf(b).trim() === "Send now"), "no Send now");
});

test("a stop the node refused, its end ahead: Send now, in the list and once pruned; a resend turned down shows the refusal itself, never \"may have gone through\"; past its end, no Send now", async () => {
  const stop = { kind: "stop", txId: T1, sendAt: NOW - 60_000, until: NOW + 10 * 60_000, recoveryAt: NOW + 40 * 60_000, byNode: true };
  const listed = W8.heldState(stop, [{ txId: T1, state: "refused" }], NOW);
  assert.equal(listed.words, "Not sent: the stop was refused. Send it again?");
  assert.equal(listed.again, true);
  assert.ok(!W8.heldState(stop, [{ txId: T1, state: "refused" }], NOW + 11 * 60_000).again, "past its end: no Send now");
  assert.equal(W8.heldState(stop, [{ txId: T1, state: "refused" }], NOW + 11 * 60_000).words, "Not sent: the stop was refused.");
  // a payment the node refused keeps its words and no Send now
  const pay = { ...stop, kind: "payment", amount: (5n * R.BASE).toString(), to: "Ben" };
  assert.ok(!W8.heldState(pay, [{ txId: T1, state: "refused" }], NOW).again);
  // on the Activity screen: the node lists it refused; Send now; turned down again
  const h = holding();
  stopHeld(h);
  h.S.wl.flow.heldList = [{ txId: T1, state: "refused" }];
  routeFetch({ [API.SUBMIT]: () => reply(409, { error: { code: "too_early", message: "Not yet: this stop can be sent from its time." } }) });
  const b = all(at(h.S, h.at9 + 60_000, () => WL.walletPage(h.S, AA)).main, "button").find((x) => textOf(x).trim() === "Send now");
  assert.ok(b, "Send now");
  b.click();
  await settle();
  assert.notEqual(h.S.wl.msg[1], WL.RESEND_REFUSED.stop);
  assert.doesNotMatch(String(h.S.wl.msg[1]), /may have gone through/);
});

test("a cancel through the node writes its intent before the node is asked: a hand-over retried meanwhile in another tab stops, and that tab doesn't send it at its time", async () => {
  const h = handing();
  // tab A's hand-over gets no answer: tried again in 15 seconds
  routeFetch({ [API.HOLD]: () => { throw new Error("connection reset"); } });
  WL.walletPage(h.S, AA);
  await settle();
  const sendAt = API.walletOf(h.S.wl.mem, h.W).held[0].sendAt;
  const B = otherTab(h.W);
  await settle();
  // tab B's Cancel goes through the node, whose answer is held back
  let letGo;
  const answer = new Promise((r) => { letGo = r; });
  let storedAtAsk = null, holds = 0, posts = 0;
  routeFetch({
    [`${API.HOLD}/cancel`]: () => { storedAtAsk = Number(storedWallet(h.W).held[0].cancelling); return answer; },
    [API.HOLD]: () => { holds++; return reply(200, { data: {} }); },
    [API.SUBMIT]: () => { posts++; return reply(200); },
  });
  press(B, "Cancel");
  await settle();
  assert.ok(storedAtAsk > 0, "the intent is stored before the node is asked");
  // tab A's retry, while the cancel is in flight
  at(h.S, NOW + 16_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(holds, 0, "not handed to the node again");
  letGo(reply(200, { data: {} }));
  await settle();
  assert.ok(!(API.walletOf(B.wl.mem, h.W).paidRequests || []).some((x) => x.id === RQ), "the node confirmed: the request is open");
  // at its time, the node's list empty: tab A doesn't send it
  h.S.wl.flow.heldList = [];
  at(h.S, sendAt + 1_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(posts, 0, "not sent");
});

test("Send now writes its attempt before it reads the stored copy, and a cancel another tab has begun stops it", async () => {
  const h = holding();
  h.S.wl.flow.heldList = [];
  const real = window.localStorage.getItem;
  const reads = [];
  window.localStorage.getItem = (k) => { const v = real(k); if (k === "6529.wallets.v1" && v) { const w = API.walletOf(JSON.parse(v), h.W); reads.push(!!(w && (w.held || []).some((x) => x.txId === T1 && (x.attempted || API.resendActive(x))))); } return v; };
  let posts = 0, atPost = null;
  routeFetch({ [API.SUBMIT]: () => { posts++; atPost = reads.slice(); return reply(200); } });
  try {
    const b = sendNowOf(h.S, h.at9 + 60_000);
    reads.length = 0;
    b.click();
    await settle();
  } finally { window.localStorage.getItem = real; }
  assert.equal(posts, 1);
  assert.ok(atPost.length > 0);
  assert.equal(atPost[atPost.length - 1], true, "the last read before the send sees this tab's attempt");
  // a cancel begun in another tab (its intent stored, the node not yet answered): no send
  const g = holding();
  g.S.wl.flow.heldList = [];
  const b = sendNowOf(g.S, g.at9 + 60_000);
  storeHeld(g.W, { cancelling: NOW + 5 });
  posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  b.click();
  await settle();
  assert.equal(posts, 0, "not sent");
  assert.equal(g.S.wl.msg[1], WL.RESEND_REFUSED.done);
});

test("a held stop the node lists as sent is final: its list isn't read again", () => {
  const h = holding();
  stopHeld(h);
  let asked = 0;
  const read = (list) => at(h.S, h.at9 + 60_000, () => WL.walletReads(h.S, (key, path, ms, ok) => { if (path === API.HOLD) { asked++; ok({ data: list }); } }));
  read([{ txId: T1, state: "sent" }]);
  assert.equal(asked, 1);
  assert.equal(API.walletOf(h.S.wl.mem, h.W).held[0].lastState, "sent");
  read([{ txId: T1, state: "sent" }]);
  assert.equal(asked, 1, "not read again");
});

test("a hand-over the node answers 409: already_held is the node's; already_cancelled is a cancel the node confirms (its request open, never sent or offered again), or, one a page here posted, stays sent and paid; already_sent is the node's and sent; no code is the node's", async () => {
  const handOver = async (h, answer) => {
    routeFetch({ [API.HOLD]: answer });
    WL.walletPage(h.S, AA);
    await settle();
    return API.walletOf(h.S.wl.mem, h.W).held[0];
  };
  const conflict = (code) => () => reply(409, code ? { error: { code, message: "words" } } : {});
  // already_held, and a 409 with no code (an older node): the node holds it
  for (const code of ["already_held", null]) {
    const h = handing();
    const x = await handOver(h, conflict(code));
    assert.ok(x.byNode && !x.cancelled, String(code));
    assert.ok(h.marked(), String(code));
    assert.ok(!h.rec().state, `${code}: still held`);
  }
  // already_sent: the node's, sent, GET /tx decides
  {
    const h = handing();
    const x = await handOver(h, conflict("already_sent"));
    assert.ok(x.byNode && !x.cancelled);
    assert.equal(h.rec().state, "sent");
    assert.ok(h.marked(), "stays paid");
    let posts = 0;
    routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
    h.S.wl.flow.heldList = [];
    at(h.S, x.sendAt + 1_000, () => WL.walletPage(h.S, AA));
    await settle();
    assert.equal(posts, 0, "not sent by this page");
  }
  // already_cancelled, a cancel begun in another tab here while the hold
  // was asked, no page here posted it: cancelled, its request open, never
  // handed over, sent or offered Send now again
  {
    const h = handing();
    const x = await handOver(h, () => { storeHeld(h.W, { cancelling: NOW + 1 }); return conflict("already_cancelled")(); });
    assert.ok(x.cancelled);
    assert.ok(!h.marked(), "its request is open");
    assert.equal(h.rec().state, "cancelled");
    let holds = 0, posts = 0;
    routeFetch({ [API.HOLD]: () => { holds++; return reply(200, { data: {} }); }, [API.SUBMIT]: () => { posts++; return reply(200); } });
    h.S.wl.flow.heldList = [];
    const page = at(h.S, x.sendAt + 1_000, () => WL.walletPage(h.S, AA)).main;
    await settle();
    assert.equal(holds + posts, 0, "never held again or sent");
    assert.ok(!all(page, "button").some((b) => textOf(b).trim() === "Send now"), "no Send now");
  }
  // already_cancelled for one another tab here posted itself: sent and paid
  {
    const h = handing();
    storeHeld(h.W, { attempted: true });
    const x = await handOver(h, () => { storeHeld(h.W, { cancelling: NOW + 1 }); return conflict("already_cancelled")(); });
    assert.ok(!x.cancelled);
    assert.ok(h.marked(), "stays paid");
    assert.equal(h.rec().state, "sent");
    assert.equal(h.rec().unsure, "cancel");
  }
});

// ---------------------------------------------------------------- a fresh hold whose txId the node has seen
// The node: drafts honestly; a hold answers `holdAnswer(body)`; anything
// else 200. Every POST is kept.
function holdNode(holdAnswer) {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    if (path === API.DRAFT) return reply(200, { data: draftOf(body) });
    if (path === API.HOLD) return holdAnswer(body);
    return reply(200, { data: {} });
  };
  return sent;
}
const conflict409 = (code) => reply(409, { error: { code, message: "words" } });
// Pay later: over the day's limit, paid at the time this computer alone can
function payingLater(d = 8681n) {
  const au = authenticator(d);
  NAV(au);
  const S = walletOn("/wallet/pay", au);
  const W = au.kept.keyAddress.toLowerCase();
  S.wl.reads[W].everyday = { used: R.DEFAULT_LIMIT.toString(), atMs: NOW };
  const pay = async () => {
    S.path = "/wallet/pay";
    S.wl.flow.pay = { to: H, amt: "5" };
    press(S, "Review");
    await settle();
    const b = all(WL.walletPage(S, AA).main, "button").find((x) => textOf(x).trim().startsWith("Pay at "));
    assert.ok(b, "Pay later is offered");
    b.click();
    await settle();
  };
  const held = () => API.walletOf(S.wl.mem, W).held || [];
  const rec = (txId) => API.walletOf(S.wl.mem, W).activity.find((x) => x.kind === "payment" && x.txId === txId);
  return { S, W, au, pay, held, rec };
}

test("a Pay later cancelled through the node, then made again: its window end moves a second earlier before it is signed, so its txId is new and the node holds it; the moved end is the one kept", async () => {
  const p = payingLater();
  const cancelled = new Set();
  const holds = [];
  const sent = holdNode((b) => { holds.push(b.txId); return cancelled.has(b.txId) ? conflict409("already_cancelled") : reply(200, { data: {} }); });
  const drafts = () => sent.filter(([path]) => path === API.DRAFT).length;
  await p.pay();
  const firstDrafts = drafts(), firstSigns = p.au.calls.length;
  const first = p.held()[0];
  assert.ok(first && first.byNode, "the node holds the first");
  // cancelled through the node
  p.S.path = "/wallet/activity";
  p.S.wl.flow.heldList = [{ txId: first.txId, state: "waiting" }];
  press(p.S, "Cancel");
  await settle();
  assert.ok(p.held().find((x) => x.txId === first.txId).cancelled);
  cancelled.add(first.txId);
  // made again: the same number, amount and window would be the same txId
  const d0 = drafts(), s0 = p.au.calls.length;
  await p.pay();
  const second = p.held().find((x) => x.txId !== first.txId);
  assert.ok(second, "a new txId");
  assert.ok(second.byNode && !second.cancelled, "the node holds it");
  assert.equal(holds[holds.length - 1], second.txId);
  assert.equal(Number(second.until), Number(first.until) - 1000, "its window end, a second earlier");
  assert.equal(Number(p.rec(second.txId).until), Number(second.until), "the record keeps the moved end");
  assert.equal(drafts() - d0, firstDrafts + 1, "drafted once more");
  assert.equal(p.au.calls.length - s0, firstSigns, "signed as often as the first: no extra prompt");
  assert.ok(W8.heldWords(second).cancelled.includes(W8.clock(Number(second.until))), "its words use the moved end");
});

test("the solo stop cancelled, then made again, gets a new txId the node holds, with its window end a second earlier", async () => {
  const au = authenticator(8691n);
  NAV(au);
  const S = walletOn("/wallet/stop", au);
  const W = au.kept.keyAddress.toLowerCase();
  // the recovery a day and 2 hours ahead: the stop goes in 2 hours
  const applies = NOW + 26 * 3_600_000;
  S.wl.reads[W].pending = { kind: "recovery", appliesAtMs: applies, id: "0x" + "ab".repeat(32) };
  const cancelled = new Set();
  holdNode((b) => (cancelled.has(b.txId) ? conflict409("already_cancelled") : reply(200, { data: {} })));
  press(S, "Stop it with this computer alone");
  await settle();
  const held = () => API.walletOf(S.wl.mem, W).held || [];
  const first = held()[0];
  assert.ok(first && first.byNode, "the node holds the stop");
  assert.equal(Number(first.until), applies - 30 * 60_000);
  S.path = "/wallet/activity";
  S.wl.flow.heldList = [{ txId: first.txId, state: "waiting" }];
  press(S, "Cancel the stop");
  press(S, "Cancel the stop");
  await settle();
  assert.ok(held().find((x) => x.txId === first.txId).cancelled);
  cancelled.add(first.txId);
  S.path = "/wallet/stop";
  press(S, "Stop it with this computer alone");
  await settle();
  const second = held().find((x) => x.txId !== first.txId);
  assert.ok(second, "a new txId");
  assert.ok(second.byNode && !second.noRoute);
  assert.equal(Number(second.until), Number(first.until) - 1000);
  assert.equal(Number(second.recoveryAt), applies, "the recovery's own time is unchanged");
});

test("a fresh hold the node answers already_cancelled (cancelled from another browser) is never the node's: this page sends it at its time, and its line says so; one answered already_sent is recorded as sent", async () => {
  // already_cancelled
  let p = payingLater(8701n);
  holdNode(() => conflict409("already_cancelled"));
  await p.pay();
  let x = p.held()[0];
  assert.ok(x && !x.byNode && x.noRoute, "this page's to send");
  p.S.path = "/wallet/activity";
  p.S.wl.flow.heldList = [];
  assert.match(textOf(WL.walletPage(p.S, AA).main), /Paying 5 \$fake6529 to .+ at .+\. Your 6529 app sends this then, while this computer is on\./);
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  at(p.S, x.sendAt + 1_000, () => WL.walletPage(p.S, AA));
  await settle();
  assert.equal(posts, 1, "sent by this page at its time");
  // already_sent
  p = payingLater(8711n);
  holdNode(() => conflict409("already_sent"));
  await p.pay();
  x = p.held()[0];
  assert.ok(x && x.byNode && !x.noRoute, "the node's");
  assert.equal(p.rec(x.txId).state, "sent", "GET /tx decides");
  posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  p.S.wl.flow.heldList = [];
  at(p.S, x.sendAt + 1_000, () => WL.walletPage(p.S, AA));
  await settle();
  assert.equal(posts, 0, "not sent by this page");
});

test("a Send now a begun cancel stops leaves nothing that reads as sent: the cancel the node then confirms opens the request; while a Send now is under way, a cancel the node confirms keeps it paid", async () => {
  const h = holding();
  h.S.wl.flow.heldList = [];
  const b = sendNowOf(h.S, h.at9 + 60_000);
  // another tab here begins a cancel; this tab's Send now stops on it
  storeHeld(h.W, { cancelling: NOW + 5 });
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  b.click();
  await settle();
  assert.equal(posts, 0, "not sent");
  const sw = storedWallet(h.W);
  assert.ok(!(sw.postedHeld || []).includes(T1.toLowerCase()), "never kept as posted");
  assert.ok(!sw.held[0].attempted && !API.resendActive(sw.held[0]), "its intent closed");
  // the cancel the node confirms opens the request, with the cancel's own words
  routeFetch({ [`${API.HOLD}/cancel`]: () => reply(200, { data: {} }) });
  h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  at(h.S, NOW, () => press(h.S, "Cancel"));
  await settle();
  assert.ok(!h.marked(), "its request is open");
  assert.equal(h.rec().state, "cancelled");
  assert.doesNotMatch(String(h.S.wl.msg[1]), /Too late/);
  // a Send now under way in another tab (its intent stored, open): a cancel
  // the node confirms keeps the request paid
  const g = holding();
  storeHeld(g.W, { resending: NOW + 5 });
  routeFetch({ [`${API.HOLD}/cancel`]: () => reply(200, { data: {} }) });
  g.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
  press(g.S, "Cancel");
  await settle();
  assert.ok(g.marked(), "stays paid");
  assert.equal(g.rec().state, "sent");
});

test("a stop the node says is cancelled, by a hand-over's answer or in its list, with no cancel begun here, is another place's cancel of the same signed stop: this page sends its own at its time, and its line says so", async () => {
  // the hand-over: a stop this page holds alone, its day within a day
  const later = NOW + 2 * 3_600_000;
  const h = holding();
  stopHeld(h, { byNode: false, noRoute: false, sendAt: later, until: later + 15 * 60_000 });
  routeFetch({ [API.HOLD]: () => reply(409, { error: { code: "already_cancelled", message: "words" } }) });
  WL.walletPage(h.S, AA);
  await settle();
  let x = API.walletOf(h.S.wl.mem, h.W).held[0];
  assert.ok(!x.cancelled && x.noRoute && !x.byNode && x.selfSend, "this page's to send");
  h.S.path = "/wallet/activity";
  h.S.wl.flow.heldList = [{ txId: T1, state: "cancelled" }];
  const line = textOf(WL.walletPage(h.S, AA).main);
  assert.match(line, /The stop goes on .+\. Not sent yet\. Another browser or app cancelled the copy that was waiting to be sent\. Your 6529 app still has its own copy and sends it then, while this computer is on\. Cancel it here too if you meant to cancel it\./);
  assert.ok(all(WL.walletPage(h.S, AA).main, "button").some((b) => textOf(b).trim() === "Cancel the stop"), "its Cancel");
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  at(h.S, later + 1_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(posts, 1, "sent by this page at its time");
  // the node's list: a stop the node held, cancelled there with no cancel here
  const g = holding();
  stopHeld(g);
  g.S.path = "/wallet/activity";
  g.S.wl.flow.heldList = [{ txId: T1, state: "cancelled" }];
  at(g.S, g.at9 - 60_000, () => WL.walletPage(g.S, AA));
  x = API.walletOf(g.S.wl.mem, g.W).held[0];
  assert.ok(!x.cancelled && x.selfSend, "not this page's cancel");
  posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); } });
  at(g.S, g.at9 + 60_000, () => WL.walletPage(g.S, AA));
  await settle();
  assert.equal(posts, 1, "sent by this page");
});

test("a payment the node says is cancelled, by a hand-over's answer or in its list, with no cancel begun here, honours that cancel: its request open, never sent or offered Send now, and its words say it was cancelled from another place; one a page here posted stays paid", async () => {
  const there = /^Cancelled from another place: 5 \$fake6529 to Ben\. This app didn't send it\.$/;
  // the hand-over's answer
  const h = handing();
  routeFetch({ [API.HOLD]: () => reply(409, { error: { code: "already_cancelled", message: "words" } }) });
  WL.walletPage(h.S, AA);
  await settle();
  let x = API.walletOf(h.S.wl.mem, h.W).held[0];
  assert.ok(x.cancelled && !x.selfSend, "cancelled here too");
  assert.ok(!h.marked(), "its request is open");
  assert.equal(h.rec().state, "cancelled");
  assert.equal(WL.confirmWords(h.rec())[1], WL.CANCELLED_THERE);
  assert.doesNotMatch(WL.CANCELLED_THERE, /Nothing was paid/);
  assert.match(W8.heldState(x, [], NOW).words, there);
  assert.ok(storedWallet(h.W).doneHeld.includes(T1.toLowerCase()), "done here");
  let posts = 0, holds = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); }, [API.HOLD]: () => { holds++; return reply(200, { data: {} }); } });
  h.S.path = "/wallet/activity";
  h.S.wl.flow.heldList = [];
  const page = at(h.S, x.sendAt + 60_000, () => WL.walletPage(h.S, AA)).main;
  await settle();
  assert.equal(posts + holds, 0, "never sent or held again");
  assert.ok(!all(page, "button").some((b) => textOf(b).trim() === "Send now"), "no Send now");
  // the node's list
  const g = holding();
  at(g.S, g.at9 + 60_000, () => g.reads([{ txId: T1, state: "cancelled" }]));
  x = API.walletOf(g.S.wl.mem, g.W).held[0];
  assert.ok(x.cancelled && !x.selfSend);
  assert.ok(!g.marked(), "its request is open");
  assert.equal(g.rec().state, "cancelled");
  assert.equal(WL.confirmWords(g.rec())[1], WL.CANCELLED_THERE);
  // one a page here posted: it stays paid, and GET /tx decides
  const p = handing();
  storeHeld(p.W, { attempted: true });
  routeFetch({ [API.HOLD]: () => reply(409, { error: { code: "already_cancelled", message: "words" } }) });
  WL.walletPage(p.S, AA);
  await settle();
  x = API.walletOf(p.S.wl.mem, p.W).held[0];
  assert.ok(!x.cancelled && !x.selfSend);
  assert.ok(p.marked(), "stays paid");
  assert.equal(p.rec().state, "sent");
});

test("the solo stop keeps the recovery's own time even when its end moved earlier for a new txId; only an older stop's time comes from its end", () => {
  const applies = NOW + 26 * 3_600_000;
  // its end moved 7 seconds earlier: 11:29:53 instead of 11:30:00
  const moved = { kind: "stop", txId: T1, sendAt: NOW + 2 * 3_600_000, until: applies - 30 * 60_000 - 7_000, recoveryAt: applies, byNode: true };
  assert.equal(W8.stopRecoveryAt(moved), applies);
  assert.ok(W8.cancelStopAsk(moved).includes(W8.when(applies)));
  assert.ok(W8.heldWords(moved).notLanded.includes(W8.when(applies)));
  // an older stop, its end never moved: half an hour after it
  const old = { kind: "stop", txId: T1, sendAt: NOW + 2 * 3_600_000, until: applies - 30 * 60_000 };
  assert.equal(W8.stopRecoveryAt(old), applies);
});

test("a Send now whose page closed before it sent or stopped is over after RESEND_OPEN_MS: a cancel the node confirms then opens the request; within it, the request stays paid", async () => {
  for (const [label, ago, open] of [["6 minutes ago", 6 * 60_000, true], ["a minute ago", 60_000, false]]) {
    const h = holding();
    storeHeld(h.W, { resending: NOW - ago });
    routeFetch({ [`${API.HOLD}/cancel`]: () => reply(200, { data: {} }) });
    h.S.wl.flow.heldList = [{ txId: T1, state: "waiting" }];
    press(h.S, "Cancel");
    await settle();
    assert.equal(!h.marked(), open, label);
    assert.equal(h.rec().state, open ? "cancelled" : "sent", label);
  }
  assert.equal(API.RESEND_OPEN_MS, 5 * 60_000);
});

test("a payment being handed over with no answer, which the node took and another place then cancelled, is read from the node's list before its time and honours that cancel: never sent at its time", async () => {
  const h = handing();
  // the hand-over gets no answer, though the node took it
  routeFetch({ [API.HOLD]: () => { throw new Error("connection reset"); } });
  WL.walletPage(h.S, AA);
  await settle();
  const x = API.walletOf(h.S.wl.mem, h.W).held[0];
  assert.ok(API.handingActive(x) && !x.byNode);
  // an hour before its time, the reads ask the node's list: cancelled there
  let asked = 0;
  at(h.S, x.sendAt - 3_600_000, () => WL.walletReads(h.S, (key, path, ms, ok) => { if (path === API.HOLD) { asked++; ok({ data: [{ txId: T1, state: "cancelled" }] }); } }));
  assert.equal(asked, 1, "the node's list is read for it");
  assert.ok(API.walletOf(h.S.wl.mem, h.W).held[0].cancelled, "cancelled here too");
  assert.ok(!h.marked(), "its request is open");
  assert.equal(h.rec().state, "cancelled");
  assert.equal(WL.confirmWords(h.rec())[1], WL.CANCELLED_THERE);
  // at its time: never sent by this page
  let posts = 0;
  routeFetch({ [API.SUBMIT]: () => { posts++; return reply(200); }, [API.HOLD]: () => { throw new Error("connection reset"); } });
  h.S.wl.flow.heldList = null;
  at(h.S, x.sendAt + 1_000, () => WL.walletPage(h.S, AA));
  await settle();
  assert.equal(posts, 0, "not sent against the cancel");
});

test("identity and paid channels keep the chosen fee cap and stop before signing a short or stale quote", () => {
  const bodies = [
    ["0x0101", { legacyId: null, handle: "wallet", profileDocCid: "0x" }],
    ["0x1010", { provider: word(B), amount: "123", expiresAt: String(NOW + 86400000), keyType: 2, key: word(H) }],
    ["0x1012", { channelId: word(B), cumulative: "2", increase: "1", seq: "1", lastReceipt: Z, issuedAt: String(NOW), signature: "0x" + "ab".repeat(65) }],
    ["0x1013", { channelId: word(B), finalPaid: "2", payerSig: "0x", providerSig: "0x" + "cd".repeat(65), validUntil: String(NOW + 3600000) }],
  ];
  for (const [opType, body] of bodies) {
    const request = { opType, signer: W, keyType: 1, cosigners: [], nonceLane: 0, body };
    const example = draftOf(request);
    const size = (example.unsigned.length - 2) / 2 + 79;
    const work = BigInt(example.fee.maxWork);
    const cap = work * 20000000000n + BigInt(size) * 1000000000n;
    const req = { ...request, maxFee: cap.toString() };
    const settings = ctx({ mostFee: cap.toString(), walletRules: null });
    const draft = draftOf(req);
    draft.fee.worst = cap.toString();
    draft.fee.sizeBytes = size;
    const exact = API.checkedDraft(draft, req, settings);
    assert.equal(API.maxFeeOf(exact), cap);
    const stale = structuredClone(CHAIN);
    stale.fees.base[1].per_unit = "20000000001";
    const low = (e) => e.mismatch && /limit is too low/.test(e.words);
    assert.throws(() => API.restoreDraft(API.keepDraft(exact), { ...settings, chain: stale }), low);
    const short = { ...req, maxFee: (cap - 1n).toString() };
    const changed = draftOf(short);
    changed.fee.worst = "1";
    assert.throws(() => API.checkedDraft(changed, short, settings), low);
    assert.equal(changed.typedData.message.header.maxFee, short.maxFee);
    const rose = draftOf(req);
    rose.fee.worst = (cap + 1n).toString();
    assert.throws(() => API.checkedDraft(rose, req, settings), low);
  }
});
