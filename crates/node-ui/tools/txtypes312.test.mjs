// Release 0.31.2: one whole draft check for
// every screen's drafts (wallet-api.js), with one table of the chain's
// types (chain.js TX_TYPES) held to chain-tx's schema.rs. On a319a78b4
// the table held 23 of schema.rs's operations, the check took no signed
// integer, no optional struct, no fee mode, sponsor, tip or Ethereum read
// a screen chose, knew the lines of the Wallet tab's seven operations only,
// never read a wallet's own rules on the safety lines, and took a session
// key's draft; nothing numbered several drafts from one signer, kept a
// checked draft across a reload, checked Sign a request's reading whole,
// or held MetaMask to the page's own typed data.
//
// The node's side is tools/walletdraft.mjs: types read from schema.rs,
// drafts built as chain-api builds them.
//
//   node --test crates/node-ui/tools/txtypes312.test.mjs
//
// TXCHECK_ASSETS=<a folder of assets> runs the same tests against another
// release's page: against a319a78b4's (a git archive of its
// crates/node-ui/assets), the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom } from "./dom.mjs";
import { chainTypes, classProfiles, primaryOf, typesOf, honestDraft, codeOf, ctx, CHAIN, NOW, Z } from "./walletdraft.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";

const DIR = process.env.TXCHECK_ASSETS ? pathToFileURL(process.env.TXCHECK_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const R = await import(DIR + "wallet-rules.js");

// Made-up wallets: W the 6529 wallet (its phone's key), B its recovery
// code, H its contact, E an Ethereum wallet, P an identity.
const W = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20), H = "0x" + "c3".repeat(20), E = "0x" + "e4".repeat(20), EVIL = "0x" + "ee".repeat(20);
const P = "0x" + "5d".repeat(32);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const has = (o, k) => !!o && Object.prototype.hasOwnProperty.call(o, k);
const hex4 = (n) => n.toString(16).padStart(4, "0");
const draftOf = (req, o) => honestDraft(req, o, C.eip712Digest);
const lying = (req, change, o = {}) => draftOf(req, { ...o, change });
const check = (d, req, o = {}) => API.checkDraft(d, req, ctx(o));
const exists = (name) => assert.equal(typeof API[name], "function", `wallet-api.js exports ${name}`);
// A fee the page showed: far above any honest draft here.
const SHOWN = (10n ** 20n).toString();

// ---------------------------------------------------------------- the table is schema.rs's
const { structs, ops } = chainTypes();
// Every struct `primary` reaches, but the header and its own two.
const reachedOf = (primary) => Object.keys(typesOf(primary)).filter((k) => !["EIP712Domain", "TxHeader", primary, `${primary}Body`].includes(k)).sort();
function sameSpec(x, primary, label) {
  assert.equal(x.primary, primary, `${label}'s primary type`);
  const body = structs[`${primary}Body`];
  assert.ok(body, `${label}: schema.rs's body is read`);
  assert.deepEqual(x.body, body.map(([n, t]) => [n, t]), `${label}'s body`);
  assert.deepEqual(x.optional || [], body.filter((f) => f[2]).map(([n]) => n), `${label}'s optional fields`);
  const reached = reachedOf(primary);
  assert.deepEqual(Object.keys(x.structs || {}).sort(), reached, `${label}'s structs are exactly those its body reaches`);
  for (const s of reached) {
    assert.deepEqual(x.structs[s], structs[s].map(([n, t]) => [n, t]), `${label}: ${s}`);
    assert.deepEqual((C.STRUCT_OPTIONAL || {})[s] || [], structs[s].filter((f) => f[2]).map(([n]) => n), `${label}: ${s}'s optional fields (chain.js STRUCT_OPTIONAL)`);
  }
}

test("must fail on a319a78b4: every schema.rs operation is in chain.js's table or its never-signed list, and the table is schema.rs's, field for field", () => {
  assert.deepEqual(ops.filter((o) => o.unread).map((o) => o.name), [], "schema.rs rows this test can't read");
  const never = C.NEVER_SIGNED || {};
  const missing = ops.filter((o) => !has(C.TX_TYPES, o.name) && !has(never, o.name)).map((o) => `${o.name} (0x${hex4(o.code)})`);
  assert.deepEqual(missing, [], `schema.rs operations with no row in chain.js TX_TYPES and none in NEVER_SIGNED: ${missing.join(", ")}. `
    + "Add each one's row to TX_TYPES with the commit that adds it to schema.rs. A composed line takes the rows from the family's branch, or sends the branch back to its family.");
  for (const o of ops) assert.ok(!(has(C.TX_TYPES, o.name) && has(never, o.name)), `${o.name} is in TX_TYPES and NEVER_SIGNED`);
  for (const [name, why] of Object.entries(never)) {
    assert.ok(ops.some((o) => o.name === name), `NEVER_SIGNED's ${name} is a schema.rs operation`);
    assert.ok(typeof why === "string" && why.length > 0, `NEVER_SIGNED's ${name} says why`);
  }
  for (const [name, x] of Object.entries(C.TX_TYPES)) {
    const o = ops.find((y) => y.name === name);
    assert.ok(o, `TX_TYPES's ${name} is a schema.rs operation`);
    assert.equal(x.op, o.code, `${name}'s code`);
    sameSpec(x, o.primary, name);
    // a variant body: its row is case 1's, and each later case its own
    const later = (o.cases || []).filter((c) => c.case !== 1);
    if (o.cases) assert.equal(o.cases.find((c) => c.case === 1).primary, x.primary, `${name}'s case 1 is its row`);
    assert.deepEqual(Object.keys(x.cases || {}).map(Number).sort(), later.map((c) => c.case).sort(), `${name}'s cases`);
    for (const c of later) sameSpec(x.cases[c.case], c.primary, `${name} case ${c.case}`);
  }
  // opVersion 2: every `<Primary>2` schema.rs registers, but IdentityCreate2
  // (registered for its type hash, never enabled)
  const v2 = ops.filter((o) => structs[`${o.primary}2`] && o.name !== "IDENTITY_CREATE");
  assert.deepEqual(Object.keys(C.TX_TYPES_V2).sort(), v2.map((o) => o.name).sort(), "TX_TYPES_V2 is schema.rs's opVersion 2 rows");
  for (const o of v2) { assert.equal(C.TX_TYPES_V2[o.name].op, o.code); sameSpec(C.TX_TYPES_V2[o.name], `${o.primary}2`, `${o.name} v2`); }
  // ClassAdd2 extends the first 18 fields in two specific profiles.
  // Neither profile gives the general wallet a new signing path.
  const profiles = classProfiles();
  const fields = (s) => s.split(" ").map((x) => [...x.split("/"), false]);
  const extra = fields("payAsset/bytes32 payLine/bytes32 bindingArg/uint64 bindingRef/bytes32 schedule/Step[] compose/uint16 noGrant/uint8 "
    + "endowFee/uint128 twin/uint8 custodianSet/bytes32 custodyTermMs/uint64 sealKind/uint8 sealNetwork/bytes32 sealAt/uint64 "
    + "sealedHash/bytes32 plainHash/bytes32 pot/uint8 patronBps/uint16 patronTo/uint8 termsHash/bytes32 equipParents/bytes32[] capFee/uint8 allowedFee/uint128");
  assert.equal(structs.ClassAddBody.length, 18);
  for (const name of ["declaration_registry", "joint_registry"]) {
    assert.deepEqual(profiles[name].primary, fields("header/TxHeader body/ClassAdd2Body"));
    assert.deepEqual(profiles[name].step, fields("trigger/uint8 at/uint64 binding/uint8 arg/uint64 ref/bytes32"));
    assert.deepEqual(profiles[name].body, [...structs.ClassAddBody, ...extra]);
  }
  assert.equal(C.txTypeOf(0x1411, 1), C.TX_TYPES.CLASS_ADD);
  assert.equal(C.txTypeOf(0x1411, 2), null);
  assert.equal(C.txTypeOf("CLASS_ADD", 2), null);
  assert.equal(primaryOf(0x1411, 2), null);
  assert.deepEqual(C.TX_HEADER, structs.TxHeader.map(([n, t]) => [n, t]), "TxHeader");
});

test("must fail on a319a78b4: an operation is named by its code, its 0x hex or its chain name, and a variant body by its case", () => {
  assert.equal(C.txTypeOf("BALANCE_TRANSFER"), C.TX_TYPES.BALANCE_TRANSFER);
  assert.equal(C.txTypeOf("0x0901"), C.TX_TYPES.BALANCE_TRANSFER);
  assert.equal(C.txTypeOf(0x0901), C.TX_TYPES.BALANCE_TRANSFER);
  assert.equal(C.txTypeOf("POLICY_SET", 2), C.TX_TYPES_V2.POLICY_SET);
  assert.equal(C.txTypeOf("SERVING_GRANT", 1, 1), C.TX_TYPES.SERVING_GRANT);
  assert.equal(C.txTypeOf("SERVING_GRANT", 1, 2).primary, "ServingGrantOwn");
  assert.equal(C.txTypeOf("SERVING_GRANT", 1, 3), null, "no third case");
  assert.equal(C.txTypeOf("BALANCE_TRANSFER", 1, 2), null, "a case only for a variant body");
  for (const name of Object.keys(C.NEVER_SIGNED)) assert.equal(C.txTypeOf(name), null, `${name} isn't signed here`);
  assert.equal(C.txTypeOf("NOT_AN_OPERATION"), null);
});

// ---------------------------------------------------------------- every operation, drafted
// A value of each type as a page writes it, made up: `k` picks another.
function sample(type, k = 1) {
  if (type.endsWith("[]")) return [sample(type.slice(0, -2), k)];
  if (structs[type]) return Object.fromEntries(structs[type].map(([n, t]) => [n, sample(t, k)]));
  let m;
  if ((m = /^uint(\d+)$/.exec(type))) return Number(m[1]) <= 32 ? k : String(k * 1000 + 7);
  if ((m = /^int(\d+)$/.exec(type))) return Number(m[1]) <= 32 ? -k : String(-(k * 500 + 3));
  if ((m = /^bytes(\d+)$/.exec(type))) return "0x" + (0x10 + k).toString(16).repeat(Number(m[1]));
  if (type === "address") return "0x" + (0x30 + k).toString(16).repeat(20);
  if (type === "bytes") return "0x" + "ab".repeat(k + 1);
  if (type === "string") return `x${k}`;
  if (type === "bool") return true;
  throw new Error(`no sample for ${type}`);
}
// The same value changed, as a lying node would: a signed integer's sign
// flipped, a list emptied, a struct's first field changed.
function other(type, v) {
  if (type.endsWith("[]")) return v.length ? [] : [sample(type.slice(0, -2), 2)];
  if (structs[type]) { const [n, t] = structs[type][0]; return { ...v, [n]: other(t, v[n]) }; }
  if (/^uint\d+$/.test(type)) return typeof v === "number" ? v + 1 : (BigInt(v) + 1n).toString();
  if (/^int\d+$/.test(type)) return typeof v === "number" ? -v : (-BigInt(v)).toString();
  if (/^bytes\d+$/.test(type) || type === "address") return "0x" + (v.slice(2, 4) === "ee" ? "dd" : "ee") + v.slice(4);
  if (type === "bytes") return v + "cd";
  if (type === "string") return v + "y";
  if (type === "bool") return !v;
  throw new Error(`no other for ${type}`);
}
// Every row the table holds: [label, request].
function everyRow() {
  const rows = [];
  const add = (label, name, primary, extra) => {
    const code = codeOf(name);
    // a lane each kind of change takes: the safety ones on 8
    const lane = [0x0106, 0x0140, 0x010b].includes(code) ? 8 : 0;
    const body = Object.fromEntries(structs[`${primary}Body`].map(([n, t]) => [n, sample(t)]));
    rows.push([label, { opType: name, keyType: 1, signer: E, principal: P, nonceLane: lane, body, ...extra }, primary]);
  };
  for (const [name, x] of Object.entries(C.TX_TYPES)) {
    add(name, name, x.primary, {});
    for (const [k, c] of Object.entries(x.cases || {})) add(`${name} case ${k}`, name, c.primary, { variantCase: Number(k) });
  }
  for (const [name, x] of Object.entries(C.TX_TYPES_V2)) add(`${name} v2`, name, x.primary, { opVersion: 2 });
  return rows;
}

test("must fail on a319a78b4: every operation in the table, drafted honestly, passes, and any one body field changed is refused", () => {
  const rows = everyRow();
  assert.ok(rows.length >= 64, `${rows.length} rows`);
  for (const [label, req, primary] of rows) {
    const d = draftOf(req);
    assert.equal(d.typedData.primaryType, primary, label);
    assert.deepEqual(check(d, req, { walletRules: null }), [], `${label}: an honest draft`);
    for (const [n, t] of structs[`${primary}Body`]) {
      const p = check(lying(req, (td) => { td.message.body[n] = other(t, td.message.body[n]); }), req, { walletRules: null });
      assert.ok(p.length > 0, `${label}: its ${n} changed is refused`);
    }
  }
});

test("must fail on a319a78b4: signed integers are compared with their sign", () => {
  // RATING_SET was in a319a78b4's table, so its failure there is the sign's
  const rate = { opType: 0x0701, keyType: 1, signer: E, principal: P, body: { matter: 1, targetKind: 1, target: "0x" + "56".repeat(32), category: "0x" + "78".repeat(32), categoryName: "made-up", value: "-1000", priorVersion: "2" } };
  assert.deepEqual(check(draftOf(rate), rate), [], "a negative rating, honestly drafted");
  assert.deepEqual(check(lying(rate, (t) => { t.message.body.value = "1000"; }), rate), ["one of its details isn't the one you asked for"]);
  const vote = { opType: "VOTE_SET", keyType: 1, signer: E, principal: P, body: { decisionId: "0x" + "12".repeat(32), expectedConfigVersion: 3, entryId: "0x" + "34".repeat(32), amount: "-500", priorVoteVersion: "0", budgetScope: 1 } };
  assert.deepEqual(check(draftOf(vote), vote), [], "a vote against, honestly drafted");
  assert.deepEqual(check(lying(vote, (t) => { t.message.body.amount = "500"; }), vote), ["its amount isn't the one you entered"], "the sign flipped");
  // out of the type's range, or not a whole number, asked: refused
  assert.ok(check(draftOf(rate), { ...rate, body: { ...rate.body, value: (-(2n ** 63n) - 1n).toString() } }).length > 0);
  assert.ok(check(draftOf(rate), { ...rate, body: { ...rate.body, value: "-1.5" } }).length > 0);
});

test("must fail on a319a78b4: an optional field left out is its zero, inside structs too", () => {
  const decision = sample("DecisionConfig");
  delete decision.creditor;
  const create = { opType: "DECISION_CREATE", keyType: 1, signer: E, principal: P, body: { waveId: "0x" + "21".repeat(32), expectedVersion: 1, submitGroup: sample("GroupRef"), voteGroup: sample("GroupRef"), metadataCid: "0x0102", decision } };
  const d = draftOf(create);
  assert.equal(d.typedData.message.body.decision.creditor, Z, "the node writes the left-out creditor as zero");
  assert.deepEqual(check(d, create), []);
  assert.deepEqual(check(d, { ...create, body: { ...create.body, decision: { ...decision, creditor: null } } }), [], "null is zero too");
  assert.ok(check(lying(create, (t) => { t.message.body.decision.creditor = "0x" + "99".repeat(32); }), create).length > 0, "a creditor the page didn't ask for");
  // a whole optional struct left out (WAVE_POLICY_REPLACE's decision)
  const replace = {
    opType: "WAVE_POLICY_REPLACE", keyType: 1, signer: E, principal: P,
    body: { waveId: "0x" + "21".repeat(32), expectedVersion: 2, expectedConfigVersion: 0, readGroup: sample("GroupRef"), postGroup: sample("GroupRef"), adminGroup: sample("GroupRef"), submitGroup: sample("GroupRef"), voteGroup: sample("GroupRef"), metadataCid: "0x" },
  };
  assert.deepEqual(check(draftOf(replace), replace), [], "decisionId, newController and decision left out");
  assert.ok(check(lying(replace, (t) => { t.message.body.decision.maxWinners = 9; }), replace).length > 0, "a decision the page didn't ask for");
});

// ---------------------------------------------------------------- who signs and pays
const pay = (o = {}) => ({ opType: 0x0901, keyType: 1, signer: E, principal: null, nonceLane: 0, body: { assetId: Z, amount: "5000", recipientKind: 2, recipient: word(H), memo: Z }, ...o });
const SPONSOR = "0x" + "5b".repeat(32);

test("must fail on a319a78b4: a fee mode and sponsor the screen chose are held to, and none chosen means none", () => {
  const sp = pay({ feeMode: 1, sponsorRef: SPONSOR });
  assert.deepEqual(check(draftOf(sp, { honor: true }), sp), [], "a sponsor chosen, drafted as chosen");
  assert.deepEqual(check(draftOf(sp), sp), ["its fee isn't paid the way you chose"], "a node that drops it");
  assert.deepEqual(check(draftOf(sp, { honor: true, change: (t) => { t.message.header.sponsorRef = "0x" + "66".repeat(32); } }), sp), ["its fee isn't paid the way you chose"], "another sponsor");
  assert.deepEqual(check(lying(pay(), (t) => { t.message.header.feeMode = 1; t.message.header.sponsorRef = SPONSOR; }), pay()), ["its fee isn't paid by this wallet"], "a sponsor nobody chose");
  // a choice the chain doesn't take: a sponsor with fee mode 3, or none with 1
  for (const bad of [pay({ feeMode: 3, sponsorRef: SPONSOR }), pay({ feeMode: 1 }), pay({ feeMode: 4 })]) {
    assert.ok(check(draftOf(pay()), bad).includes("this page asked for a fee or a reading the chain doesn't take"), JSON.stringify([bad.feeMode, bad.sponsorRef]));
  }
});

test("must fail on a319a78b4: a tip and an Ethereum read only as the screen asked", () => {
  const tip = pay({ tipPerRu: "5" });
  assert.deepEqual(check(draftOf(tip), tip, { walletRules: null }), [], "a tip asked, from a wallet with no rules of its own");
  assert.deepEqual(check(lying(tip, (t) => { t.message.header.tipPerRU = "50"; }), tip, { walletRules: null }), ["its tip isn't the one you chose"]);
  assert.deepEqual(check(lying(pay(), (t) => { t.message.header.tipPerRU = "1"; }), pay()), ["it adds a tip"]);
  const eth = pay({ ethRefNumber: "21345678", ethRefHash: "0x" + "e7".repeat(32) });
  assert.deepEqual(check(draftOf(eth, { honor: true }), eth), [], "an Ethereum read asked, drafted as asked");
  assert.deepEqual(check(draftOf(eth), eth), ["it reads another Ethereum block than the one asked"]);
  assert.deepEqual(check(lying(pay(), (t) => { t.message.header.ethRefNumber = "1"; }), pay()), ["it depends on Ethereum"]);
});

test("must fail on a319a78b4: a draft is signed by a wallet, never a session key", () => {
  const s = pay({ keyType: 2 });
  assert.ok(check(draftOf(s), s).includes("it would be signed by another kind of signer"));
  // no keyType named is a wallet's, 1, as the node takes it
  const { keyType, ...none } = pay();
  assert.equal(keyType, 1);
  assert.deepEqual(check(draftOf(none), none), []);
});

// ---------------------------------------------------------------- lines
// IDENTITY_JOIN by its code: it was in a319a78b4's table, so its failure
// there is the line's
const join = (lane) => ({ opType: 0x010f, keyType: 1, signer: E, principal: P, nonceLane: lane, body: { wallet: H } });
const manage = (lane) => ({ opType: "DELEGATION_MANAGER_SET", keyType: 1, signer: E, principal: P, nonceLane: lane, body: { scope: 1, holder: P, collection: H, delegate: B, useCase: 1, allTokens: 1, tokenId: Z, expiry: "0" } });
const LINE = "it would wait in another line than this kind of change uses";

test("must fail on a319a78b4: every operation goes on the lines its kind uses", () => {
  for (const lane of [0, 1, 4, 5, 6, 7]) {
    assert.deepEqual(check(draftOf(join(lane)), join(lane)), [], `a join on line ${lane}`);
    assert.deepEqual(check(draftOf(manage(lane)), manage(lane)), [], `a manager's delegation on line ${lane}`);
  }
  for (const lane of [2, 3, 8, 15]) {
    assert.ok(check(draftOf(join(lane)), join(lane), { walletRules: null }).includes(LINE), `no join on line ${lane}`);
    assert.ok(check(draftOf(manage(lane)), manage(lane), { walletRules: null }).includes(LINE), `no manager's delegation on line ${lane}`);
  }
  // the Wallet tab's own lines stay as they were
  assert.deepEqual(check(draftOf(pay({ nonceLane: 3 })), pay({ nonceLane: 3 })), [], "a held payment on line 3");
  assert.ok(check(draftOf(pay({ nonceLane: 1 })), pay({ nonceLane: 1 })).includes(LINE), "no payment on line 1");
  // a removal may take a safety line; a skip any line
  const remove = { opType: "IDENTITY_REMOVE", keyType: 1, signer: E, principal: P, nonceLane: 9, body: { wallet: E } };
  assert.deepEqual(check(draftOf(remove), remove, { walletRules: null }), []);
  for (const lane of [0, 2, 3, 9, 15]) {
    const skip = { opType: "NONCE_SKIP", keyType: 1, signer: E, principal: P, nonceLane: lane, body: { keyId: word(E), lane: lane === 0 ? 1 : 0, newNext: "8" } };
    assert.deepEqual(check(draftOf(skip), skip, { walletRules: null }), [], `a skip on line ${lane}`);
  }
  assert.deepEqual(API.lanesOf("IDENTITY_JOIN"), API.EVERYDAY_LANES);
});

// A 6529 wallet's default rules (wallet-rules.js defaultPolicy): the phone
// W, the code B, the contact H. RECOVERY is B or H; STOP B, or W and H.
const RULES = R.defaultPolicy([W], B, H);
const P6 = { keyType: 6, keyAddress: W, rpId: "localhost" }, CODE = { keyType: 5, keyAddress: B }, CONTACT = { keyType: 1, keyAddress: H };
// Stopping a waiting change to the wallet's rules: one of the contact's
// four helper changes.
const stop = (signer, cosigners = [], lane = 8) => API.draftRequest({ op: 0x010b, wallet: W, signer, cosigners, lane, body: { kind: 1, proposalId: "0x" + "61".repeat(32) } });
const SAFETY_WORDS = "its signers can't use the line kept for recoveries and stops";

test("must fail on a319a78b4: on lines 8 to 15 a wallet with its own rules signs only with signers meeting POLICY, RECOVERY or STOP, or a lock", () => {
  // the phone alone meets none of them
  assert.ok(check(draftOf(stop(P6)), stop(P6), { walletRules: RULES }).includes(SAFETY_WORDS), "the phone alone on line 8");
  // the code alone meets RECOVERY; the phone and the contact meet STOP
  assert.deepEqual(check(draftOf(stop(CODE)), stop(CODE), { walletRules: RULES }), [], "the code alone");
  assert.deepEqual(check(draftOf(stop(P6, [CONTACT])), stop(P6, [CONTACT]), { walletRules: RULES }), [], "the phone and the contact");
  // the solo stop's own line, 2, needs nothing of it
  assert.deepEqual(check(draftOf(stop(P6, [], 2)), stop(P6, [], 2), { walletRules: RULES }), [], "the phone alone on line 2");
  // a lock goes on a safety line with the phone alone
  const lock = API.draftRequest({ op: 0x0140, wallet: W, signer: P6, lane: 8, body: { action: 1 } });
  assert.deepEqual(check(draftOf(lock), lock, { walletRules: RULES }), []);
  // a wallet with no rules of its own: nothing to read
  assert.deepEqual(check(draftOf(stop(P6)), stop(P6), { walletRules: null }), []);
  // rules that can't be read are refused
  assert.ok(check(draftOf(stop(CODE)), stop(CODE), { walletRules: { members: [] } }).includes("its wallet's rules couldn't be read"));
});

test("must fail on a319a78b4: a tip from a wallet with its own rules needs signers meeting MONEY", () => {
  const tipped = (cos) => API.draftRequest({ op: 0x0901, wallet: W, signer: P6, cosigners: cos, lane: 0, tipPerRu: "3", body: { assetId: Z, amount: "1000", recipientKind: 2, recipient: word(H), memo: null } });
  assert.deepEqual(check(draftOf(tipped([])), tipped([]), { walletRules: RULES }), ["its signers can't add a tip"]);
  assert.deepEqual(check(draftOf(tipped([CODE])), tipped([CODE]), { walletRules: RULES }), []);
});

// ---------------------------------------------------------------- the strict entries
// The node: POST /draft answers `answer(req)`; every POST is kept.
function node(answer) {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) { const a = answer(body); return a && a.status ? reply(a.status, { error: { message: a.message } }) : reply(200, { data: a }); }
    return reply(200, {});
  };
  return sent;
}
const strictCtx = (o = {}) => ctx({ mostFee: SHOWN, walletRules: null, ...o });
const rejected = async (p) => { try { await p; } catch (e) { return e; } assert.fail("not refused"); };

test("must fail on a319a78b4: the strict entries refuse in one sentence, the reason under Details, and the clocks in words of their own", async () => {
  exists("draftTx");
  assert.equal(API.MISMATCH_WORDS, "Your validator prepared something other than what you asked for. Nothing was signed.");
  node((req) => draftOf(pay({ ...req, body: { ...req.body, recipient: word(EVIL) } })));
  const e = await rejected(API.draftTx(pay(), strictCtx()));
  assert.equal(e.words, API.MISMATCH_WORDS);
  assert.equal(e.detail, "it pays someone else");
  assert.equal(e.mismatch, true);
  // the clocks fifteen minutes apart: the clock's words, whatever else
  node((req) => draftOf(req));
  const c = await rejected(API.draftTx(pay(), strictCtx({ clock: NOW + 15 * 60_000 })));
  assert.equal(c.clock, true);
  assert.equal(c.words, "This computer's clock is about 15 minutes off from your validator's. Set this computer's time, then try again.");
  assert.equal(c.detail, "your validator's clock is more than ten minutes from this computer's");
  // the node's own refusal of the request comes through as it was
  node(() => ({ status: 422, message: "0x2212 SIGNER_THRESHOLD" }));
  const n = await rejected(API.draftTx(pay(), strictCtx()));
  assert.equal(n.status, 422);
  assert.notEqual(n.words, API.MISMATCH_WORDS);
  // an honest draft: checked, frozen, the page's own
  node((req) => draftOf(req));
  const d = await API.draftTx(pay(), strictCtx());
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.typedData.message.body));
  assert.equal(API.idOf(d), d.txId);
});

test("must fail on a319a78b4: the strict entries need the fee the page showed, and the rules for a safety line", async () => {
  exists("checkedDraft");
  const req = stop(CODE);
  const d = draftOf(req);
  assert.throws(() => API.checkedDraft(d, req, ctx({ walletRules: null })), (e) => e.detail === "this page didn't show its fee limit");
  assert.throws(() => API.checkedDraft(d, req, ctx({ mostFee: SHOWN })), (e) => e.detail === "this page doesn't know whether its signers may use the line kept for recoveries and stops");
  assert.equal(API.idOf(API.checkedDraft(d, req, ctx({ mostFee: SHOWN, walletRules: RULES }))), d.txId);
  // a lock needs no rules read
  const lock = API.draftRequest({ op: 0x0140, wallet: W, signer: P6, lane: 9, body: { action: 1 } });
  assert.ok(API.checkedDraft(draftOf(lock), lock, ctx({ mostFee: SHOWN })));
  // the fee shown below the draft's limit
  assert.throws(() => API.checkedDraft(d, req, ctx({ mostFee: "1", walletRules: RULES })), (e) => e.detail === "its fee limit is higher than this page showed");
});

test("must fail on a319a78b4: several transactions from one signer and line are numbered one after another", async () => {
  exists("draftRun");
  // the node numbers every draft that names none from its head: 7
  const sent = node((req) => draftOf(req));
  const reqs = [0, 1, 2].map((i) => pay({ body: { ...pay().body, amount: String(1000 + i) } }));
  const ds = await API.draftRun(reqs, strictCtx());
  assert.deepEqual(ds.map((d) => d.typedData.message.header.nonce), ["7", "8", "9"]);
  assert.deepEqual(sent.map(([, b]) => b.nonce), [undefined, "8", "9"], "the first takes the node's, the rest ask for the next");
  // a first number from this browser's own count
  const from = await API.draftRun(reqs, strictCtx({ firstNonce: 12 }));
  assert.deepEqual(from.map((d) => d.typedData.message.header.nonce), ["12", "13", "14"]);
  // a node that ignores the number asked
  node((req) => draftOf({ ...req, nonce: undefined }));
  const e = await rejected(API.draftRun(reqs, strictCtx({ firstNonce: 12 })));
  assert.equal(e.detail, "its number isn't the one asked for");
  // the run itself: one line, no gap, no repeat
  const later = node((req) => draftOf(req));
  const a = await API.draftTx(pay({ nonce: "4" }), strictCtx()), b = await API.draftTx(pay({ nonce: "6" }), strictCtx()), b2 = await API.draftTx(pay({ nonce: "4" }), strictCtx());
  const elsewhere = await API.draftTx(pay({ nonce: "5", nonceLane: 3 }), strictCtx());
  assert.deepEqual(API.checkRun([a, b]), ["its changes aren't numbered one after another"]);
  assert.deepEqual(API.checkRun([a, b2]), ["its changes aren't numbered one after another"]);
  assert.deepEqual(API.checkRun([a, elsewhere]), ["its changes wouldn't wait in one line"]);
  assert.deepEqual(API.checkRun([{ ...a }]), ["a draft this page didn't check"]);
  // a number asked out of order is refused before it is drafted
  const before = later.length;
  const e2 = await rejected(API.draftRun([pay({ nonce: "9" })], strictCtx({ firstNonce: 3 })));
  assert.equal(e2.detail, "its changes aren't numbered one after another");
  assert.equal(later.length, before, "nothing drafted");
});

test("must fail on a319a78b4: a checked draft kept while it waits is checked whole again when it comes back", () => {
  exists("keepDraft");
  const req = pay();
  const d = API.checkedDraft(draftOf(req), req, strictCtx());
  const rec = JSON.parse(JSON.stringify(API.keepDraft(d)));
  // twenty minutes later, still inside its hour
  const later = strictCtx({ now: NOW + 20 * 60_000, clock: NOW + 20 * 60_000 });
  const back = API.restoreDraft(rec, later);
  assert.equal(API.idOf(back), d.txId);
  assert.deepEqual(back.typedData, d.typedData);
  // its body changed in storage, its txId recomputed to match
  const td = JSON.parse(JSON.stringify(rec.draft.typedData));
  td.message.body.recipient = word(EVIL);
  assert.throws(() => API.restoreDraft({ ...rec, draft: { ...rec.draft, typedData: td, txId: C.eip712Digest(td) } }, later), (e) => e.mismatch && e.detail === "it pays someone else");
  // past its window
  assert.throws(() => API.restoreDraft(rec, strictCtx({ now: NOW + 2 * 3_600_000, clock: NOW + 2 * 3_600_000 })), (e) => e.detail === "its time ran out");
  // this computer's clock far from the node's now
  assert.throws(() => API.restoreDraft(rec, strictCtx({ now: NOW + 60_000, clock: NOW + 40 * 60_000 })), (e) => e.clock === true);
  // an unchecked draft can't be kept
  assert.throws(() => API.keepDraft({ ...d }));
});

test("must fail on a319a78b4: Sign a request's reading is checked whole where the page asked nothing", () => {
  exists("checkDescribed");
  const req = pay({ signer: E, principal: P, nonceLane: 0, nonce: "11" });
  const d = draftOf(req, { realBytes: true });
  const read = { typedData: d.typedData, txId: d.txId, unsigned: d.unsigned };
  const ok = API.checkDescribed(read, strictCtx());
  assert.equal(API.idOf(ok), d.txId);
  const desc = (change, o = {}) => { const x = draftOf(req, { realBytes: true, change, ...o }); return { typedData: x.typedData, txId: x.txId, unsigned: x.unsigned }; };
  // a sponsor, a tip, an Ethereum read: nothing a reading may carry
  assert.throws(() => API.checkDescribed(desc((t) => { t.message.header.feeMode = 1; t.message.header.sponsorRef = SPONSOR; }), strictCtx()), (e) => e.detail === "its fee isn't paid by this wallet");
  assert.throws(() => API.checkDescribed(desc((t) => { t.message.header.tipPerRU = "2"; }), strictCtx()), (e) => e.detail === "it adds a tip");
  // a line a payment doesn't use
  assert.throws(() => API.checkDescribed(desc((t) => { t.message.header.nonceLane = 5; }), strictCtx()), (e) => e.problems.includes(LINE));
  // its bytes say another number than its typed data
  const bytes = draftOf({ ...req, nonce: "12" }, { realBytes: true }).unsigned;
  assert.throws(() => API.checkDescribed({ ...read, unsigned: bytes }, strictCtx()), (e) => e.detail === "its bytes aren't the change it describes");
  assert.throws(() => API.checkDescribed({ ...read, unsigned: "0x" + "ab".repeat(300) }, strictCtx()), (e) => e.detail === "its bytes aren't a 6529 transaction");
  // ended, or of a kind this app doesn't sign
  assert.throws(() => API.checkDescribed(read, strictCtx({ now: NOW + 2 * 3_600_000, clock: NOW + 2 * 3_600_000 })));
  assert.throws(() => API.checkDescribed({ ...read, typedData: { ...read.typedData, primaryType: "ProtocolUpgradeSchedule" } }, strictCtx()), (e) => e.detail === "this app doesn't sign that kind of change");
  // a txId that isn't the digest
  assert.throws(() => API.checkDescribed({ ...read, txId: "0x" + "77".repeat(32) }, strictCtx()), (e) => e.detail === "what you would approve isn't this change");
});

test("a rule change stops a held draft and the whole batch before the first wallet prompt", async () => {
  const calls = [];
  const signer = API.browserSigner({ request: async (x) => { calls.push(x); return "0x" + "51".repeat(65); } }, E);
  const S = { chain: { ...CHAIN, rule_version: 19 }, now: () => NOW / 1000 };
  const live = () => ({ ...API.draftCtx(S, { mostFee: SHOWN, walletRules: null }), clock: NOW });
  const req = pay();
  const issue = (version) => draftOf(req, { change: (t) => { t.message.header.ruleVersion = version; } });
  const first = API.checkedDraft(issue(19), req, live());
  const stored = JSON.stringify(API.keepDraft(first));
  const held = API.restoreDraft(JSON.parse(stored), live());
  const why = (e) => e.mismatch && e.detail === "it is for other rules than the chain's" &&
    e.words.includes("network rules") && e.words.includes("review a new draft");
  S.chain = { ...S.chain, rule_version: 20 };
  assert.throws(() => API.restoreDraft(JSON.parse(stored), live()), why);
  assert.throws(() => API.checkedDraft(issue(19), req, live()), why);
  const next = API.checkedDraft(issue(20), req, live());
  assert.notEqual(API.idOf(first), API.idOf(next));
  await assert.rejects(API.approveDrafts([next, first], [{ signer }, { signer }]), why);
  await assert.rejects(API.approveDrafts([held], [{ signer }]), why);
  assert.equal(calls.length, 0);
  assert.equal(JSON.stringify(API.keepDraft(first)), stored);
  S.chain = { ...S.chain, rule_version: "20" };
  await API.approveDrafts([next], [{ signer }]);
  assert.equal(calls.length, 1);
  assert.equal(JSON.parse(calls[0].params[1]).message.header.ruleVersion, 20);
});

test("a changed network or a lost chain reading stops signing without rewriting the draft", async () => {
  const S = { chain: { ...CHAIN, rule_version: 19 }, now: () => NOW / 1000 };
  const old = draftOf(pay(), { change: (t) => { t.message.header.ruleVersion = 19; } });
  const d = API.checkedDraft(old, pay(), { ...API.draftCtx(S, { mostFee: SHOWN, walletRules: null }), clock: NOW });
  const signer = API.browserSigner({ request: () => assert.fail("unexpected prompt") }, E);
  S.chain = { ...S.chain, network_id: word(EVIL) };
  await assert.rejects(API.approveDrafts([d], [{ signer }]), (e) => e.mismatch && e.detail === "it is for another network");
  S.chain = null;
  await assert.rejects(API.approveDrafts([d], [{ signer }]), (e) => e.mismatch);
  assert.equal(API.idOf(d), old.txId);
});

test("must fail on a319a78b4: MetaMask signs only a checked draft, over the page's own typed data", async () => {
  exists("browserSigner");
  const calls = [];
  const provider = { request: async (x) => { calls.push(x); return "0x" + "51".repeat(65); } };
  const req = pay();
  const d = API.checkedDraft(draftOf(req), req, strictCtx());
  const [sigs] = await API.approveDrafts([d], [{ signer: API.browserSigner(provider, E) }]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, "eth_signTypedData_v4");
  assert.equal(calls[0].params[0], E);
  assert.deepEqual(JSON.parse(calls[0].params[1]), JSON.parse(JSON.stringify(d.typedData)));
  assert.equal(C.eip712Digest(JSON.parse(calls[0].params[1])), d.txId);
  assert.deepEqual(sigs[0], { role: 0, keyType: 1, sig: "0x" + "51".repeat(65) });
  // the node's copy, never checked: nothing reaches MetaMask
  const raw = draftOf(req);
  await assert.rejects(API.approveDrafts([raw], [{ signer: API.browserSigner(provider, E) }]), /a draft this page didn't check/);
  await assert.rejects(API.browserSigner(provider, E).ethSign(raw), /a draft this page didn't check/);
  assert.equal(calls.length, 1);
});

// ---------------------------------------------------------------- after 9983fd9f9 (3 Dec)
// A fake MetaMask: every prompt is kept.
function metamask() {
  const calls = [];
  return { calls, request: async (x) => { calls.push(x); return "0x" + "51".repeat(64) + "1b"; } };
}

test("must fail on 9983fd9f9: no path registers typed data for signing without the whole check (3 Dec)", async () => {
  // a payment for another network, on line 15, with an Auto-approve key, a
  // fee limit of 10^30 and a window that has ended: each alone, and all at
  // once
  const req = pay({ principal: P });
  const bad = {
    "another network": (t) => { t.domain.salt = "0x" + "77".repeat(32); },
    "line 15": (t) => { t.message.header.nonceLane = 15; },
    "an Auto-approve key": (t) => { t.message.header.authRef = "0x" + "a5".repeat(32); },
    "a fee limit of 10^30": (t) => { t.message.header.maxFee = (10n ** 30n).toString(); },
    "an ended window": (t) => { t.message.header.notBefore = String(NOW - 2 * 3_600_000); t.message.header.expiresAt = String(NOW - 3_600_000); },
  };
  const each = Object.values(bad);
  bad["all of them"] = (t) => { for (const f of each) f(t); };
  const mm = metamask();
  for (const [what, change] of Object.entries(bad)) {
    const x = draftOf(req, { realBytes: true, change });
    // every way a page here turns typed data into a draft it signs
    const ways = [() => API.checkDescribed({ typedData: x.typedData, txId: x.txId, unsigned: x.unsigned }, strictCtx())];
    if (typeof API.checkedTyped === "function") ways.push(() => API.checkedTyped(x.typedData, x.txId, "BALANCE_TRANSFER"));
    for (const way of ways) {
      let d = null;
      try { d = way(); } catch (_) { d = null; }
      if (d) await API.approveDrafts([d], [{ signer: API.browserSigner(mm, E) }]);
    }
    assert.equal(mm.calls.length, 0, `${what}: MetaMask was asked to sign it`);
  }
  assert.equal(API.checkedTyped, undefined, "checkedTyped, which checked only types and the digest, is gone");
});

test("must fail on 9983fd9f9: MetaMask signs a draft a strict entry checked only as browserSigner's signer (3 Dec)", async () => {
  const req = pay();
  const d = API.checkedDraft(draftOf(req), req, strictCtx());
  // a screen's own keyType 1 signer, which signs typed data of its choosing
  const mm = metamask();
  const other = draftOf(pay({ body: { ...pay().body, recipient: word(EVIL) } }));
  const own = { keyType: 1, keyAddress: E, ethSign: async () => mm.request({ method: "eth_signTypedData_v4", params: [E, JSON.stringify(other.typedData)] }) };
  await assert.rejects(API.approveDrafts([d], [{ signer: own }]), (e) => e.words === "This app signs with a wallet app only through its own check, so nothing was signed.");
  // a copy of browserSigner's signer with its ethSign swapped, and the
  // signer itself, which can't be changed
  const real = API.browserSigner(mm, E);
  await assert.rejects(API.approveDrafts([d], [{ signer: { ...real, ethSign: own.ethSign } }]));
  assert.ok(Object.isFrozen(real));
  assert.throws(() => { real.ethSign = own.ethSign; });
  // and as a co-signer
  const code = API.codeSigner(Uint8Array.from({ length: 16 }, (_, i) => 5 * i));
  await assert.rejects(API.approveDrafts([d], [{ signer: code, cosigners: [own] }]));
  code.code.forget();
  assert.equal(mm.calls.length, 0, "nothing reached MetaMask");
  // browserSigner's signer signs it
  const [sigs] = await API.approveDrafts([d], [{ signer: real }]);
  assert.equal(mm.calls.length, 1);
  assert.equal(C.eip712Digest(JSON.parse(mm.calls[0].params[1])), d.txId);
  assert.equal(sigs[0].keyType, 1);
});

test("must fail on 9983fd9f9: browserSigner reads its provider when it signs, and takes the Wallet tab's words and signature form", async () => {
  const req = pay();
  const d = API.checkedDraft(draftOf(req), req, strictCtx());
  // a provider read at the prompt (window.ethereum), none yet when made
  let eth = null;
  const words = { missing: "No wallet here.", failed: "It didn't approve.", bad: "That approval can't be used." };
  const normalize = (s) => { const x = String(s).slice(2); return x.length === 130 ? "0x" + x.slice(0, 128) + (x.slice(128) === "00" ? "1b" : x.slice(128) === "01" ? "1c" : x.slice(128)) : null; };
  const s = API.browserSigner(() => eth, E, { normalize, words });
  await assert.rejects(s.ethSign(d), (e) => e.words === "No wallet here.");
  eth = { request: async () => "0x" + "51".repeat(64) + "00" };
  assert.equal(await s.ethSign(d), "0x" + "51".repeat(64) + "1b", "v of 00 is 1b");
  eth = { request: async () => { throw Object.assign(new Error("denied"), { code: 4001 }); } };
  await assert.rejects(s.ethSign(d), (e) => e.kind === "cancelled" && e.words === null);
  eth = { request: async () => { throw new Error("broken"); } };
  await assert.rejects(s.ethSign(d), (e) => e.kind === "failed" && e.words === "It didn't approve.");
  eth = { request: async () => "0x12" };
  await assert.rejects(s.ethSign(d), (e) => e.words === "That approval can't be used.");
  // without words, the provider's own error as it was
  const plainSigner = API.browserSigner({ request: async () => { throw Object.assign(new Error("denied"), { code: 4001 }); } }, E);
  await assert.rejects(plainSigner.ethSign(d), (e) => e.code === 4001);
});

test("must fail on 9983fd9f9: Sign a request's reading starts now, never months ahead (3 Dec)", () => {
  const later = (ms) => pay({ principal: P, nonce: "3", notBefore: NOW + ms, expiresAt: NOW + ms + 3_600_000 });
  const read = (req) => { const x = draftOf(req, { realBytes: true }); return { typedData: x.typedData, txId: x.txId, unsigned: x.unsigned }; };
  assert.throws(() => API.checkDescribed(read(later(300 * 86_400_000)), strictCtx()), (e) => e.detail === "its start time isn't now", "300 days ahead");
  assert.throws(() => API.checkDescribed(read(later(2 * 60_000)), strictCtx()), (e) => e.detail === "its start time isn't now", "two minutes ahead");
  assert.ok(API.checkDescribed(read(later(30_000)), strictCtx()), "thirty seconds ahead, as a draft of now");
  assert.ok(API.checkDescribed(read(later(-30 * 60_000)), strictCtx()), "begun half an hour ago");
});

test("must fail on 9983fd9f9: no value of the clock field skips the clock rule (3 Dec)", () => {
  const req = pay();
  const d = draftOf(req);
  const realNow = Date.now;
  // this computer's clock half an hour after the node's
  Date.now = () => NOW + 30 * 60_000;
  try {
    for (const clock of [undefined, null, "now", NaN]) {
      assert.throws(() => API.checkedDraft(d, req, { ...strictCtx(), clock }), (e) => e.clock === true, `clock: ${String(clock)}`);
    }
    // a kept draft whose record lost its clock: checked by this computer's
    Date.now = () => NOW;
    const rec = JSON.parse(JSON.stringify(API.keepDraft(API.checkedDraft(d, req, strictCtx()))));
    delete rec.checkedAt.clock;
    Date.now = () => NOW + 30 * 60_000;
    assert.throws(() => API.restoreDraft(rec, strictCtx({ clock: NOW + 30 * 60_000, now: NOW + 30 * 60_000 })), (e) => e.clock === true);
  } finally { Date.now = realNow; }
});

test("must fail on a319a78b4: Send's own-wallet route is checked by the same check", () => {
  exists("fromTransferDraft");
  // what POST /api/v1/transfers/draft answers: no unsigned bytes, its own work
  const nd = draftOf(pay({ maxWork: "185300" }));
  const route = { draft_id: "d-1", typed_data: nd.typedData, tx_id: nd.txId, fee: { estimate: "1", most: nd.typedData.message.header.maxFee } };
  const o = strictCtx({ sizeBytes: API.TRANSFER_BYTES_MOST, maxWork: CHAIN.fees.transfer_max_work });
  const d = API.checkedDraft(API.fromTransferDraft(route), pay(), o);
  assert.equal(d.draft_id, "d-1");
  assert.equal(API.idOf(d), nd.txId);
  // more work than a transfer takes
  const big = draftOf(pay({ maxWork: "185301" }));
  assert.throws(() => API.checkedDraft(API.fromTransferDraft({ ...route, typed_data: big.typedData, tx_id: big.txId }), pay(), o), (e) => e.detail === "its limits don't match your validator's own figures");
  // no size: nothing bounds the fee
  assert.throws(() => API.checkedDraft(API.fromTransferDraft(route), pay(), strictCtx()), (e) => e.detail === "its fee limit is far above the network's fees");
  // another recipient
  const evil = draftOf(pay({ maxWork: "185300", body: { ...pay().body, recipient: word(EVIL) } }));
  assert.throws(() => API.checkedDraft(API.fromTransferDraft({ ...route, typed_data: evil.typedData, tx_id: evil.txId }), pay(), o), (e) => e.detail === "it pays someone else");
});

test("must fail on a319a78b4: the check's context reads this computer's clock at the call, never from the page's state", () => {
  exists("draftCtx");
  const S = { chain: CHAIN, session: { network: "fakenet" }, now: () => NOW / 1000, clock: () => 0 };
  const realNow = Date.now;
  Date.now = () => NOW + 5;
  try {
    const o = API.draftCtx(S, { mostFee: "9", clock: 1, now: 2, chain: null });
    assert.equal(o.clock, NOW + 5);
    assert.equal(o.now, NOW);
    assert.equal(o.chain, CHAIN);
    assert.equal(o.mostFee, "9");
    assert.equal(o.mainnet, false);
  } finally { Date.now = realNow; }
});
