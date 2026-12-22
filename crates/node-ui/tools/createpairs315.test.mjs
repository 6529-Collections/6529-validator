// Rule version 15's forms that a pair picks, on the app's one whole draft
// check (wallet-api.js checkDraft and rebuildDraft, through chain.js
// txTypeOf): a PROPOSAL_CREATE at opVersion 2 and a PROPOSAL_APPROVE at
// opVersion 3 have their types only by a pair the page lists for that
// operation and opVersion (CREATE2, APPROVE3), with no variant
// case. Any other opVersion, pair or case is "this app doesn't sign that
// kind of change". A listed form's draft is held to the whole body asked
// for, as opVersion 1's is, and its digest names the form: the same fields
// at opVersion 1 and 2 are two different transactions. The page's types
// are the spec's, as the network's vectors give them
// (crates/chain-tx/vectors/spec/vectors-proposal-actions.json `types`),
// which chain-tx's own registry is held to as well
// (crates/chain-tx/tests/proposal_actions_vectors.rs,
// every_new_type_hashes_as_the_spec_has_it). Every wallet and figure is
// made up.
//
//   node --test crates/node-ui/tools/createpairs315.test.mjs
//
// CREATEPAIRS_ASSETS=<an assets folder> runs these against another
// release's pages.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { honestDraft, ctx, CHAIN, NOW, Z } from "./walletdraft.mjs";

const DIR = process.env.CREATEPAIRS_ASSETS ? pathToFileURL(process.env.CREATEPAIRS_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");

const VECTORS = JSON.parse(readFileSync(new URL("../../chain-tx/vectors/spec/vectors-proposal-actions.json", import.meta.url), "utf8"));
const specType = (name) => VECTORS.types.find((t) => t.type === name);

const W = "0x" + "a1".repeat(20);
const OUT = "0x" + "6c".repeat(20);
const ID1 = "0x" + "1d".repeat(32);
const SH = "0x" + "5e".repeat(32);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const NOT_SIGNED = "this app doesn't sign that kind of change";
const PAY = 0x0901;
const action = (o = {}) => ({ assetId: Z, amount: "25000000000000000000", recipientKind: 2, recipient: word(OUT), memo: Z, ...o });
const EXP = String(NOW + 7 * 86_400_000);
const body1 = () => ({ account: SH, expiresAt: EXP, opType: PAY, action: action() });
const body2 = (o = {}) => ({ account: SH, expiresAt: EXP, opType: PAY, opVersion: 1, action: action(), creatorIndices: [], ...o });
const req1 = (o = {}) => ({ opType: 0x0108, principal: ID1, signer: W, keyType: 1, nonceLane: 0, body: body1(), ...o });
const req2 = (o = {}) => ({ opType: 0x0108, opVersion: 2, principal: ID1, signer: W, keyType: 1, nonceLane: 0, body: body2(), ...o });
// the chain at rule version 15, its node's time and this computer's clock
const at15 = (o = {}) => ctx({ chain: { ...CHAIN, rule_version: 15 }, ...o });
const rv15 = (t) => { t.message.header.ruleVersion = 15; };

// The spec's types from an encodeType string, as EIP-712 lists them.
function typesOf(encodeType) {
  const out = {};
  for (const m of encodeType.matchAll(/(\w+)\(([^)]*)\)/g)) out[m[1]] = m[2] ? m[2].split(",").map((f) => { const [type, name] = f.split(" "); return { name, type }; }) : [];
  return out;
}
// EIP-712's encodeType of `primary` over `types` ({ name: [[field, type]] }).
function encodeType(primary, types) {
  const deps = new Set();
  const walk = (t) => { for (const [, ty] of types[t]) { const b = ty.replace(/\[\]$/, ""); if (types[b] && b !== primary && !deps.has(b)) { deps.add(b); walk(b); } } };
  walk(primary);
  const one = (t) => `${t}(${types[t].map(([n, ty]) => `${ty} ${n}`).join(",")})`;
  return one(primary) + [...deps].sort().map(one).join("");
}
const utf8 = (s) => [...new TextEncoder().encode(s)];

// The node's honest opVersion 1 draft of `req`, at rule version 15.
const draft1 = (req, change = () => {}) => honestDraft(req, { change: (t) => { rv15(t); change(t); } }, C.eip712Digest);
// The node's opVersion 2 draft of `req`, in the spec's own types (never
// the page's copy of them): the header an honest node writes, the body as
// the node writes it (integers of 32 bits or less as numbers, wider ones
// as decimal strings, bytes in lower case); `change` a lying node's edit,
// made before its txId is figured.
function draft2(req, change = () => {}) {
  const base = draft1(req1({ ...req, opVersion: undefined, body: body1() }));
  const b = req.body;
  const body = {
    account: b.account.toLowerCase(), expiresAt: String(b.expiresAt), opType: Number(b.opType), opVersion: Number(b.opVersion),
    action: { assetId: b.action.assetId.toLowerCase(), amount: String(b.action.amount), recipientKind: Number(b.action.recipientKind), recipient: b.action.recipient.toLowerCase(), memo: b.action.memo.toLowerCase() },
    creatorIndices: b.creatorIndices.map(Number),
  };
  const typedData = {
    domain: base.typedData.domain, primaryType: "ProposalCreate2Transfer",
    types: { EIP712Domain: base.typedData.types.EIP712Domain, ...typesOf(specType("ProposalCreate2Transfer").encodeType) },
    message: { header: { ...base.typedData.message.header }, body },
  };
  change(typedData);
  return { ...base, opVersion: 2, typedData, txId: C.eip712Digest(typedData) };
}

// ---------------------------------------------------------------- only the pairs listed
test("a PROPOSAL_CREATE at opVersion 2 of a payment has its types by the payment's pair, the form TX_TYPES_PAIRS names", () => {
  const x = C.TX_TYPES_PAIRS.PROPOSAL_CREATE;
  for (const op of [0x0108, "0x0108", "PROPOSAL_CREATE"]) assert.equal(C.txTypeOf(op, 2, undefined, body2()), x, String(op));
  assert.equal(C.txTypeOf(0x0108, 2, 1, body2()), x, "case 1 is no case");
  assert.equal(C.txTypeOf(0x0108, 2, null, body2()), x);
});

test("an opVersion the page doesn't list is refused: the whole check says this app doesn't sign it", () => {
  for (const v of [0, 3, 4, 99]) assert.equal(C.txTypeOf(0x0108, v, undefined, body2()), null, `opVersion ${v}`);
  for (const v of [3, 4, 99]) assert.deepEqual(API.checkDraft(draft2(req2()), req2({ opVersion: v }), at15()), [NOT_SIGNED], `opVersion ${v}`);
  // a request's opVersion 0 is read as 1 (wallet-api.js, `req.opVersion
  // || 1`): opVersion 1's type, which this draft isn't
  const p = API.checkDraft(draft2(req2()), req2({ opVersion: 0 }), at15());
  assert.ok(p.includes("it is another kind of change"), JSON.stringify(p));
});

test("a pair the page doesn't list for PROPOSAL_CREATE at opVersion 2 is refused", () => {
  // a rules change, a recovery, a stop and a payment at another version,
  // operations no proposal carries, and no pair at all
  const unlisted = [[0x0105, 2], [0x0106, 2], [0x010b, 2], [0x0105, 0], [PAY, 2], [PAY, 0], [0x010a, 1], [0x0108, 1], [0x0109, 1], [0x010c, 1]];
  for (const [opType, opVersion] of unlisted) {
    const b = body2({ opType, opVersion });
    assert.equal(C.txTypeOf(0x0108, 2, undefined, b), null, `pair ${opType}/${opVersion}`);
    assert.deepEqual(API.checkDraft(draft2(req2()), req2({ body: b }), at15()), [NOT_SIGNED], `pair ${opType}/${opVersion}`);
  }
  const { opVersion, ...noVersion } = body2();
  for (const b of [null, undefined, {}, noVersion]) assert.equal(C.txTypeOf(0x0108, 2, undefined, b), null);
  assert.deepEqual(API.checkDraft(draft2(req2()), req2({ body: noVersion }), at15()), [NOT_SIGNED]);
});

test("a listed pair with a variant case, or under another operation or opVersion, is refused", () => {
  for (const vc of [0, 2, 3]) {
    assert.equal(C.txTypeOf(0x0108, 2, vc, body2()), null, `case ${vc}`);
    assert.deepEqual(API.checkDraft(draft2(req2()), req2({ variantCase: vc }), at15()), [NOT_SIGNED], `case ${vc}`);
  }
  // the payment's pair under PROPOSAL_APPROVE at 2, under PROPOSAL_CREATE at 3
  assert.equal(C.txTypeOf(0x0109, 2, undefined, body2()), null);
  assert.equal(C.txTypeOf(0x0108, 3, undefined, body2()), null);
  assert.deepEqual(API.checkDraft(draft2(req2()), req2({ opType: 0x0109 }), at15()), [NOT_SIGNED]);
  assert.deepEqual(API.checkDraft(draft2(req2()), req2({ opVersion: 3 }), at15()), [NOT_SIGNED]);
  // APPROVE3's own pairs take no case either
  assert.equal(C.txTypeOf(0x0109, 3, 2, { opType: PAY, opVersion: 1 }), null);
  assert.equal(C.txTypeOf(0x0109, 3, undefined, { opType: PAY, opVersion: 1 }), C.APPROVE3.payment);
});

// ---------------------------------------------------------------- the whole body
// One body field changed, each in turn.
const changes = {
  amount: (t) => { t.message.body.action.amount = "26000000000000000000"; },
  recipient: (t) => { t.message.body.action.recipient = word("0x" + "ee".repeat(20)); },
  account: (t) => { t.message.body.account = "0x" + "77".repeat(32); },
  expiresAt: (t) => { t.message.body.expiresAt = String(NOW + 8 * 86_400_000); },
  "the pair's version": (t) => { t.message.body.opVersion = 2; },
  creatorIndices: (t) => { t.message.body.creatorIndices = [0]; },
};
test("an opVersion 2 draft is held to the whole body asked for: the honest one passes, one changed field is refused", () => {
  assert.deepEqual(API.checkDraft(draft2(req2()), req2(), at15()), [], "the honest draft");
  for (const [what, change] of Object.entries(changes)) {
    const p = API.checkDraft(draft2(req2(), change), req2(), at15());
    assert.ok(p.length > 0 && !p.includes(NOT_SIGNED), `${what}: ${JSON.stringify(p)}`);
  }
  // a number other than the one asked for
  assert.deepEqual(API.checkDraft(draft2(req2()), req2({ nonce: "5" }), at15()), ["its number isn't the one asked for"]);
  // opVersion 1's type under opVersion 2's request
  const one = draft1(req1());
  assert.ok(API.checkDraft({ ...one, opVersion: 2 }, req2(), at15()).length > 0);
});

// A node that hands back the honest draft's ID over a body with one field
// changed: the ID is the page's own digest, so only the body compares
// (checkDraft's field by field, then rebuildDraft's whole typed data) can
// refuse it.
test("an opVersion 2 draft that keeps the honest ID over one changed body field is refused", () => {
  const honest = draft2(req2());
  for (const [what, change] of Object.entries(changes)) {
    const typedData = JSON.parse(JSON.stringify(honest.typedData));
    change(typedData);
    const d = { ...honest, typedData };
    assert.equal(d.txId, honest.txId);
    assert.notEqual(C.eip712Digest(typedData), honest.txId, `${what}: the body changed`);
    const p = API.checkDraft(d, req2(), at15());
    assert.ok(p.length > 0 && !p.includes(NOT_SIGNED), `${what}: ${JSON.stringify(p)}`);
  }
});

test("opVersion 1 is as it was: its types, its honest draft passed, a changed field refused", () => {
  assert.equal(C.txTypeOf(0x0108, 1), C.TX_TYPES.PROPOSAL_CREATE);
  assert.equal(C.txTypeOf("PROPOSAL_CREATE"), C.TX_TYPES.PROPOSAL_CREATE);
  assert.equal(C.txTypeOf(0x0108, 1, undefined, body2()), C.TX_TYPES.PROPOSAL_CREATE, "a body's pair picks nothing at opVersion 1");
  assert.deepEqual(API.checkDraft(draft1(req1()), req1(), at15()), []);
  const p = API.checkDraft(draft1(req1(), (t) => { t.message.body.action.amount = "1"; }), req1(), at15());
  assert.ok(p.length > 0 && !p.includes(NOT_SIGNED), JSON.stringify(p));
});

// ---------------------------------------------------------------- the digest names the form
test("the same fields at opVersion 1 and 2 are two transactions: the page's own digests differ", () => {
  const one = API.rebuildDraft(draft1(req1()), req1(), at15());
  const two = API.rebuildDraft(draft2(req2()), req2(), at15());
  assert.deepEqual([one.problems, two.problems], [[], []]);
  assert.equal(one.txId, draft1(req1()).txId, "the node's opVersion 1 ID is the page's");
  assert.equal(two.txId, draft2(req2()).txId, "the node's opVersion 2 ID, in the spec's types, is the page's");
  assert.notEqual(one.txId, two.txId);
  assert.equal(one.typed.primaryType, "ProposalCreate");
  assert.equal(two.typed.primaryType, "ProposalCreate2Transfer");
  assert.deepEqual(one.typed.message.header, two.typed.message.header, "one header: only the form differs");
});

test("the page's types for the forms a pair picks are the spec's, encodeType and typeHash", () => {
  const forms = [C.TX_TYPES_PAIRS.PROPOSAL_CREATE, ...Object.values(C.APPROVE3)];
  for (const x of forms) {
    const types = { [x.primary]: [["header", "TxHeader"], ["body", `${x.primary}Body`]], [`${x.primary}Body`]: x.body, TxHeader: C.TX_HEADER, ...(x.structs || {}) };
    const spec = specType(x.primary);
    assert.ok(spec, `${x.primary} is in the spec's types`);
    const enc = encodeType(x.primary, types);
    assert.equal(enc, spec.encodeType, x.primary);
    assert.equal("0x" + C.keccak256(utf8(enc)), spec.typeHash, x.primary);
  }
});
