// 6529 AI's model list on the validator's page (assets/models.js): one
// input screen for each of MODEL_REGISTER and MODEL_WITHDRAW, one record for
// each, listed on Transactions and drawn on Chain's transaction page, and
// shown only while this node's rule set runs both. The listings are 6529
// AI's part A test values (crates/chain-tx/vectors/ai), on its
// devnet; every other figure is made up.
//
//   node --test crates/node-ui/tools/models31.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.:])/g, "$1");
installDom();
const M = await import("../assets/models.js");
const K = await import("../assets/aikeys.js");
const C = await import("../assets/chain.js");
const R = await import("../assets/records.js");
const T = await import("../assets/transactions.js");
const E = await import("../assets/explorer.js");
const I = await import("../assets/identity.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const VEC = JSON.parse(src("../../chain-tx/vectors/ai/chain-transactions-a-vectors.json"));
const ROUTES_RS = src("../src/routes.rs");
const ASSETS_RS = src("../src/assets.rs");
const vector = (name) => { const v = [...VEC.vectors, ...VEC.craftedVectors].find((x) => x.name === name); assert.ok(v, name); return v; };
const isModel = (v) => v.opType === "0x1001" || v.opType === "0x1002";

// ---------------------------------------------------------------- 6529 AI's test values
const NET = VEC.networkId;
const LISTER = VEC.accounts.secret3.address;
const OTHER = VEC.accounts.secret1.address;
const TEXT = vector("MODEL_REGISTER accepted: a text model llama.cpp runs, Apache-2.0");
const UP = vector("MODEL_REGISTER accepted: a closed model behind an upstream API");
const IMAGE = vector("MODEL_REGISTER accepted: an agent image for VM sessions");
const QUANT = vector("MODEL_REGISTER accepted: the same weights quantized, a 37-byte filesCid");
const TEXT_ID = TEXT.preState[0].key.modelId;
const QUANT_ID = QUANT.preState[0].key.modelId;
const Z = "0x" + "0".repeat(64);
const lc = (x) => String(x).toLowerCase();
const settle = async () => { for (let i = 0; i < 4; i++) { await new Promise((r) => setTimeout(r, 2)); for (let j = 0; j < 4; j++) await new Promise((r) => setImmediate(r)); } };
// A listing's form for a vector's body: what a person types and chooses.
const formOf = (b) => ({
  kind: b.kind, inputs: b.inputs, outputs: b.outputs, engines: b.engines, files: b.filesCid === "0x" ? "" : K.cidText(b.filesCid), profile: b.cidProfile || 2,
  root: b.filesRoot === Z ? "" : b.filesRoot, size: b.totalBytes ? String(b.totalBytes) : "", license: b.licenseId, licenseClass: b.licenseClass, conditions: b.conditions,
  manifest: K.cidText(b.manifestCid), base: b.baseModelId === Z ? "" : b.baseModelId, relation: b.relation,
});
// The body as the page sends it: integers above 32 bits as decimal strings.
const asSent = (b) => ({ ...b, totalBytes: String(b.totalBytes) });

// ---------------------------------------------------------------- the node
const NOW = TEXT.block.timeMs;
const CHAIN = (o = {}) => ({ state: "live", rule_version: 12, network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, ...o });
const OPS = (names = M.MODEL_OPS) => ({ ruleVersion: 12, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "PROVIDER_REGISTER", ...names].map((name) => ({ name })) });
const ENTRY = (b, o = {}) => ({ modelId: M.modelIdOf(b), number: 1, status: "listed", registrant: LISTER, ...asSent(b), license: "Apache-2.0", registeredAt: NOW, withdrawnAt: 0, ...o });
const SMALL = /^uint(8|16|32)$/;
const AUDIT_REF = [["intFilesRoot", "bytes32"], ["intSpecSha256", "bytes32"], ["intrefBuild", "bytes32"], ["commitScheme", "uint16"], ["proverConfigRoot", "bytes32"], ["maxContext", "uint32"], ["decodeModes", "uint8"], ["proofKinds", "uint16[]"]];
function draftOf(req, o = {}) {
  const spec = req.opType === "MODEL_REGISTER" ? M.SPECS.REGISTER : M.SPECS.WITHDRAW;
  const header = { ruleVersion: 12, principal: Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.maxFee || "8000000000000000", maxWork: "285400", tipPerRU: "0" };
  const body = Object.fromEntries(spec.fields.map(([n, t]) => [n, t.endsWith("[]") ? req.body[n].map(lc) : /^uint/.test(t) ? (SMALL.test(t) ? Number(req.body[n]) : String(req.body[n])) : lc(req.body[n])]));
  if (o.tamper) o.tamper(body);
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.fields.map(([name, type]) => ({ name, type })) };
  if (spec === M.SPECS.REGISTER && !o.noStruct) types.AuditRef = AUDIT_REF.map(([name, type]) => ({ name, type }));
  if (o.types) o.types(types);
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  return { txId: C.eip712Digest(typedData), typedData, unsigned: "0x01", fee: { maxWork: header.maxWork, worst: "4500000000000000", maxFee: header.maxFee, sizeBytes: 463 } };
}
let sent = [];
let reply = {};
const TXID = "0x" + "7e".repeat(32);
const notFound = () => [404, { error: { code: "not_found", message: "none" } }];
// A wallet without signing rules, as GET wallets/{address} answers for it
// (chain-api wallets.rs): 404, code no_rules.
const NO_RULES = (a) => ({
  [`/api/v1/chain/id/wallets/${lc(a)}?at=head`]: () => [404, { error: { code: "no_rules", message: `${lc(a)}: this wallet has no rules; its own key signs` } }],
});
// A wallet with signing rules, as GET wallets/{address} gives them (chain-api
// wallets.rs): its own key and a phone, both needed for money.
const RULES = (a) => ({
  [`/api/v1/chain/id/wallets/${lc(a)}?at=head`]: () => [200, { read: {}, data: { wallet: lc(a), policy: {
    members: [{ index: 0, kind: 1, kindName: "wallet", address: lc(a) }, { index: 1, kind: 1, kindName: "wallet", address: lc(OTHER) }],
    rules: { money: { all: [{ member: 0 }, { member: 1 }] }, everyday: { member: 1 } } } } }],
});
function serve(extra = {}) {
  sent = [];
  reply = {
    [`/api/v1/chain/account/${lc(LISTER)}`]: () => [200, { available: "5000000000000000000" }],
    [`/api/v1/chain/account/${lc(OTHER)}`]: () => [200, { available: "2000000000000000000" }],
    ...NO_RULES(LISTER),
    ...NO_RULES(OTHER),
    "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b) }],
    "/api/v1/chain/id/submit": () => [200, { read: {}, data: { txId: TXID, accepted: true } }],
    ...extra,
  };
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : notFound();
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
const entryPath = (id) => `/api/v1/chain/id/models/${lc(id)}?at=head`;
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p.endsWith("/submit")).map(([, b]) => b);
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => {
    w.calls.push([method, params]);
    if (method === "eth_requestAccounts") return [w.account];
    return "0x" + "11".repeat(32) + "22".repeat(32) + "1b";
  } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(path, o = {}) {
  return {
    mdPreMs: 0, path, session: { admin: true, mode: "node", network: "devnet" }, chain: "chain" in o ? o.chain : CHAIN(), now: () => NOW / 1000,
    md: { ops: "ops" in o ? o.ops : OPS(), tx: o.tx || {}, ex: o.ex || {} },
    mdf: { wallet: o.wallet === undefined ? wallet(o.account || LISTER) : o.wallet, account: o.account || LISTER, phase: "idle", msg: null, req: 0, form: o.form || {}, ask: {}, pre: null, draft: null },
  };
}
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(m) { A.flashed = m; } }; return A; };
const view = (S, A = actions()) => M.modelsPage(S, A);
const words = (S) => textOf(view(S).main);
const signButton = (S) => all(view(S).main, "button").find((b) => textOf(b) === "Sign with MetaMask");
const signOff = (S) => { const b = signButton(S); return !b || b.hasAttribute("disabled"); };
const ready = async (S) => { for (let i = 0; i < 5; i++) { view(S); await settle(); } return S; };
const checkRows = (S) => [...new Set(all(view(S).main, "table.idchecktab").flatMap((t) => all(t, "tr")).filter((r) => r.children[0] && r.children[0].tagName === "TD").map((r) => textOf(r)))];
const listState = (b, o = {}) => {
  const { form, ...rest } = o;
  serve({ [entryPath(M.modelIdOf(b))]: notFound, ...(o.serve || {}) });
  return state(M.MD.list, { ...rest, form: { ...formOf(b), ...(form || {}) } });
};

// ---------------------------------------------------------------- the chain's rules, in the page
test("an entry's ID: the listing's bytes and its ID, as the chain works them out, for every listing in 6529 AI's file", () => {
  let n = 0;
  for (const v of [...VEC.vectors, ...VEC.craftedVectors].filter((x) => x.opType === "0x1001" && x.expected.refusedAtStep === null)) {
    assert.equal(K.toHex(M.bodyCe(v.body)), v.tx.ceBody, v.name);
    assert.equal(M.modelIdOf(v.body), v.preState[0].key.modelId, v.name);
    n++;
  }
  assert.equal(n, 9 + 26, "nine in sequence, 26 crafted, two of them with an AuditRef");
  // any field moves the ID; a body that doesn't encode has none
  assert.notEqual(M.modelIdOf({ ...TEXT.body, totalBytes: TEXT.body.totalBytes + 1 }), TEXT_ID);
  assert.equal(M.modelIdOf({ ...TEXT.body, filesRoot: "0x12" }), null);
  assert.equal(M.modelIdOf({ ...TEXT.body, kind: 256 }), null);
});

test("the form makes the listings of 6529 AI's file, field for field", () => {
  for (const v of [TEXT, UP, IMAGE, QUANT]) {
    const L = M.listingOf(formOf(v.body));
    assert.equal(L.problem, null, v.name);
    assert.deepEqual(L.body, asSent(v.body), v.name);
    assert.equal(L.id, v.preState[0].key.modelId, v.name);
  }
  // the kind of license follows the license until chosen
  assert.equal(M.listingOf({ ...formOf(TEXT.body), license: 5, licenseClass: null }).body.licenseClass, 3);
  assert.equal(M.listingOf({ ...formOf(TEXT.body), license: 0, licenseClass: null, conditions: 3 }).body.licenseClass, 2);
});

test("what the chain's step 6 refuses is said in words, in its order", () => {
  const say = (f) => M.listingOf({ ...formOf(TEXT.body), ...f }).problem;
  assert.equal(say({ inputs: 0 }), "Choose at least one thing it reads.");
  assert.equal(say({ outputs: 0 }), "Choose at least one thing it makes.");
  assert.equal(say({ engines: 0 }), "Choose at least one engine, or another company's service.");
  assert.equal(say({ files: "" }), "Add the files' ID.");
  assert.equal(say({ files: "bafkqaaa" }), "That isn't a files ID the chain takes. Copy it again from your 6529 AI app.");
  assert.equal(say({ root: "" }), "Add the files' fingerprint.");
  assert.equal(say({ root: Z }), "A fingerprint of all zeros names no files.");
  assert.equal(say({ size: "2.5 GB" }), "Write the size as a whole number of bytes.");
  assert.equal(say({ size: "0" }), "The size is at least 1 byte.");
  assert.equal(say({ size: "18446744073709551616" }), "That size is too large for the chain to hold.");
  assert.equal(say({ conditions: 3 }), "A permissive license asks only for its notice. Choose another kind of license, or clear the rest.");
  assert.equal(say({ manifest: "" }), "Add the manifest's ID.");
  assert.equal(say({ manifest: K.cidText(TEXT.body.filesCid) }), "A manifest ID starts bafkrei. Copy it again from your 6529 AI app.");
  assert.equal(say({ base: "0x12" }), "A model ID is 0x and 64 characters, digits and a to f.");
  assert.equal(say({ base: TEXT_ID, relation: 0 }), "Choose how it comes from that model.");
  assert.equal(say({ base: "", relation: 1 }), "Add the ID of the model it comes from.");
  // each kept to the chain's own rule: the body the chain refuses can't be made
  const bodies = [{ inputs: 0 }, { engines: 0 }, { root: Z }, { size: "0" }, { conditions: 3 }].map((f) => M.listingOf({ ...formOf(TEXT.body), ...f }));
  for (const L of bodies) assert.equal(L.ok, false);
  // an agent image reads, makes and runs nothing; another company's service has no files
  const img = M.listingOf({ ...formOf(IMAGE.body), inputs: 1, outputs: 1, engines: 1 }).body;
  assert.deepEqual([img.inputs, img.outputs, img.engines], [0, 0, 0]);
  const up = M.listingOf({ ...formOf(UP.body), files: K.cidText(TEXT.body.filesCid), root: TEXT.body.filesRoot, size: "9" }).body;
  assert.deepEqual([up.filesCid, up.cidProfile, up.filesRoot, up.totalBytes, up.licenseClass], ["0x", 0, Z, "0", 4]);
});

// ---------------------------------------------------------------- the gate
test("shown only when the node's rule set runs both: GET ops, never a date or a version number", () => {
  assert.equal(M.modelsOpen(OPS()), true);
  assert.equal(M.modelsOpen(OPS(["MODEL_REGISTER"])), false);
  assert.equal(M.modelsOpen(null), false);
  const tx = (ops, chain = CHAIN()) => { const S = { path: "/transactions", session: { admin: true }, chain, md: { ops }, idv: { ops }, pv: { ops: null } }; return textOf(T.transactionsPage(S, actions()).main); };
  assert.doesNotMatch(tx(OPS([]), CHAIN({ rule_version: 99 })), /List a model|Withdraw a listing/);
  assert.doesNotMatch(tx(undefined), /List a model/, "not before GET ops answers");
  // the 6529 AI group (key "ai"): the providers' entries first, then the
  // list's two, in FAMILIES order; no group of their own
  const ENTRIES = /List a model Adds an AI model or an agent image to the chain's list\. Your wallet signs and pays the fee\. Withdraw a listing Takes a model you listed off the list for new payments\. The wallet that listed it signs\./;
  const both = tx(OPS(["PROVIDER_UPDATE", "SERVING_GRANT", ...M.MODEL_OPS]), CHAIN({ rule_version: 1 }));
  assert.match(both, new RegExp("6529 AI Become an AI provider .+ Post a signed key list One a provider's wallet signed and gave you\\. Your wallet pays the fee\\. " + ENTRIES.source));
  assert.doesNotMatch(both, /AI models/);
  // with no provider entry before them, the group is named 6529 AI
  assert.match(tx(OPS(), CHAIN({ rule_version: 1 })), new RegExp("6529 AI " + ENTRIES.source));
  const links = all(T.transactionsPage({ path: "/transactions", session: { admin: true }, chain: CHAIN(), md: { ops: OPS() }, idv: { ops: OPS() }, pv: { ops: null } }, actions()).main, "a").map((a) => a.getAttribute("href"));
  for (const p of Object.values(M.MD)) {
    assert.ok(links.includes(p), p);
    assert.ok(ROUTES_RS.includes(`"${p}",`), `${p} is served (routes.rs PAGES)`);
  }
  assert.match(ROUTES_RS, /strip_prefix\("\/models\/tx\/"\)/);
  assert.ok(ASSETS_RS.includes('"models.js"'));
  const say = (o) => words(state(M.MD.list, o));
  assert.match(say({ ops: OPS([]) }), /^The model list isn't open yet\. It opens with a chain update\./);
  assert.match(say({ ops: null }), /doesn't read the model list\. It comes with an update\./);
  assert.match(say({ ops: undefined }), /Reading the 6529 chain/);
  const failing = { path: M.MD.list, md: { ops: undefined, tx: {}, ex: {} } };
  let drawn = 0;
  M.modelReads(failing, (name, path, ms, apply, onErr) => { if (name === "md:ops") onErr({ status: 503 }); }, () => { drawn++; });
  assert.deepEqual([failing.md.opsFailed, drawn], [true, 1]);
  assert.match(say({ chain: null }), /doesn't run the 6529 chain/);
  assert.equal(M.screenOf(state(M.MD.list)), "open");
  const ro = state(M.MD.list);
  ro.session.admin = false;
  assert.match(words(ro), /can only show things/);
  assert.ok(signOff(ro));
});

// ---------------------------------------------------------------- MODEL_REGISTER
test("List a model: checks the listing as the chain does, shows the fee, who pays, and what the wallet shows", async () => {
  const S = await ready(listState(TEXT.body));
  const w = words(S);
  assert.match(w, /^List a model\. Adds an AI model or an agent image to the chain's list, by its files' IDs and fingerprints, so providers and apps can name it\. The list keeps every entry for good\./);
  assert.match(w, /It's new to the list\. It takes the next model number\./);
  assert.match(w, /This wallet lists an AI model that reads text and makes text, under Apache-2\.0\. Its files are 2\.5 GB\./);
  assert.match(w, /It's public for good: anyone can read it, and no one can delete it\./);
  assert.match(w, /Fee: up to 0\.0080 \$fake6529\. Paid by this wallet, 0x6813…ba69, which holds 5\.00\. There's no deposit\./);
  assert.equal(signOff(S), false);
  assert.deepEqual(checkRows(S), [
    "kind 1 an AI model", "inputs 1 reads text", "outputs 1 makes text", `filesCid ends ${TEXT.body.filesCid.slice(-4)} the files' ID`, `filesRoot ends ${TEXT.body.filesRoot.slice(-4)} the files' fingerprint`,
    "totalBytes 2497281344 2.5 GB", "licenseId 1 Apache-2.0", "licenseClass 1 permissive", "conditions 1 1 of the license's conditions", "engines 1 llama.cpp",
    `manifestCid ends ${TEXT.body.manifestCid.slice(-4)} the manifest's ID`, `manifestSha256 ends ${TEXT.body.manifestSha256.slice(-4)} the manifest's fingerprint`, "baseModelId all zeros: it comes from no model", "relation 0 none", "auditRef empty",
    "maxFee 8000000000000000 at most 0.008 $fake6529, written with 18 decimal places",
  ]);
  const A = actions();
  all(view(S, A).main, "button").find((b) => textOf(b) === "Sign with MetaMask").click();
  await settle();
  assert.equal(A.went, M.txPath(TXID), "on to the change's own page");
  const d = drafts().at(-1);
  assert.deepEqual(d, { opType: "MODEL_REGISTER", principal: null, signer: lc(LISTER), body: asSent(TEXT.body) });
  assert.ok(submits().length >= 1);
  assert.equal(S.mdf.phase, "idle");
});

test("List a model: what the chain refuses is said, and Sign stays off", async () => {
  // the same listing on the list (the chain's 0x1003)
  const listed = await ready(listState(TEXT.body, { serve: { [entryPath(TEXT_ID)]: () => [200, { read: {}, data: ENTRY(TEXT.body, { number: 4 }) }] } }));
  assert.match(words(listed), /This exact listing is on the list already, model number 4\. Change a field to list another\./);
  assert.ok(signOff(listed));
  // withdrawn: listed again, under its number, and this wallet its lister
  const back = await ready(listState(TEXT.body, { serve: { [entryPath(TEXT_ID)]: () => [200, { read: {}, data: ENTRY(TEXT.body, { status: "withdrawn", registrant: OTHER, number: 4 }) }] } }));
  assert.match(words(back), /This listing was withdrawn\. Listing it again makes this wallet its lister, under its number, 4\./);
  assert.equal(signOff(back), false);
  // the entry it comes from: none (0x1002), withdrawn (0x100F), listed
  const baseOf = (data) => ({ [entryPath(TEXT_ID)]: data ? () => [200, { read: {}, data }] : notFound });
  const none = await ready(listState(QUANT.body, { serve: baseOf(null) }));
  assert.match(words(none), /No model on the list has that ID\./);
  assert.ok(signOff(none));
  const gone = await ready(listState(QUANT.body, { serve: baseOf(ENTRY(TEXT.body, { status: "withdrawn" })) }));
  assert.match(words(gone), /That model was withdrawn\. An entry can come only from one that's listed\./);
  assert.ok(signOff(gone));
  const base = await ready(listState(QUANT.body, { serve: baseOf(ENTRY(TEXT.body)) }));
  assert.match(words(base), /Model number 1, an AI model that reads text and makes text, under Apache-2\.0\./);
  assert.equal(signOff(base), false);
  // a field the chain refuses
  for (const [f, re] of [[{ inputs: 0, touched: true }, /Choose at least one thing it reads\./], [{ conditions: 3 }, /A permissive license asks only for its notice\./], [{ manifest: K.cidText(TEXT.body.filesCid) }, /A manifest ID starts bafkrei\./]]) {
    const S = await ready(listState(TEXT.body, { form: f }));
    assert.match(words(S), re, re.source);
    assert.ok(signOff(S), re.source);
  }
  // a wallet that holds less than the fee
  const poor = await ready(listState(TEXT.body, { serve: { [`/api/v1/chain/account/${lc(LISTER)}`]: () => [200, { available: "1000000000000000" }] } }));
  assert.match(words(poor), /This wallet holds 0\.00 \$fake6529, less than the fee\. Send it a little \$fake6529 from another wallet\./);
  assert.ok(signOff(poor));
  // a wallet with signing rules: the page signs with the wallet's own key
  // alone, so it says so and never drafts
  // a node that doesn't serve the route: a 404 that isn't no_rules says
  // nothing about the wallet, so Sign stays off and the page asks again
  const unsaid = await ready(listState(TEXT.body, { serve: { [`/api/v1/chain/id/wallets/${lc(LISTER)}?at=head`]: notFound } }));
  assert.match(words(unsaid), /This validator didn't say whether this wallet has signing rules\. It asks again in a moment\./);
  assert.ok(signOff(unsaid));
  const ruled = await ready(listState(TEXT.body, { serve: RULES(LISTER) }));
  assert.match(words(ruled), /This wallet has signing rules, and this page can only sign with the wallet's own key\. It can't list a model from this wallet yet\. Connect a wallet without signing rules\./);
  assert.ok(signOff(ruled));
  assert.equal(drafts().length, 0);
});

test("a draft that isn't the listing asked for never reaches the wallet", async () => {
  const cases = [
    [{ tamper: (b) => { b.licenseId = 2; } }, /its licenseId isn't the one you chose/],
    [{ noStruct: true }, /its AuditRef type isn't the chain's/],
    [{ types: (t) => { t.AuditRef = t.AuditRef.slice(1); } }, /its AuditRef type isn't the chain's/],
    [{ types: (t) => { t.Extra = [{ name: "x", type: "uint8" }]; } }, /it defines other types: Extra/],
    [{ tamper: (b) => { b.auditRef = [{ intFilesRoot: Z }]; } }, /its auditRef isn't the one you chose/],
  ];
  for (const [o, re] of cases) {
    const S = await ready(listState(TEXT.body));
    reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b, o) }];
    signButton(S).click();
    await settle();
    assert.match(S.mdf.msg, /This validator prepared a different transaction from the one you asked for, so it never reached MetaMask: /, re.source);
    assert.match(S.mdf.msg, re, re.source);
    assert.ok(!S.mdf.wallet.calls.some(([m]) => m === "eth_signTypedData_v4"), re.source);
    assert.equal(submits().length, 0, re.source);
  }
  // identity.js's check keeps its rule for the operations that name no struct
  assert.deepEqual(I.checkIdentityDraft({ ...draftOf({ opType: "MODEL_WITHDRAW", signer: LISTER, body: { modelId: TEXT_ID } }).typedData }, { spec: { primary: "ModelWithdraw", body: M.SPECS.WITHDRAW.fields }, body: { modelId: TEXT_ID }, principal: null, signer: LISTER, networkId: NET, now: NOW }), []);
});

// ---------------------------------------------------------------- MODEL_WITHDRAW
const withdrawState = (id, data, o = {}) => { serve({ [entryPath(id)]: data ? () => [200, { read: {}, data }] : notFound }); return state(M.MD.withdraw, { form: { id }, ...o }); };

test("Withdraw a listing: the lister's listed entry, what it does, and what the wallet shows", async () => {
  const S = await ready(withdrawState(TEXT_ID, ENTRY(TEXT.body, { number: 3 })));
  const w = words(S);
  assert.match(w, /^Withdraw a listing\. Takes a model you listed off the list for new payments\. Payments already open go on, and the entry stays on the chain\./);
  assert.match(w, /Model number 3, an AI model that reads text and makes text, under Apache-2\.0\./);
  assert.match(w, /Model number 3 comes off the list\. New payments can't name it; payments already open go on\./);
  assert.match(w, /Anyone can list it again, and that wallet becomes its lister\./);
  assert.equal(signOff(S), false);
  assert.deepEqual(checkRows(S), [`modelId ends ${TEXT_ID.slice(-4)} model number 3`, "maxFee 8000000000000000 at most 0.008 $fake6529, written with 18 decimal places"]);
  const A = actions();
  all(view(S, A).main, "button").find((b) => textOf(b) === "Sign with MetaMask").click();
  await settle();
  assert.equal(A.went, M.txPath(TXID));
  assert.deepEqual(drafts().at(-1), { opType: "MODEL_WITHDRAW", principal: null, signer: lc(LISTER), body: { modelId: TEXT_ID } });
});

test("Withdraw a listing: what the chain refuses is said, and Sign stays off", async () => {
  const cases = [
    [() => withdrawState("0x1234", null), /A model ID is 0x and 64 characters/],
    [() => withdrawState(Z, null), /A model ID of all zeros names no model\./],
    [() => withdrawState(TEXT_ID, null), /No model on the list has that ID\./],
    [() => withdrawState(TEXT_ID, ENTRY(TEXT.body, { registrant: OTHER })), /Only the wallet that listed it last can withdraw it: 0x7e5f…5bdf\./],
    [() => withdrawState(TEXT_ID, ENTRY(TEXT.body, { status: "withdrawn" })), /It's withdrawn already\./],
  ];
  for (const [make, re] of cases) {
    const S = await ready(make());
    assert.match(words(S), re, re.source);
    assert.ok(signOff(S), re.source);
  }
  const other = await ready(withdrawState(TEXT_ID, ENTRY(TEXT.body, { registrant: OTHER })));
  assert.match(words(other), /Not its lister\. Switch in MetaMask to 0x7e5f…5bdf\./);
  // nothing typed: where to find the ID, nothing to sign
  const empty = await ready(withdrawState("", null));
  assert.match(words(empty), /Its ID, as Chain shows it on the listing's transaction\./);
  assert.ok(signOff(empty));
  assert.equal(drafts().length, 0);
  // the lister's wallet has signing rules
  const ruled = withdrawState(TEXT_ID, ENTRY(TEXT.body));
  Object.assign(reply, RULES(LISTER));
  await ready(ruled);
  assert.match(words(ruled), /This wallet has signing rules, and this page can only sign with the wallet's own key\. It can't withdraw a listing from this wallet yet\./);
  assert.ok(signOff(ruled));
  assert.equal(drafts().length, 0);
});

// ---------------------------------------------------------------- records
const txOf = (kind, op, o = {}) => ({ id: TXID, kind, from: o.from || LISTER, to: null, amount: null, asset: null, fee: "3500000000000000", max_fee: "8000000000000000", computation: 173750, nonce: 2, result: o.failed ? { ok: false, code: o.failed, detail: 0, words: "x" } : { ok: true, code: "0x0000", detail: 0, words: "It went through." }, state: o.failed ? "failed" : "final", block: { height: 2398, root: "0x" + "ab".repeat(32), time: NOW, position: 0, of: 1, final: true, safe: true }, final_time: NOW + 600000, final_eta: null, own: null, op, as_of: { height: 2400, time: NOW + 700000, final: true } });
// The op as the transaction route gives it (chain-api tx_ops): its type,
// snake_case fields, words beside numbers, integers above 32 bits as
// decimal strings, the entry's ID, and null for empty bytes and a zero
// word (an upstream entry's files' ID and fingerprint, no base model).
const WORDS_OF = {
  kind: { 1: "model", 2: "agent_image" },
  licenseClass: { 1: "permissive", 2: "conditional", 3: "non_commercial", 4: "closed" },
  relation: { 0: "none", 1: "quantized", 2: "converted", 3: "fine_tuned", 4: "distilled", 5: "adapter" },
};
const REGISTER_OP = (v) => {
  const b = v.body;
  return {
    type: "model_register", model: M.modelIdOf({ ...b, auditRef: b.auditRef || [] }), kind: WORDS_OF.kind[b.kind],
    inputs: b.inputs, outputs: b.outputs, files_cid: b.filesCid === "0x" ? null : b.filesCid, cid_profile: b.cidProfile,
    files_root: lc(b.filesRoot) === "0x" + "0".repeat(64) ? null : b.filesRoot,
    total_bytes: String(b.totalBytes), license_id: b.licenseId, license_class: WORDS_OF.licenseClass[b.licenseClass],
    conditions: b.conditions, engines: b.engines, manifest_cid: b.manifestCid, manifest_sha256: b.manifestSha256,
    base_model: lc(b.baseModelId) === "0x" + "0".repeat(64) ? null : b.baseModelId, relation: WORDS_OF.relation[b.relation], audit_refs: 0,
  };
};
const WITHDRAW_OP = { type: "model_withdraw", model: QUANT_ID };
const ctx = { unit: "$fake6529", mine: () => false, name: () => null };

test("one plain-word sentence for each type, never a code or a field's name", () => {
  const say = (t) => R.sentence(R.txRecord(t, ctx), ctx);
  assert.equal(say(txOf("0x1001", REGISTER_OP(TEXT))), "0x6813…ba69 listed a model.");
  assert.equal(say(txOf("0x1002", WITHDRAW_OP)), "0x6813…ba69 withdrew a model listing.");
  assert.equal(say(txOf("0x1002", WITHDRAW_OP, { failed: "0x1004" })), "0x6813…ba69 tried to withdraw a model listing.");
  const mine = { ...ctx, mine: (a) => lc(a) === lc(LISTER) };
  assert.equal(R.sentence(R.txRecord(txOf("0x1001", REGISTER_OP(TEXT)), mine), mine), "You listed a model.");
  for (const k of ["0x1001", "0x1002"]) assert.equal(R.txRecord(txOf(k, null), ctx).type, k);
});

test("the record: what it listed or withdrew, who signed and who paid", () => {
  const S = { chain: CHAIN(), session: { admin: true } };
  assert.equal(M.modelIdOfTx(txOf("0x1001", REGISTER_OP(QUANT))), QUANT_ID);
  assert.equal(M.modelIdOfTx(txOf("0x1002", WITHDRAW_OP)), QUANT_ID);
  assert.equal(M.modelIdOfTx(txOf("0x1004", REGISTER_OP(QUANT))), null);
  // fields of another type than the kind's are never read as the listing's
  assert.equal(M.modelIdOfTx(txOf("0x1002", REGISTER_OP(QUANT))), null);
  assert.equal(M.modelIdOfTx(txOf("0x1001", WITHDRAW_OP)), null);
  assert.equal(M.modelRecord(S, actions(), txOf("0x1001", { ...REGISTER_OP(QUANT), type: "provider_register" }), null), null);
  const reg = textOf(M.modelRecord(S, actions(), txOf("0x1001", REGISTER_OP(QUANT)), ENTRY(QUANT.body, { number: 4 })));
  const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const want = `What it listed Model Number 4 Model ID ${QUANT_ID.slice(0, 8)}…${QUANT_ID.slice(-6)} What it is An AI model that reads text and makes text What runs it llama.cpp License Apache-2.0, permissive It asks providers Every copy carries the license or a notice Files FILES, 2.5 GB Manifest MANIFEST Comes from A quantized copy of 0xf35886…a36ed3 Listed by 0x6813…ba69 Paid by 0x6813…ba69, the signing wallet`;
  assert.match(reg, new RegExp(`^${esc(want).replace("FILES", "b[a-z2-7]{9}…[a-z2-7]{6}").replace("MANIFEST", "b[a-z2-7]{9}…[a-z2-7]{6}")}$`));
  const up = textOf(M.modelRecord(S, actions(), txOf("0x1001", REGISTER_OP(UP)), null));
  assert.match(up, /What runs it Another company's service License Another license, closed It asks providers Every copy carries the license or a notice Use limits pass on to its users Files None here: another company serves it/);
  assert.match(textOf(M.modelRecord(S, actions(), txOf("0x1001", REGISTER_OP(IMAGE)), null)), /What it is An agent image License Apache-2\.0, permissive/);
  const wd = textOf(M.modelRecord(S, actions(), txOf("0x1002", WITHDRAW_OP), ENTRY(QUANT.body, { number: 4, status: "withdrawn" })));
  assert.match(wd, /^What it withdrew Model Number 4, an AI model that reads text and makes text, under Apache-2\.0 Model ID .* Withdrawn by 0x6813…ba69 Now Off the list for new payments Paid by 0x6813…ba69, the signing wallet$/);
  const failed = textOf(M.modelRecord(S, actions(), txOf("0x1002", WITHDRAW_OP, { from: OTHER, failed: "0x1004" }), null));
  assert.match(failed, /^What it asked to withdraw/);
  assert.match(failed, /Why it failed Only the wallet that listed it last can withdraw it\. Only the fee was paid\./);
  // a listing refused for the model it comes from (field 14) names that
  // model, never the listing itself
  const base = [["0x1002", /The model it comes from isn't on the list\./], ["0x100f", /The model it comes from was withdrawn\./]].map(([code, why]) => {
    const t = textOf(M.modelRecord(S, actions(), txOf("0x1001", REGISTER_OP(QUANT), { failed: code }), null));
    assert.match(t, /^What it asked to list Model Not listed/);
    assert.match(t, new RegExp(`Why it failed ${why.source} Only the fee was paid\\.`));
    assert.doesNotMatch(t, /No model on the list has that ID|That model was withdrawn/);
    return t;
  });
  for (const t of [reg, up, wd, failed, ...base]) assert.doesNotMatch(t, /0x10\d\d|0x30\d\d|licenseId|filesCid|manifestCid|opType|\bCID\b|\bCE\b/);
  assert.equal(M.modelRecord(S, actions(), txOf("0x0901", null), null), null);
});

test("Chain's transaction page draws the record, and a change's own page links to it", async () => {
  const S = { path: `/chain/tx/${TXID}`, session: { admin: true, mode: "node" }, chain: CHAIN(), ex: { block: {}, tx: { [TXID]: txOf("0x1001", REGISTER_OP(TEXT)) }, account: {}, transfers: {}, seen: {}, find: {}, names: {}, pool: {}, prov: {}, model: { [TEXT_ID]: ENTRY(TEXT.body, { number: 1 }) } } };
  const page = textOf(E.explorerPage(S, actions()).main);
  assert.match(page, /0x6813…ba69 listed a model\./);
  assert.match(page, /What it listed Model Number 1/);
  // the explorer asks for the entry the transaction names
  const asked = [];
  E.explorerReads({ ...S, ex: { ...S.ex, model: {} } }, (name, path) => asked.push(path));
  assert.ok(asked.includes(entryPath(TEXT_ID)), asked.join(" "));
  // the change's own page: where it is, then the record once a block holds it
  // in a block with no result recorded: only where it is
  const C2 = state(`/models/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "in_block", height: 2398 } } });
  assert.match(words(C2), /on its way\. It's in a block\./, "the going words, not the done ones");
  assert.match(words(C2), /It's in a block\. Final in a few minutes\. You can close this page\./);
  assert.ok(all(view(C2).main, "a").some((a) => a.getAttribute("href") === `/chain/tx/${TXID}`));
  serve({ [entryPath(TEXT_ID)]: () => [200, { read: {}, data: ENTRY(TEXT.body, { number: 1 }) }] });
  const fin = state(`/models/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "final", height: 2398 } }, ex: { [TXID]: txOf("0x1001", REGISTER_OP(TEXT)) } });
  fin.mdSent = { [TXID]: { op: "REGISTER" } };
  await ready(fin);
  assert.match(words(fin), /^Your model is listed\. Providers and apps can name it now\. Only this wallet can withdraw it\./);
  assert.match(words(fin), /What it listed Model Number 1/);
  const bad = state(`/models/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "failed", height: 2398, result: { code: "0x1004", name: "NOT_AUTHORIZED_FOR_OBJECT", feePaid: "3500000000000000" } } } });
  bad.mdSent = { [TXID]: { op: "WITHDRAW" } };
  assert.match(words(bad), /^The listing wasn't withdrawn\. Only the wallet that listed it last can withdraw it\. Only the fee was paid: 0\.0035 \$fake6529, from the signing wallet, in block 2,398\./);
  const badList = state(`/models/tx/${TXID}`, { tx: { [TXID]: { txId: TXID, status: "failed", height: 2398, result: { code: "0x100F", name: "TARGET_INACTIVE", feePaid: "3500000000000000" } } } });
  badList.mdSent = { [TXID]: { op: "REGISTER" } };
  assert.match(words(badList), /^The model wasn't listed\. The model it comes from was withdrawn\. Only the fee was paid/);
});

test("the screens' words: no codes, field names or spec words outside the wallet's own table", async () => {
  const screens = [await ready(listState(TEXT.body)), await ready(listState(UP.body)), await ready(withdrawState(TEXT_ID, ENTRY(TEXT.body)))];
  for (const S of screens) {
    const main = view(S).main;
    let w = textOf(main);
    for (const t of all(main, "table.idchecktab")) w = w.split(textOf(t)).join("");
    assert.ok(w.length > 150, S.path);
    assert.doesNotMatch(w, /opType|principal|\bCID\b|\bCE\b|\bms\b|profile|0x10\d\d|0x30\d\d|MODEL_|registrant|AuditRef|licenseId|filesCid|manifestCid/i, S.path);
  }
});

// ---------------------------------------------------------------- done once in a block (txstate.js)
test("a listing's own page: done once in a block with its result, the note until final; seen there and then waiting again, then looked for first", () => {
  const id = "0x" + "7a".repeat(32), until = NOW + 3600000;
  const S = state(`/models/tx/${id}`, { tx: { [id]: { txId: id, status: "in_block", height: 2398, block: "0x" + "3b".repeat(32), result: { code: "0x0000", name: "OK", detail: 0, feePaid: "3500000000000000", ruUsed: 1000 } } } });
  S.mdSent = { [id]: { op: "REGISTER", until } };
  assert.match(words(S), /^Your model is listed\. Final in a few minutes\. Providers and apps can name it now\. Only this wallet can withdraw it\./);
  // its block wasn't kept: in the pool again, then a 404 before its expiry
  S.md.tx[id] = { txId: id, status: "pending" };
  assert.match(words(S), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block until [^.]+\./);
  S.md.tx[id] = null;
  assert.match(words(S), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block until /);
  // past its expiry: look for it first, never "didn't go through"
  S.now = () => until / 1000;
  const past = words(S);
  assert.match(past, /^It hasn't shown up yet\. The block it was in wasn't kept\. Check whether it appears here before you send it again\./);
  assert.doesNotMatch(past, /Didn't go through/);
  // final: done, no note
  const F = state(`/models/tx/${id}`, { tx: { [id]: { txId: id, status: "final", height: 2398, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "3500000000000000", ruUsed: 1000 } } } });
  F.mdSent = { [id]: { op: "WITHDRAW" } };
  assert.match(words(F), /^Your listing is withdrawn\. New payments can't name it\. Anyone can list it again\./);
  assert.doesNotMatch(words(F), /Final in a few minutes/);
});
