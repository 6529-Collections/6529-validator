// Rule version 15's proposals of a shared wallet's rules (P61 N3.9, as
// amended), the steps a 6529 wallet this computer keeps takes: proposing a
// stop of the shared wallet's waiting change or recovery, and a recovery,
// by PROPOSAL_CREATE at opVersion 2 (ProposalCreate2PolicyCancel,
// ProposalCreate2RecoveryStart); sending a rule change whose rule is met,
// by PROPOSAL_EXECUTE at opVersion 3 (ProposalExecute3); closing its own
// proposal while no other member has approved it, by PROPOSAL_APPROVE at
// opVersion 3 with act CLOSE. Each at principal zero, with the wallet's
// own keys under its own rules, the fee shown before anything is signed,
// the draft checked whole and read by the node before any key signs; and
// the same four steps for a wallet app's wallet with no rules of its own,
// through the browser's signing path, at principal zero or its identity's,
// stopped before it signs when the node reads rules of its own or more
// signatures than its own. The
// fake node's types are chain-tx's own (proposal_actions.rs `structs`,
// `names`, `body_struct`; schema.rs). Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/proposalactions318.test.mjs
//
// PROPOSALACTIONS_ASSETS=<an assets folder> runs these against another
// release's pages: on 0.31.7's, which propose, send and close none of
// these, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";
import { chainTypes, CHAIN as CHAIN9, NET } from "./walletdraft.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.?])/g, "$1");
const { store, tab } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
const NOW = 1797000000000;
Date.now = () => NOW;

const DIR = process.env.PROPOSALACTIONS_ASSETS ? pathToFileURL(process.env.PROPOSALACTIONS_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const WR = await import(DIR + "wallet-rules.js");
const WL = await import(DIR + "wallet.js");
// none on pages before these steps: those tests fail, the rest still load
const PA = await import(DIR + "proposalactions.js").catch(() => ({}));
const RP = await import(DIR + "ruleproposal.js").catch(() => ({}));
const P256 = await import(DIR + "p256.js");
const K = await import(DIR + "passkey.js");
// the fixtures' hashes and IDs: this tree's, whichever pages are under test
const FIX = await import(new URL("../assets/chain.js", import.meta.url).href);

const Z = "0x" + "0".repeat(64);
const KEY = "6529.wallets.v1";
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 7 * i + 1);
const CODE = API.codeSigner(RAW).keyAddress.toLowerCase();
const OTHER_RAW = Uint8Array.from({ length: 16 }, (_, i) => 3 * i + 2);
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0xc1c1000000000000000000000000000000000c1c";
const X1 = "0x" + "a1".repeat(20), X2 = "0x" + "a2".repeat(20);
const SH = "0x" + "5e".repeat(32);
const PID = "0x" + "9a".repeat(32);
const STOP_ID = "0x" + "7b".repeat(32);
const CUR = "0x" + "80".repeat(32);
const API_ID = "/api/v1/chain/id";
const DAY = 86400000;
const CHAIN = { ...CHAIN9, rule_version: 15, state: "live", currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true } };
const settle = async () => { for (let j = 0; j < 4; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); } };
const lcx = (x) => String(x).toLowerCase();
const word = (a) => "0x" + "0".repeat(24) + String(a).slice(2).toLowerCase();

// ---------------------------------------------------------------- chain-tx's names and types
const SRC = readFileSync(new URL("../../chain-tx/src/proposal_actions.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const OPS_RS = readFileSync(new URL("../../chain-tx/src/ops.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const codeOf = (name) => { const m = new RegExp(`pub const ${name}: u16 = (0x[0-9A-Fa-f]{4});`).exec(OPS_RS); assert.ok(m, name); return parseInt(m[1], 16); };
const OP = { CREATE: codeOf("PROPOSAL_CREATE"), APPROVE: codeOf("PROPOSAL_APPROVE"), EXECUTE: codeOf("PROPOSAL_EXECUTE"), POLICY_SET: codeOf("POLICY_SET"), RECOVERY: codeOf("RECOVERY_START"), CANCEL: codeOf("POLICY_CANCEL") };
const constOf = (re) => { const m = re.exec(SRC); assert.ok(m, String(re)); return Number(m[1]); };
const VERSION = { CREATE: constOf(/pub const CREATE_VERSION: u16 = (\d+);/), APPROVE: constOf(/pub const APPROVE_VERSION: u16 = (\d+);/), EXECUTE: constOf(/pub const EXECUTE_VERSION: u16 = (\d+);/) };
const ACT_CLOSE = constOf(/pub const ACT_CLOSE: u8 = (\d+);/);
// a field's type as proposal_actions.rs writes it: "ACTION" for the
// pair's action struct
function tyOf(t) {
  if (t === "st(action)") return "ACTION";
  let m = /^Ty::(BytesN|Uint)\((\d+)\)$/.exec(t);
  if (m) return m[1] === "BytesN" ? `bytes${m[2]}` : `uint${m[2]}`;
  m = /^Ty::Set\(Box::new\(Ty::Uint\((\d+)\)\), \d+\)$/.exec(t);
  if (m) return `uint${m[1]}[]`;
  throw new Error(`a type proposal_actions.rs writes as ${t}`);
}
const FIELD = /\("(\w+)", ((?:Ty::Set\(Box::new\(Ty::\w+\(\d+\)\), \d+\))|(?:Ty::\w+\(\d+\))|(?:st\(\w+\)))\)/g;
function rustFields(re) {
  const m = re.exec(SRC);
  assert.ok(m, `structs() writes ${re}`);
  return [...m[1].matchAll(FIELD)].map((f) => [f[1], tyOf(f[2])]);
}
const CREATE_BODY = rustFields(/create_body,\s*vec!\[([\s\S]*?)\],\s*\)\);/);
const APPROVE_BODY = rustFields(/approve_body,\s*vec!\[([\s\S]*?)\],\s*\)\);/);
const EXECUTE_BODY = rustFields(/"ProposalExecute3Body",\s*vec!\[([\s\S]*?)\],?\s*\)\);/);
// each pair's names (`names`) and action struct (`body_struct`)
const PAIR_NAMES = { [OP.CANCEL]: "PAIR_POLICY_CANCEL", [OP.RECOVERY]: "PAIR_RECOVERY_START", [OP.POLICY_SET]: "PAIR_POLICY_SET" };
function namesOf(op) {
  const p = PAIR_NAMES[op];
  const m = new RegExp(`${p} => \\(\\s*"(\\w+)",\\s*"(\\w+)",\\s*"(\\w+)",\\s*"(\\w+)",`).exec(SRC);
  const b = new RegExp(`${p} => "(\\w+)"`).exec(SRC);
  assert.ok(m && b, p);
  return { create: m[1], createBody: m[2], approve: m[3], approveBody: m[4], action: b[1] };
}
const { structs: CHAIN_STRUCTS } = chainTypes();
const fieldsOf = (list) => list.map(([name, type]) => ({ name, type }));
// The types a draft carries: the domain, the primary and every struct it
// reaches, from chain-tx's tables.
function typesFor(primary, bodyName, body) {
  const all = { ...CHAIN_STRUCTS, [primary]: [["header", "TxHeader"], ["body", bodyName]], [bodyName]: body };
  const out = { EIP712Domain: fieldsOf(CHAIN_STRUCTS.EIP712Domain) };
  const todo = [primary];
  while (todo.length) {
    const n = todo.pop();
    if (out[n]) continue;
    out[n] = fieldsOf(all[n]);
    for (const [, t] of all[n]) { const b = t.replace(/\[\]$/, ""); if (all[b]) todo.push(b); }
  }
  return out;
}
// A draft request's operation, by its code or its name (the browser path's
// requests name it, as chain-api draft takes either).
const NAME_OF = { [OP.CREATE]: "PROPOSAL_CREATE", [OP.APPROVE]: "PROPOSAL_APPROVE", [OP.EXECUTE]: "PROPOSAL_EXECUTE" };
const opNo = (x) => (typeof x === "string" && /^[A-Z_]+$/.test(x) ? Number(Object.keys(NAME_OF).find((k) => NAME_OF[k] === x)) : Number(x));
// The draft's type by its operation, version and pair.
function draftType(b) {
  const op = opNo(b.opType), v = Number(b.opVersion);
  if (op === OP.EXECUTE && v === VERSION.EXECUTE) return { primary: "ProposalExecute3", bodyName: "ProposalExecute3Body", body: EXECUTE_BODY };
  const n = PAIR_NAMES[Number(b.body.opType)] ? namesOf(Number(b.body.opType)) : null;
  if (!n) return null;
  if (op === OP.CREATE && v === VERSION.CREATE) return { primary: n.create, bodyName: n.createBody, body: CREATE_BODY.map(([f, t]) => [f, t === "ACTION" ? n.action : t]) };
  if (op === OP.APPROVE && v === VERSION.APPROVE) return { primary: n.approve, bodyName: n.approveBody, body: APPROVE_BODY.map(([f, t]) => [f, t === "ACTION" ? n.action : t]) };
  return null;
}
function nodeValue(type, v, structs) {
  if (type.endsWith("[]")) return (v || []).map((x) => nodeValue(type.slice(0, -2), x, structs));
  if (structs[type]) return Object.fromEntries(structs[type].map(([n, t]) => [n, nodeValue(t, v[n], structs)]));
  const u = /^uint(\d+)$/.exec(type);
  if (u) { const n = BigInt(v === null || v === undefined ? 0 : String(v)); return Number(u[1]) <= 32 ? Number(n) : n.toString(); }
  return String(v).toLowerCase();
}

// ---------------------------------------------------------------- the node
// GET ops under rule version 15: PROPOSAL_CREATE and PROPOSAL_APPROVE by
// pair (chain-api ops_json's variant forms), PROPOSAL_EXECUTE at 1 and 3.
const pairs = [[0x0901, 1], [OP.POLICY_SET, 1], [OP.RECOVERY, 1], [OP.CANCEL, 1]].map(([opType, opVersion]) => ({ opType, opVersion }));
const OPS = {
  ruleVersion: 15, currencyAsset: CUR, maxProposalMs: String(30 * DAY), maxApprovalsPerTx: 43, policyDelayMs: String(2 * DAY), recoveryDelayMs: String(30 * DAY),
  ops: ["BALANCE_TRANSFER", "POLICY_SET", "RECOVERY_START", "POLICY_CANCEL", "SHARED_CREATE", "PROPOSAL_EXECUTE"].map((name) => ({ name, opVersion: 1 }))
    .concat([{ name: "PROPOSAL_CREATE", opType: OP.CREATE, opVersion: 2, variant: { caseType: "pair", cases: pairs } }, { name: "PROPOSAL_APPROVE", opType: OP.APPROVE, opVersion: 3, variant: { caseType: "pair", cases: pairs } }, { name: "PROPOSAL_EXECUTE", opType: OP.EXECUTE, opVersion: 3 }]),
};
let sent = [];
let reply = {};
let described = [];
let drafted = [];
// `o.lie(typedData)` edits the node's draft (`o.lieFrom`: from that draft
// on); `o.fee(n)`: the n-th draft's fee as a fraction [a, b] of the usual;
// `o.reading(data)`: the node's reading of a draft (POST /describe);
// `o.refuse`: the submit's refusal; `o.rows`: the shared wallet's
// proposals; `o.props`: other proposals' reads by ID; `o.draftFail`: no
// draft at all; `o.ident`: the identity this computer's wallet is in
// (GET identities/by-wallet), none by default, "fail" when the node can't
// say, "hang" while it is asked.
function serve(me, policy, o = {}) {
  sent = [];
  reply = {};
  drafted = [];
  described = [];
  // a wallet app's wallet: no rules of its own (policy null)
  reply[`${API_ID}/wallets/${lcx(me)}?at=head`] = () => (policy ? [200, { read: {}, data: { policy } }] : [404, { error: { code: "no_rules", message: "no rules" } }]);
  if (o.ident) reply[`${API_ID}/identities/by-wallet/${lcx(me)}?at=head`] = () => (o.ident === "fail" ? [500, {}] : o.ident === "hang" ? new Promise(() => {}) : [200, { read: {}, data: o.ident }]);
  // the other wallets: none with rules of its own, each signed on the chain
  for (const w of [B1, C1, X1, X2]) {
    reply[`${API_ID}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
    reply[`${API_ID}/policy/wallet/${w}?at=head`] = () => [200, { read: {}, data: { proven: true, boundTo: null, accounts: [] } }];
  }
  reply[`${API_ID}/shared/${SH}/proposals?at=head`] = () => (o.rowsFail ? [500, {}] : [200, { read: {}, data: o.rows || [] }]);
  for (const [id, p] of Object.entries(o.props || {})) reply[`${API_ID}/proposal/${id}?at=head`] = () => [200, { read: {}, data: p }];
  reply[API.DRAFT] = (b) => {
    if (o.draftFail) return [500, { error: { code: "internal", message: "down" } }];
    const t = draftType(b);
    if (!t) return [400, { error: { code: "bad", message: "not here" } }];
    const entries = 1 + (b.cosigners || []).length;
    const maxWork = "425300", sizeBytes = 400 + 120 * entries;
    const per = (k) => BigInt(CHAIN.fees.base.find((x) => x.kind === k).per_unit);
    const worst = BigInt(maxWork) * per("ru") + BigInt(sizeBytes) * per("bytes");
    const up = o.fee ? o.fee(drafted.length) : [1n, 1n];
    const header = {
      ruleVersion: 15, principal: b.principal ? lcx(b.principal) : Z, keyType: b.keyType || 1, keyId: word(b.signer), authRef: Z, nonceLane: b.nonceLane || 0, nonce: "7",
      notBefore: String(NOW - 60000), expiresAt: String(NOW + (b.validForMs ? Number(b.validForMs) : 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: (((worst * 2n + worst / 4n) * up[0]) / up[1]).toString(), maxWork, tipPerRU: "0",
    };
    const types = typesFor(t.primary, t.bodyName, t.body);
    const structs = Object.fromEntries(Object.entries(types).map(([k, v]) => [k, v.map((f) => [f.name, f.type])]));
    const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: t.primary, types, message: { header, body: nodeValue(t.bodyName, b.body, structs) } };
    if (o.lie && drafted.length >= (o.lieFrom || 0)) o.lie(typedData);
    const d = { txId: C.eip712Digest(typedData), opType: opNo(b.opType), opName: NAME_OF[opNo(b.opType)], opVersion: Number(b.opVersion), typedData, unsigned: "0x" + "ab".repeat(400), signatures: [], fee: { maxWork, maxFee: header.maxFee, sizeBytes } };
    drafted.push(d);
    return [200, { read: {}, data: d }];
  };
  reply[`${API_ID}/describe`] = (q) => {
    const d = drafted[drafted.length - 1];
    const b = d.typedData.message.body;
    const op = d.opType;
    // chain-api describe: admission (steps 1 to 6), the rule it is read
    // under (a wallet's own, by its class), and for an approval its effect
    const data = { admission: null, rule: { kind: "wallet", wallet: lcx(me), class: op === OP.CREATE ? "policy" : op === OP.EXECUTE ? "everyday" : "approve" }, effect: null, entry0Key: q.entry0Key };
    if (op === OP.APPROVE) data.effect = { kind: "proposal_approve3", proposal: b.proposalId, account: b.account, act: b.act === 1 ? "approve" : b.act === 2 ? "withdraw" : b.act === 3 ? "close" : "other", member: 0, approved: false, counts: false, closedWhy: null, fails: null };
    // a wallet app's wallet (`o.app`): no rules of its own, so its one
    // signature is the rule at either principal (chain-api policy.rs
    // Need::One), and once signed it is ready to send
    if (o.app) {
      const hd = d.typedData.message.header, sigs = q.signatures || [], zero = hd.principal === Z;
      Object.assign(data, {
        txId: d.txId, opType: op, opName: d.opName, opVersion: d.opVersion, typedData: d.typedData, header: hd,
        principal: { id: hd.principal, kind: zero ? null : "person", status: zero ? null : "active", handle: null },
        entry0: lcx(me), entry0KeyType: 1, walletPolicy: false, rule: { kind: "one", signer: lcx(me) },
        signatures: sigs.map(() => ({ address: lcx(me), role: 0, ok: true, problem: null })), complete: sigs.length > 0, ready: sigs.length > 0,
        submit: sigs.map((x) => ({ role: 0, keyType: 1, sig: x.sig })),
      });
    }
    described.push(data);
    return [200, { read: {}, data: o.reading ? o.reading(data) : data }];
  };
  reply[API.SUBMIT] = () => (o.refuse ? [409, { error: { code: "refused", message: o.refuse } }] : [200, { read: {}, data: { txId: drafted[drafted.length - 1].txId } }]);
  globalThis.fetch = async (path, opt = {}) => {
    const body = opt.body ? JSON.parse(opt.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? await r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
const drafts = () => sent.filter(([p]) => p === API.DRAFT).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p === API.SUBMIT).map(([, b]) => b);

// ---------------------------------------------------------------- this computer's passkey
function authenticator(d) {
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
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [K.UP | K.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get } }, configurable: true });
  const kd = K.keyDesc6(q, 1, "localhost");
  return { calls, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd).toLowerCase(), rpId: "localhost", label: "This computer" } };
}

// ---------------------------------------------------------------- the shared wallet and its proposals
// members `me` (this computer's wallet), B1 and C1: two to pay, all three
// to change its rules or to recover it
const all3 = { op: "all", of: [0, 1, 2].map((member) => ({ op: "member", member })) };
const acctOf = (me, o = {}) => ({ account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, pending: null,
  policy: { version: 1, members: (o.members || [me, B1, C1]).map((address, index) => ({ index, address })), recovery: o.recovery !== false,
    rules: [{ class: "money", tree: { op: "atLeast", k: 2, of: [0, 1, 2].map((member) => ({ op: "member", member })) } }, { class: "policy", tree: all3 }, ...(o.recovery === false ? [] : [{ class: "recovery", tree: all3 }])] } });
// the rules a waiting change would set, as GET /v1/shared reads them
const both = { op: "all", of: [0, 1].map((member) => ({ op: "member", member })) };
const NEW_RULES = { version: 1, members: [X1, X2].map((address, index) => ({ index, address })), recovery: false, rules: [{ class: "money", tree: both }, { class: "policy", tree: both }] };
const WAITING_RECOVERY = { kind: "recovery", appliesAtMs: String(NOW + 2 * DAY + 3600000), policy: NEW_RULES };
const WAITING_WEAKENING = { kind: "weakening", appliesAtMs: String(NOW + 36 * 3600000), policy: NEW_RULES };
// the recovery the form below proposes: members X1 and X2, both to pay
// and both to change the rules, no recovery
const recoveryBody = { version: 1, members: [X1, X2].map((a) => ({ kind: 1, id: word(a) })), nodes: [{ class: 1, op: 1, inputs: [], arg: "0x00" }, { class: 1, op: 1, inputs: [], arg: "0x01" }, { class: 1, op: 2, inputs: [0, 1], arg: "0x" }, { class: 2, op: 1, inputs: [], arg: "0x00" }, { class: 2, op: 1, inputs: [], arg: "0x01" }, { class: 2, op: 2, inputs: [0, 1], arg: "0x" }] };
const recoveryAction = { version: 1, members: [X1, X2].map((address, index) => ({ index, address })), rules: [], recovery: false, body: recoveryBody };
const POLICY_STRUCTS = { PolicyMember: CHAIN_STRUCTS.PolicyMember, PolicyNode: CHAIN_STRUCTS.PolicyNode };
const stopHash = (a) => FIX.structHashOf("PolicyCancelBody", a, { PolicyCancelBody: CHAIN_STRUCTS.PolicyCancelBody });
const recoveryHash = FIX.structHashOf("RecoveryStartBody", recoveryBody, { RecoveryStartBody: CHAIN_STRUCTS.RecoveryStartBody, ...POLICY_STRUCTS });
const members0 = (me) => [{ address: me, approved: false, mark: null, counts: false }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }];
// A schemaVersion 2 rule change of SH, as GET /v1/proposal/{id} reads it:
// a stop of the waiting recovery (kind 2) by default, or a recovery.
function ruleChange(me, kind = "stopChange", { creator = B1, ...o } = {}) {
  const stop = kind === "stopChange";
  const act = o.stopAction || { kind: 2, proposalId: Z };
  const hash = stop ? stopHash(act) : recoveryHash;
  const opType = stop ? OP.CANCEL : OP.RECOVERY;
  const p = {
    schemaVersion: 2, account: SH, status: "open", takesApprovals: true, closedWhy: null,
    pair: { opType, opVersion: 1, kind }, class: stop ? 2 : 3, actionHash: hash,
    creator: { member: true, address: creator }, ruleVersion: 15, createdMs: String(NOW - 3600000), expiresMs: String(NOW + 2 * DAY), queuedMs: "0",
    memberApprovals: 0, approvals: 0, action: stop ? act : recoveryAction, members: members0(me), execute: "notYet", proposalActions: true, ...o,
  };
  p.approve = { networkId: NET, proposalId: o.id || PID, account: SH, opType, opVersion: 1, expiresAt: p.expiresMs, actionHash: hash, memberApprovalOpVersion: 3, digest: "0x" + "d1".repeat(32) };
  return p;
}
// A list row of the shared wallet's proposals (chain-api summary_v2).
const row = (id, kind, o = {}) => ({ proposalId: id, schemaVersion: 2, account: SH, status: "open", takesApprovals: true, closedWhy: null,
  pair: { opType: kind === "stopChange" ? OP.CANCEL : kind === "recovery" ? OP.RECOVERY : OP.POLICY_SET, opVersion: 1, kind }, class: kind === "recovery" ? 3 : 2,
  creator: { member: true, address: B1 }, createdMs: String(NOW - DAY), expiresMs: String(NOW + DAY), queuedMs: "0", memberApprovals: 1, approvals: 1,
  action: kind === "stopChange" ? { kind: 2, proposalId: Z } : null, ...o });

// ---------------------------------------------------------------- the page
// This computer's 6529 wallet, its passkey and its recovery code, under
// the Wallet tab's rules (or `o.policy(me)`), on the page at `path`.
// `o.pending`: the shared wallet's waiting change; `o.read(me)`: the
// proposal PID's read; `o.rows(me)`: the shared wallet's proposals.
function at(path, o = {}) {
  const au = authenticator(o.seed || 31337n);
  const me = au.kept.keyAddress;
  const mine = { address: me, handle: null, signers: [au.kept, { keyType: 5, keyAddress: CODE, label: "Recovery code" }], codeCheckedMs: NOW, activity: [], rulesHere: NOW };
  store.clear();
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [mine] }));
  const policy = o.policy ? o.policy(me) : WR.twoSignerPolicy([me], CODE);
  const p = o.read ? o.read(me) : null;
  serve(me, policy, { ...o, rows: o.rows ? o.rows(me) : [] });
  const acct = o.acct ? o.acct(me) : acctOf(me);
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => (o.nodeMs || NOW) / 1000, idv: { ops: o.ops || OPS, tx: {} }, rulesPreMs: 0, path,
    rv: { shared: { [SH]: { ...acct, pending: o.pending || null } }, wallets: {}, props: p ? { [PID]: p } : {} } };
  WL.resetWallet(S);
  S.rf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(x) { A.went = x; }, flash() {} };
  return { S, A, au, me, p };
}
const view = (S, A) => R.rulesPage(S, A).main;
const page = (S, A) => textOf(view(S, A));
const buttons = (main, text) => all(main, "button").filter((x) => textOf(x).trim() === text && !x.hasAttribute("disabled"));
const press = (main, text) => { const [b] = buttons(main, text); assert.ok(b, `a button ${text}`); b.click(); };
const links = (main) => all(main, "a").map((a) => [textOf(a).trim(), a.getAttribute("href")]);
const codeBoxes = (main) => all(main, "input").filter((x) => x.getAttribute("aria-label") === "Your recovery code");
// every card's code box: a page can hold an approval's card and a close's
const typeCode = (main, raw = RAW) => { const boxes = codeBoxes(main); assert.ok(boxes.length, "a recovery code box"); for (const box of boxes) box.value = K.recoveryCode(raw); };
const typeIn = (main, label, v) => { const box = all(main, "input").find((x) => x.getAttribute("aria-label") === label); assert.ok(box, `a field ${label}`); for (const f of box.listeners.input) f({ target: { value: v } }); };
async function ready(S, A) { for (let i = 0; i < 4; i++) { R.rulesPage(S, A); await settle(); } }
let mark = 0;
const pressed = () => sent.slice(mark).filter(([q]) => q === API.DRAFT).map(([, b]) => b);
// Presses `label` once the page's reads and its fee are in, the code typed
// when the card asks for it.
async function go(S, A, label, raw = RAW) {
  await ready(S, A);
  mark = sent.length;
  const main = view(S, A);
  if (codeBoxes(main).length) typeCode(main, raw);
  press(main, label);
  await settle();
}
const FEE = /Fee: up to [0-9.]+ \$fake6529, from this wallet's own balance\./;
const STOP_PATH = `/shared/${SH}/propose-stop`;
const RECOVERY_PATH = `/shared/${SH}/propose-recovery`;
const PROP_PATH = `/proposal/${PID}`;

// ---------------------------------------------------------------- propose a stop
test("must fail on 0.31.7: a waiting recovery's card offers to propose stopping it, and the stop is proposed by PROPOSAL_CREATE opVersion 2 with the wallet's own keys, at principal zero", async () => {
  let { S, A, au, me } = at(`/shared/${SH}`, { pending: WAITING_RECOVERY });
  assert.deepEqual(links(view(S, A)).filter(([t]) => t === "Propose stopping it"), [["Propose stopping it", STOP_PATH]], "the waiting card's link");
  ({ S, A, au, me } = at(STOP_PATH, { pending: WAITING_RECOVERY }));
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /^Stop this recovery A recovery of this shared wallet waits\. Its members and rules replace the current ones on .+ \(2 days left\) unless the members stop it first\./);
  assert.match(t, /Stopping it needs all of .+\. Members approve one at a time, each with their own wallet\. Once enough have approved, anyone sends it and the recovery stops\./);
  assert.match(t, /Approvals stay open until .+, when the recovery would apply\./);
  assert.match(t, /Propose stopping the waiting recovery\? This computer and your recovery code are needed\./);
  assert.match(t, FEE, "the fee, drafted before anything is signed");
  await go(S, A, "Propose stopping it");
  const [req] = pressed();
  assert.ok(req, "drafted");
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.keyType, req.principal, req.nonceLane], [OP.CREATE, 2, me, 6, null, 0], "PROPOSAL_CREATE at opVersion 2, the wallet's passkey at entry 0, principal zero, the everyday lane");
  assert.deepEqual(req.cosigners.map((c) => [c.signer, c.keyType]), [[CODE, 5]], "the recovery code: the wallet's rule for changing its rules needs both");
  assert.deepEqual(req.body, { account: SH, expiresAt: WAITING_RECOVERY.appliesAtMs, opType: OP.CANCEL, opVersion: 1, action: { kind: 2, proposalId: Z }, creatorIndices: [] });
  assert.equal(described.length, 1, "the node read it first");
  assert.equal(described[0].entry0Key, me);
  assert.equal(au.calls.length, 1, "one passkey prompt");
  const [sub] = submits();
  assert.deepEqual(sub.signatures.map((e) => [e.role, e.keyType]), [[0, 6], [2, 5]]);
  const main = view(S, A);
  assert.match(textOf(main), /Your proposal was sent\. Members can approve it once a block on the 6529 network has it\./);
  const id = FIX.objectId(drafted[drafted.length - 1].txId, 0, 0x010b);
  assert.deepEqual(links(main).filter(([x]) => x === "Open the proposal"), [["Open the proposal", `/proposal/${id}`]], "its ID: ObjectId(txId, 0, PROPOSAL)");
  assert.equal(buttons(main, "Propose stopping it").length, 0, "held: a second press can't propose another");
});

test("must fail on 0.31.7: looser rules waiting: a stop of kind 1, its approvals open until they would apply", async () => {
  const { S, A } = at(STOP_PATH, { pending: WAITING_WEAKENING });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /^Stop this change Looser rules wait on this shared wallet\. They apply on .+ \(1 day left\) unless the members stop them first\./);
  await go(S, A, "Propose stopping it");
  assert.deepEqual(pressed()[0].body.action, { kind: 1, proposalId: Z });
  assert.equal(pressed()[0].body.expiresAt, WAITING_WEAKENING.appliesAtMs);
  // a change further off than proposals stay open: approvals close at the chain's longest
  const far = { ...WAITING_RECOVERY, appliesAtMs: String(NOW + 40 * DAY) };
  const x = at(STOP_PATH, { pending: far });
  await go(x.S, x.A, "Propose stopping it");
  assert.equal(pressed()[0].body.expiresAt, String(NOW + 30 * DAY));
  assert.doesNotMatch(page(x.S, x.A), /when the recovery would apply/);
});

test("must fail on 0.31.7: open stops of the same kind come first, the one open longest first, each a link", async () => {
  const rows = () => [
    row(STOP_ID, "stopChange", { expiresMs: String(NOW + DAY) }),
    row("0x" + "7c".repeat(32), "stopChange", { expiresMs: String(NOW + 2 * DAY), memberApprovals: 2 }),
    row("0x" + "7d".repeat(32), "stopChange", { action: { kind: 1, proposalId: Z } }),
    row("0x" + "7e".repeat(32), "stopChange", { takesApprovals: false, status: "ended", closedWhy: "ended" }),
    row("0x" + "7f".repeat(32), "recovery"),
  ];
  const { S, A } = at(STOP_PATH, { pending: WAITING_RECOVERY, rows });
  await ready(S, A);
  const main = view(S, A);
  assert.match(textOf(main), /Already proposed Approve one of these rather than proposing another: approvals on two proposals don't add up\. The one open longest is first\./);
  assert.match(textOf(main), /2 members approved; open until .+ 1 member approved; open until/);
  assert.deepEqual(links(main).filter(([t]) => t.startsWith("Proposed ")).map(([, href]) => href), [`/proposal/0x${"7c".repeat(32)}`, `/proposal/${STOP_ID}`], "kind 2's open ones only, longest first");
  assert.match(textOf(main), /Or propose a new one/);
});

test("must fail on 0.31.7: a wallet with an open rule-change proposal of the shared wallet proposes no other: it links to it, and nothing is drafted", async () => {
  const mineOpen = (me) => [row(STOP_ID, "recovery", { creator: { member: true, address: me } })];
  const { S, A } = at(STOP_PATH, { pending: WAITING_RECOVERY, rows: mineOpen });
  await ready(S, A);
  const main = view(S, A);
  assert.match(textOf(main), /This wallet already has an open proposal for this shared wallet, and a member can have one open at a time\. Open it\. Close it, or wait until it ends, then propose again\./);
  assert.deepEqual(links(main).filter(([t]) => t === "Open it"), [["Open it", `/proposal/${STOP_ID}`]]);
  assert.equal(buttons(main, "Propose stopping it").length, 0);
  assert.equal(drafts().length, 0, "not even the fee's draft");
  // one closed by a change of the rules counted under the old rules
  const x = at(STOP_PATH, { pending: WAITING_RECOVERY, rows: (me) => [row(STOP_ID, "recovery", { creator: { member: true, address: me }, takesApprovals: false, closedWhy: "rulesChanged" })] });
  await ready(x.S, x.A);
  assert.equal(buttons(view(x.S, x.A), "Propose stopping it").length, 1);
});

test("must fail on 0.31.7: nothing waiting, or a change due by the node's time: nothing to stop", async () => {
  let { S, A } = at(STOP_PATH);
  await ready(S, A);
  assert.match(page(S, A), /^Nothing is waiting\. No change to this shared wallet's rules is waiting, so there's nothing to stop\./);
  ({ S, A } = at(STOP_PATH, { pending: { ...WAITING_RECOVERY, appliesAtMs: String(NOW + 60000) }, nodeMs: NOW + 120000 }));
  await ready(S, A);
  assert.match(page(S, A), /^Nothing is waiting\./);
  assert.equal(drafts().length, 0);
  // a waiting change of a kind no stop is for
  ({ S, A } = at(STOP_PATH, { pending: { ...WAITING_RECOVERY, kind: "tightening" } }));
  assert.match(page(S, A), /^Nothing is waiting\./);
  // and the waiting card offers none
  ({ S, A } = at(`/shared/${SH}`));
  assert.equal(links(view(S, A)).filter(([t]) => t === "Propose stopping it").length, 0);
});

test("must fail on 0.31.7: no wallet here is a member, the list unread, or a chain that doesn't take the pair: nothing is offered to sign", async () => {
  let { S, A } = at(STOP_PATH, { pending: WAITING_RECOVERY, acct: () => acctOf(null, { members: [X1, B1, C1] }) });
  await ready(S, A);
  // no kept wallet's card: a member's wallet from a wallet app proposes
  assert.equal(buttons(view(S, A), "Propose stopping it").length, 0);
  assert.match(page(S, A), /Propose with a wallet app in your browser Connect a member's wallet from a wallet app in your browser, such as MetaMask\./);
  ({ S, A } = at(STOP_PATH, { pending: WAITING_RECOVERY, rowsFail: true }));
  await ready(S, A);
  assert.match(page(S, A), /This validator couldn't read this shared wallet's proposals, so nothing is offered to sign\./);
  assert.equal(drafts().length, 0);
  const ops = { ...OPS, ops: OPS.ops.map((x) => (x.name === "PROPOSAL_CREATE" ? { ...x, variant: { caseType: "pair", cases: pairs.filter((c) => c.opType !== OP.CANCEL) } } : x)) };
  ({ S, A } = at(STOP_PATH, { pending: WAITING_RECOVERY, ops }));
  await ready(S, A);
  assert.match(page(S, A), /This validator's chain doesn't take a stop by proposal yet\./);
  assert.equal(drafts().length, 0);
  ({ S, A } = at(`/shared/${SH}`, { pending: WAITING_RECOVERY, ops }));
  assert.equal(links(view(S, A)).filter(([t]) => t === "Propose stopping it").length, 0);
});

test("must fail on 0.31.7: the node's reading stops a proposal before any key signs: refused at admission, or read under other rules", async () => {
  for (const [reading, words] of [
    [(d) => ({ ...d, admission: { code: "0x010d", name: "BODY_INVALID", detail: 5 } }), /The chain would refuse this, so nothing was signed\./],
    [(d) => ({ ...d, rule: { ...d.rule, class: "everyday" } }), /This validator reads this under other rules of this wallet than this page does, so nothing was signed\./],
    [(d) => ({ ...d, rule: { kind: "none" } }), /under other rules of this wallet than this page does/],
    [() => null, /This validator couldn't read it before signing, so nothing was signed\./],
  ]) {
    const { S, A, au } = at(STOP_PATH, { pending: WAITING_RECOVERY, reading });
    await go(S, A, "Propose stopping it");
    assert.equal(described.length, 1);
    assert.match(page(S, A), words);
    assert.equal(au.calls.length, 0, "the passkey never asked");
    assert.equal(submits().length, 0);
  }
});

test("must fail on 0.31.7: a draft that isn't the proposal asked, another wallet's code, or a fee above the one shown: nothing is signed", async () => {
  for (const lie of [(td) => { td.message.body.action.kind = 1; }, (td) => { td.message.body.expiresAt = String(NOW + 30 * DAY); }, (td) => { td.message.body.creatorIndices = [0]; }, (td) => { td.message.header.principal = "0x" + "11".repeat(32); }]) {
    const { S, A, au } = at(STOP_PATH, { pending: WAITING_RECOVERY, lie, lieFrom: 1 });
    await go(S, A, "Propose stopping it");
    assert.equal(au.calls.length, 0, "the passkey never asked");
    assert.equal(submits().length, 0);
    assert.match(page(S, A), /What your validator prepared isn't what you asked for/);
  }
  let { S, A, au } = at(STOP_PATH, { pending: WAITING_RECOVERY });
  await go(S, A, "Propose stopping it", OTHER_RAW);
  assert.match(page(S, A), /That recovery code isn't this wallet's, so nothing was signed\./);
  assert.equal(pressed().length, 0);
  ({ S, A, au } = at(STOP_PATH, { pending: WAITING_RECOVERY, fee: (n) => (n === 0 ? [1n, 1n] : [3n, 2n]) }));
  await go(S, A, "Propose stopping it");
  assert.match(page(S, A), /Fees went up since this page showed the fee, so nothing was signed\. Check the new fee, then try again\./);
  assert.equal(au.calls.length, 0);
  assert.equal(submits().length, 0);
});

test("must fail on 0.31.7: the fee comes first: while this validator can't draft it, no proposal, send or close is offered to sign", async () => {
  for (const [path, read, label] of [
    [STOP_PATH, null, "Propose stopping it"],
    [PROP_PATH, (me) => ruleChange(me, "stopChange", { execute: "carriesOut" }), "Send it"],
    [PROP_PATH, (me) => ruleChange(me, "stopChange", { creator: me }), "Close it"],
  ]) {
    const { S, A, au } = at(path, { pending: WAITING_RECOVERY, read, draftFail: true });
    await ready(S, A);
    assert.match(page(S, A), /This validator couldn't work out the fee, so nothing is offered to sign\. It asks again in a minute\./, label);
    assert.equal(buttons(view(S, A), label).length, 0, label);
    assert.equal(au.calls.length, 0);
    assert.equal(submits().length, 0);
  }
});

// ---------------------------------------------------------------- propose a recovery
test("must fail on 0.31.7: a recovery is proposed from the shared wallet's own form: PROPOSAL_CREATE opVersion 2 with the new members and rules as its action", async () => {
  let { S, A, au, me } = at(`/shared/${SH}`);
  assert.deepEqual(links(view(S, A)).filter(([t]) => t === "Propose a recovery"), [["Propose a recovery", RECOVERY_PATH]]);
  ({ S, A, au, me } = at(RECOVERY_PATH));
  await ready(S, A);
  let t = page(S, A);
  assert.match(t, /^Propose a recovery New members and rules for this shared wallet\. Once enough members approve it and someone sends it, the recovery starts\. The new rules apply 30 days after that, unless the members stop it\./);
  assert.match(t, /It needs all of .+\. Members approve one at a time, each with their own wallet\./);
  assert.match(t, /Fill in the new members and rules to propose them\./, "the form is the shared wallet's own, filled with its members");
  // new members X1 and X2 in place of the three
  let main = view(S, A);
  typeIn(main, "Member 1", X1);
  typeIn(main, "Member 2", X2);
  main = view(S, A);
  const remove = all(main, "button").find((b) => b.getAttribute("aria-label") === "Remove member 3");
  assert.ok(remove, "member 3's remove");
  remove.click();
  await ready(S, A);
  t = page(S, A);
  assert.match(t, /Approvals stay open for 1 day 3 days 7 days 14 days 30 days Until .+\. If it isn't approved and sent by then, it ends and changes nothing\./);
  assert.match(t, /Propose this recovery\? This computer and your recovery code are needed\./);
  assert.match(t, FEE);
  await go(S, A, "Propose this recovery");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.keyType, req.principal, req.nonceLane], [OP.CREATE, 2, me, 6, null, 0]);
  assert.deepEqual(req.body, { account: SH, expiresAt: String(NOW + 7 * DAY), opType: OP.RECOVERY, opVersion: 1, action: recoveryBody, creatorIndices: [] });
  assert.equal(au.calls.length, 1);
  assert.equal(submits().length, 1);
  assert.match(page(S, A), /Your proposal was sent\./);
});

// the recovery form above, with new members X1 and X2, both to pay and
// both to change the rules: two signatures
async function fillRecovery(S, A) {
  await ready(S, A);
  let main = view(S, A);
  typeIn(main, "Member 1", X1);
  typeIn(main, "Member 2", X2);
  main = view(S, A);
  all(main, "button").find((b) => b.getAttribute("aria-label") === "Remove member 3").click();
  await ready(S, A);
}
const OVER = /can need 2 signatures, and one transaction carries at most 1\. Choose fewer required members\./;
const LATER = /If a member later adds signing rules to its own wallet, that member needs more signatures to approve\. Changing these rules could then need more signatures than one transaction carries\./;

test("must fail on 0.31.7: a recovery past the size one transaction carries is refused with its reason, and nothing is drafted, with a kept wallet or a wallet app", async () => {
  // the node's limit (GET /v1/ops fit): one signature a transaction
  const ops = { ...OPS, fit: { maxSignatures: 1 } };
  for (const [open, label] of [[(o) => at(RECOVERY_PATH, o), "Propose this recovery"], [(o) => atApp(RECOVERY_PATH, o), "Propose this recovery with MetaMask"]]) {
    const { S, A, au } = open({ ops });
    await fillRecovery(S, A);
    const main = view(S, A);
    assert.ok(all(main, "div.fnote.bad").some((x) => OVER.test(textOf(x))), "the refusal, as the shared wallet's other forms show it");
    assert.match(textOf(main), /Fill in the new members and rules to propose them\./);
    assert.equal(buttons(main, label).length, 0);
    assert.equal(drafts().length, 0, "nothing drafted");
    if (au) assert.equal(au.calls.length, 0);
    // the same members and rules under the node's usual limits: offered
    const y = open({});
    await fillRecovery(y.S, y.A);
    assert.doesNotMatch(page(y.S, y.A), OVER);
    assert.doesNotMatch(page(y.S, y.A), LATER, "far from the limits: no note");
    assert.equal(buttons(view(y.S, y.A), label).length, 1);
    // near a limit (two signatures of four): offered, with the note the
    // shared wallet's other forms give
    const z = open({ ops: { ...OPS, fit: { maxSignatures: 4 } } });
    await fillRecovery(z.S, z.A);
    assert.ok(all(view(z.S, z.A), "div.fnote.warn").some((x) => LATER.test(textOf(x))), "the note");
    assert.equal(buttons(view(z.S, z.A), label).length, 1);
  }
});

test("must fail on 0.31.7: a recovery form left open counts its approvals' window from when it is drawn again, as it shows it", async () => {
  // opened three days ago by the node's clock, drawn again now
  const { S, A, au } = at(RECOVERY_PATH, { nodeMs: NOW - 3 * DAY });
  R.rulesPage(S, A);
  const untilOf = () => (/Until ([^.]+)\. If it isn't approved and sent by then/.exec(page(S, A)) || [])[1];
  const then = untilOf();
  assert.ok(then, "the window, as the form shows it");
  S.now = () => NOW / 1000;
  await fillRecovery(S, A);
  assert.notEqual(untilOf(), then, "the window moved on with the node's time");
  await go(S, A, "Propose this recovery");
  const [req] = pressed();
  assert.equal(req.body.expiresAt, String(NOW + 7 * DAY), "seven days from now, not from when the form opened");
  assert.equal(au.calls.length, 1);
  assert.equal(submits().length, 1);
});

test("must fail on 0.31.7: a recovery form keeps its fee and its button while the node's time moves on a minute, and the press counts the window from the new time, with a kept wallet or a wallet app", async () => {
  const FEE_ANY = /Fee: up to [0-9.]+ \$fake6529/;
  for (const [open, label] of [[(o) => at(RECOVERY_PATH, o), "Propose this recovery"], [(o) => atApp(RECOVERY_PATH, o), "Propose this recovery with MetaMask"]]) {
    const { S, A } = open({});
    await fillRecovery(S, A);
    assert.match(page(S, A), FEE_ANY, label);
    assert.equal(buttons(view(S, A), label).length, 1);
    const asked = drafts().length;
    // a minute on by the node's clock, drawn before any draft could return
    S.now = () => (NOW + 60_000) / 1000;
    const main = view(S, A);
    assert.match(textOf(main), FEE_ANY, `${label}: the fee stays shown`);
    assert.equal(buttons(main, label).length, 1, `${label}: and the button`);
    await settle();
    assert.equal(drafts().length, asked, `${label}: the fee isn't drafted again for the new minute`);
    await go(S, A, label);
    const [req] = pressed();
    assert.equal(req.body.expiresAt, String(NOW + 60_000 + 7 * DAY), `${label}: the press drafts the window from the new time`);
  }
});

test("must fail on 0.31.7: a shared wallet with no recovery rule, or a chain that takes none by proposal, takes no recovery proposal; looser rules waiting are said before one is proposed", async () => {
  let { S, A } = at(RECOVERY_PATH, { acct: (me) => acctOf(me, { recovery: false }) });
  await ready(S, A);
  assert.match(page(S, A), /^There is no recovery rule\. This shared wallet's rules have no recovery, so no recovery can be proposed\./);
  assert.equal(drafts().length, 0);
  ({ S, A } = at(`/shared/${SH}`, { acct: (me) => acctOf(me, { recovery: false }) }));
  assert.equal(links(view(S, A)).filter(([t]) => t === "Propose a recovery").length, 0);
  ({ S, A } = at(RECOVERY_PATH, { pending: WAITING_WEAKENING }));
  await ready(S, A);
  assert.match(page(S, A), /Looser rules wait on this shared wallet\. The chain doesn't start a recovery while they wait, so this one can be sent only once that change is stopped\./);
  // a chain that doesn't take a recovery by proposal: neither the link nor the form
  const ops = { ...OPS, ops: OPS.ops.map((x) => (x.name === "PROPOSAL_CREATE" ? { ...x, variant: { caseType: "pair", cases: pairs.filter((c) => c.opType !== OP.RECOVERY) } } : x)) };
  ({ S, A } = at(RECOVERY_PATH, { ops }));
  await ready(S, A);
  assert.match(page(S, A), /^Propose a recovery This validator's chain doesn't take a recovery by proposal yet\./);
  assert.equal(drafts().length, 0);
  ({ S, A } = at(`/shared/${SH}`, { ops }));
  assert.equal(links(view(S, A)).filter(([t]) => t === "Propose a recovery").length, 0);
});

// ---------------------------------------------------------------- send
test("must fail on 0.31.7: a stop whose rule is met is sent by PROPOSAL_EXECUTE opVersion 3, by this computer's passkey alone under the wallet's everyday rule", async () => {
  const { S, A, au, me } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { execute: "carriesOut" }), pending: WAITING_RECOVERY });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Its rule is met: it takes effect once someone sends it\. Send it with your 6529 wallet Sending it stops the waiting recovery at once\. The shared wallet keeps the rules it has\./);
  assert.doesNotMatch(t, /This app can't send it yet/);
  assert.match(t, /Send it now\? This computer is needed\./);
  await go(S, A, "Send it");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.keyType, req.principal, req.nonceLane], [OP.EXECUTE, 3, me, 6, null, 0], "PROPOSAL_EXECUTE at opVersion 3, at principal zero, on the everyday lane");
  assert.deepEqual(req.cosigners, [], "the passkey alone");
  assert.deepEqual(req.body, { proposalId: PID, opType: OP.CANCEL, opVersion: 1 });
  assert.equal(au.calls.length, 1);
  assert.deepEqual(submits()[0].signatures.map((e) => [e.role, e.keyType]), [[0, 6]]);
  assert.match(page(S, A), /Sent\. The waiting recovery stops once a block on the 6529 network has it\./);
  assert.equal(buttons(view(S, A), "Send it").length, 0, "held");
});

test("must fail on 0.31.7: a recovery whose rule is met: what sending it does, the chain's wait in words; any wallet here sends, member or not", async () => {
  const { S, A, me } = at(PROP_PATH, { read: (me) => ruleChange(me, "recovery", { execute: "carriesOut", members: [{ address: X1, approved: true, mark: null, counts: true }, { address: B1, approved: true, mark: null, counts: true }, { address: C1, approved: true, mark: null, counts: true }] }) });
  await ready(S, A);
  assert.match(page(S, A), /Sending it starts the recovery\. The new members and rules apply 30 days later, unless the members stop it before then\./);
  await go(S, A, "Send it");
  assert.deepEqual(pressed()[0].body, { proposalId: PID, opType: OP.RECOVERY, opVersion: 1 });
  assert.equal(lcx(pressed()[0].signer), me);
  assert.match(page(S, A), /Sent\. The recovery starts once a block on the 6529 network has it, and its new rules apply 30 days after that unless the members stop it\./);
});

test("must fail on 0.31.7: what the chain would refuse and still charge for isn't offered: a stop with nothing waiting, a recovery while looser rules wait", async () => {
  let { S, A } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { execute: "carriesOut" }) });
  await ready(S, A);
  assert.match(page(S, A), /No recovery of this shared wallet is waiting now, so sending this stop would do nothing and the chain would still charge its fee\. It isn't offered\./);
  assert.equal(buttons(view(S, A), "Send it").length, 0);
  ({ S, A } = at(PROP_PATH, { read: (me) => ruleChange(me, "recovery", { execute: "carriesOut" }), pending: WAITING_WEAKENING }));
  await ready(S, A);
  assert.match(page(S, A), /Looser rules wait on this shared wallet\. The chain doesn't start a recovery while they wait, and would still charge the fee, so it isn't offered\. Stop that change first\./);
  assert.equal(buttons(view(S, A), "Send it").length, 0);
  assert.equal(drafts().filter((b) => b.opType === OP.EXECUTE).length, 0);
});

test("must fail on 0.31.7: a change of the rules waits for an approved stop of the waiting change, sent first; a waiting recovery is said", async () => {
  const policySet = (me, o = {}) => ({ ...ruleChange(me, "stopChange"), pair: { opType: OP.POLICY_SET, opVersion: 1, kind: "changeRules" }, class: 2, action: null, execute: "carriesOut", ...o });
  const stopRead = (execute) => ({ ...ruleChange(B1, "stopChange", { id: STOP_ID }), execute });
  let { S, A, me } = at(PROP_PATH, { pending: WAITING_RECOVERY, rows: () => [row(STOP_ID, "stopChange")], props: { [STOP_ID]: stopRead("carriesOut") } });
  const section = () => textOf(PA.sendSection(S, A, PID, policySet(me)));
  for (let i = 0; i < 3; i++) { section(); await settle(); }
  let t = section();
  assert.match(t, /Sending it changes the shared wallet's rules\. Stricter rules apply at once and close its other open proposals\. Looser rules apply 2 days later, and the members can stop them before then\./);
  assert.match(t, /A recovery waits on this shared wallet\. Stricter rules can still be sent\. The chain refuses looser ones while it waits, and still charges the fee\./);
  assert.match(t, /A stop of the waiting recovery has its approvals\. Send it first: stricter rules sent before it would close it\. Open the stop\./);
  assert.equal(all(PA.sendSection(S, A, PID, policySet(me)), "button").filter((b) => textOf(b).trim() === "Send it").length, 0);
  // the stop not yet approved: the change is offered
  ({ S, A, me } = at(PROP_PATH, { pending: WAITING_RECOVERY, rows: () => [row(STOP_ID, "stopChange")], props: { [STOP_ID]: stopRead("notYet") } }));
  for (let i = 0; i < 6; i++) { section(); await settle(); }
  t = section();
  assert.doesNotMatch(t, /Send it first/);
  assert.equal(all(PA.sendSection(S, A, PID, policySet(me)), "button").filter((b) => textOf(b).trim() === "Send it").length, 1);
});

test("must fail on 0.31.7: no send offered while the rule isn't met, on a chain without opVersion 3, or for a payment", async () => {
  let { S, A } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange"), pending: WAITING_RECOVERY });
  await ready(S, A);
  assert.doesNotMatch(page(S, A), /Send it with your 6529 wallet/);
  assert.match(page(S, A), /Its rule isn't met yet\./);
  const ops = { ...OPS, ops: OPS.ops.filter((x) => !(x.name === "PROPOSAL_EXECUTE" && x.opVersion === 3)) };
  ({ S, A } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { execute: "carriesOut" }), pending: WAITING_RECOVERY, ops }));
  await ready(S, A);
  assert.doesNotMatch(page(S, A), /Send it with your 6529 wallet/);
  assert.equal(drafts().filter((b) => b.opType === OP.EXECUTE).length, 0);
  // a payment whose rule is met, on a chain with opVersion 3: not this section's
  const x = at(PROP_PATH, { pending: WAITING_RECOVERY });
  const met = ruleChange(x.me, "stopChange", { execute: "carriesOut" });
  assert.equal(PA.sendSection(x.S, x.A, PID, { ...met, pair: { opType: 0x0901, opVersion: 1, kind: "payment" } }), null);
  assert.notEqual(PA.sendSection(x.S, x.A, PID, met), null, "the same proposal as a stop: offered");
});

test("must fail on 0.31.7: the node's reading stops a send before any key signs", async () => {
  for (const reading of [(d) => ({ ...d, rule: { ...d.rule, class: "policy" } }), (d) => ({ ...d, admission: { code: "0x2215", name: "APPROVAL_FORM", detail: 2 } })]) {
    const { S, A, au } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { execute: "carriesOut" }), pending: WAITING_RECOVERY, reading });
    await go(S, A, "Send it");
    assert.equal(au.calls.length, 0);
    assert.equal(submits().length, 0);
    assert.match(page(S, A), /nothing was signed\./);
  }
});

// What the node reads of a send's or a proposal's own checks (chain-api
// policy.rs `proposal_execute3_effect`, `proposal_create2_effect`): a send
// of a proposal that closed after the page read it, and a proposal the
// chain would refuse.
const CLOSED = { code: "0x2208", name: "PROPOSAL_CLOSED", detail: 1 };
const sendFails = (d) => ({ ...d, effect: { kind: "proposal_execute3", proposal: PID, account: SH, pair: { opType: OP.CANCEL, opVersion: 1, kind: "stopChange" }, action: { kind: 2, proposalId: Z }, execute: "closed", closedWhy: "executed", fails: CLOSED } });
const createFails = (d) => ({ ...d, effect: { kind: "proposal_create2", proposal: Z, account: SH, pair: { opType: OP.CANCEL, opVersion: 1, kind: "stopChange" }, action: { kind: 2, proposalId: Z }, expiresAt: "0", fails: { code: "0x220d", name: "RULE_NOT_MET", detail: 3 } } });
const FORM = { code: "0x2215", name: "APPROVAL_FORM", detail: 2 };
const sendForm = (d) => { const x = sendFails(d); return { ...x, effect: { ...x.effect, execute: "carriesOut", closedWhy: null, fails: FORM } }; };
const SEND_CLOSED = /This proposal can't be sent now: it was sent already, or closed, or its time ran out\./;
// a code's name on screen, as cosign.js failWords gives one
const CODE_NAME = /approval form|rule not met|APPROVAL_FORM|RULE_NOT_MET|no longer takes approvals/i;

test("must fail on 0.31.7: a send the node reads as refused (the proposal closed since the page read it) stops before any key signs, in its own words, with a kept wallet or a wallet app", async () => {
  const read = (me) => ruleChange(me, "stopChange", { execute: "carriesOut" });
  const kept = at(PROP_PATH, { read, pending: WAITING_RECOVERY, reading: sendFails });
  await go(kept.S, kept.A, "Send it");
  assert.equal(described.length, 1);
  assert.match(page(kept.S, kept.A), new RegExp(`${SEND_CLOSED.source} Nothing was signed\\.`));
  assert.doesNotMatch(page(kept.S, kept.A), /paid/, "not a payment's words");
  assert.equal(kept.au.calls.length, 0, "the passkey never asked");
  assert.equal(submits().length, 0);
  const app = atApp(PROP_PATH, { read: () => read(X1), acct: () => acctOf(X1), pending: WAITING_RECOVERY, reading: sendFails });
  await go(app.S, app.A, "Send it with MetaMask");
  assert.match(page(app.S, app.A), new RegExp(`${SEND_CLOSED.source} Nothing reached MetaMask\\.`));
  assert.doesNotMatch(page(app.S, app.A), /paid/, "not a payment's words");
  assert.equal(signedBy(app.w).length, 0);
  assert.equal(submits().length, 0);
});

test("must fail on 0.31.7: a proposal, send or close the node reads as refused for another reason stops before any key signs, in one plain line with no code's name, with a kept wallet or a wallet app", async () => {
  const read = (me) => ruleChange(me, "stopChange", { execute: "carriesOut" });
  const closeForm = (d) => ({ ...d, effect: { ...d.effect, fails: FORM } });
  // a kept wallet: the proposal and the send
  for (const [path, o, label] of [[STOP_PATH, { reading: createFails }, "Propose stopping it"], [PROP_PATH, { read, reading: sendForm }, "Send it"]]) {
    const { S, A, au } = at(path, { pending: WAITING_RECOVERY, ...o });
    await go(S, A, label);
    assert.equal(described.length, 1);
    assert.match(page(S, A), /The chain would refuse this change now, so nothing was signed\./, label);
    assert.doesNotMatch(page(S, A), CODE_NAME);
    assert.equal(au.calls.length, 0, "the passkey never asked");
    assert.equal(submits().length, 0);
  }
  // a wallet app: the proposal, the send and the close
  for (const [path, o, label, words] of [
    [STOP_PATH, { reading: createFails }, "Propose stopping it with MetaMask", /The chain would refuse this change now\. Nothing reached MetaMask\./],
    [PROP_PATH, { read: () => read(X1), acct: () => acctOf(X1), reading: sendForm }, "Send it with MetaMask", /The chain would refuse this change now\. Nothing reached MetaMask\./],
    [PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), reading: closeForm }, "Close it with MetaMask", /The chain would refuse this now\. Nothing reached MetaMask\./],
  ]) {
    const { S, A, w } = atApp(path, { pending: WAITING_RECOVERY, ...o });
    await go(S, A, label);
    assert.match(page(S, A), words, label);
    assert.doesNotMatch(page(S, A), CODE_NAME);
    assert.equal(signedBy(w).length, 0);
    assert.equal(submits().length, 0);
  }
});

// A send whose change the chain would refuse (chain-api policy.rs
// proposal_execute3_effect): the change's own refusal, lifted into the
// send's `fails`, and what it would do in `does`, with that refusal.
// Here a stop of a waiting recovery that no longer waits.
const NOT_FOUND = { code: "0x1002", name: "NOT_FOUND", detail: null };
const sendDoes = (fails, doesFails) => (d) => { const x = sendFails(d); return { ...x, effect: { ...x.effect, execute: "carriesOut", closedWhy: null, does: { kind: "policy_cancel", cancels: "recovery", fails: doesFails }, fails } }; };
const NOTHING_WAITS = "Nothing of that kind is waiting, so there is nothing to cancel.";

test("a send whose change the chain would refuse says why in that change's words before any key signs, with a kept wallet or a wallet app", async () => {
  const read = (me) => ruleChange(me, "stopChange", { execute: "carriesOut" });
  const kept = at(PROP_PATH, { read, pending: WAITING_RECOVERY, reading: sendDoes(NOT_FOUND, NOT_FOUND) });
  await go(kept.S, kept.A, "Send it");
  assert.equal(described.length, 1);
  assert.ok(page(kept.S, kept.A).includes(`${NOTHING_WAITS} Nothing was signed.`), page(kept.S, kept.A));
  assert.doesNotMatch(page(kept.S, kept.A), /No shared wallet or proposal has that ID|would refuse this change now/);
  assert.doesNotMatch(page(kept.S, kept.A), CODE_NAME);
  assert.equal(kept.au.calls.length, 0, "the passkey never asked");
  assert.equal(submits().length, 0);
  const app = atApp(PROP_PATH, { read: () => read(X1), acct: () => acctOf(X1), pending: WAITING_RECOVERY, reading: sendDoes(NOT_FOUND, NOT_FOUND) });
  await go(app.S, app.A, "Send it with MetaMask");
  assert.ok(page(app.S, app.A).includes(`${NOTHING_WAITS} Nothing reached MetaMask.`), page(app.S, app.A));
  assert.doesNotMatch(page(app.S, app.A), /No shared wallet or proposal has that ID|would refuse this change now/);
  assert.equal(signedBy(app.w).length, 0);
  assert.equal(submits().length, 0);
  // `does` with no refusal of its own (the send's rule not met): the one
  // plain line, as before
  const RULE_NOT_MET = { code: "0x220d", name: "RULE_NOT_MET", detail: null };
  for (const nested of [null, NOT_FOUND]) {
    const plain = at(PROP_PATH, { read, pending: WAITING_RECOVERY, reading: sendDoes(RULE_NOT_MET, nested) });
    await go(plain.S, plain.A, "Send it");
    assert.match(page(plain.S, plain.A), /The chain would refuse this change now, so nothing was signed\./);
    assert.doesNotMatch(page(plain.S, plain.A), CODE_NAME);
    assert.equal(plain.au.calls.length, 0);
    const plainApp = atApp(PROP_PATH, { read: () => read(X1), acct: () => acctOf(X1), pending: WAITING_RECOVERY, reading: sendDoes(RULE_NOT_MET, nested) });
    await go(plainApp.S, plainApp.A, "Send it with MetaMask");
    assert.match(page(plainApp.S, plainApp.A), /The chain would refuse this change now\. Nothing reached MetaMask\./);
    assert.equal(signedBy(plainApp.w).length, 0);
    assert.equal(submits().length, 0);
  }
});

test("must fail on 0.31.7: a sent rule change reads as sent, never as paid", async () => {
  const { S, A } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { status: "carriedOut", takesApprovals: false, closedWhy: "carriedOut", execute: "closed" }) });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Status Sent /);
  assert.match(t, /It was sent: the waiting recovery stopped\./);
  assert.doesNotMatch(t, /Paid|paid/);
  assert.equal(PA.doneWords({ pair: { opType: OP.POLICY_SET, opVersion: 1, kind: "changeRules" } }), "It was sent: the shared wallet's new rules apply now, or after the wait if they are looser.");
});

// ---------------------------------------------------------------- close
test("must fail on 0.31.7: the wallet that proposed it closes it while no other member has approved: PROPOSAL_APPROVE opVersion 3, act CLOSE, under its rule for the approval", async () => {
  const { S, A, au, me } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), pending: WAITING_RECOVERY });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Your proposal Your wallet 0x[0-9a-f]{4}…[0-9a-f]{4} Your wallet proposed this, and no other member has approved it, so you can close it\. Closing cancels it, and your wallet can then propose again\. Close it\? This computer and your recovery code are needed\./);
  await go(S, A, "Close it");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.principal, req.nonceLane], [OP.APPROVE, 3, me, null, 8], "a stop's approval's lane");
  assert.deepEqual(req.body, { proposalId: PID, account: SH, opType: OP.CANCEL, opVersion: 1, action: { kind: 2, proposalId: Z }, expiresAt: String(NOW + 2 * DAY), act: ACT_CLOSE });
  assert.equal(au.calls.length, 1);
  assert.equal(submits().length, 1);
  assert.match(page(S, A), /Closing it was sent\. It closes once a block on the 6529 network has it\./);
  // its own approval doesn't stop it
  const x = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me, members: [{ address: me, approved: true, mark: "3", counts: true }, ...members0(me).slice(1)] }), pending: WAITING_RECOVERY });
  await ready(x.S, x.A);
  assert.equal(buttons(view(x.S, x.A), "Close it").length, 1);
});

test("must fail on 0.31.7: once another member has approved, even with an approval that no longer counts, it can't be closed, and the page says until when", async () => {
  const { S, A } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me, members: [members0(me)[0], { address: B1, approved: true, mark: "2", counts: false }, members0(me)[2]] }), pending: WAITING_RECOVERY });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Your wallet proposed this\. Another member has approved it, so it can't be closed\. It stays open until .+, and until then your wallet can't propose another change to this shared wallet\./);
  assert.equal(buttons(view(S, A), "Close it").length, 0);
  assert.equal(drafts().filter((b) => b.body && b.body.act === ACT_CLOSE).length, 0);
});

test("must fail on 0.31.7: a proposal another wallet made offers no close, and the node's reading of a close stops it before any key signs", async () => {
  let { S, A } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange"), pending: WAITING_RECOVERY });
  await ready(S, A);
  assert.doesNotMatch(page(S, A), /Your proposal|Close it/);
  for (const [reading, words] of [
    [(d) => ({ ...d, effect: { ...d.effect, fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 7 * 65536 } } }), /Another member has approved it, or this wallet didn't propose it, so it can't be closed\. Nothing was signed\./],
    [(d) => ({ ...d, effect: { ...d.effect, closedWhy: "expired", fails: { code: "0x2208", name: "PROPOSAL_CLOSED", detail: 65536 } } }), /It takes no approvals now, so there's nothing to close\. Nothing was signed\./],
    [(d) => ({ ...d, effect: { ...d.effect, act: "approve" } }), /This validator couldn't read it before signing, so nothing was signed\./],
    // refused at admission, with a close the effect reads as sound
    [(d) => ({ ...d, admission: { code: "0x2215", name: "APPROVAL_FORM", detail: 2 } }), /The chain would refuse this, so nothing was signed\./],
  ]) {
    const x = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), pending: WAITING_RECOVERY, reading });
    await go(x.S, x.A, "Close it");
    assert.match(page(x.S, x.A), words);
    assert.equal(x.au.calls.length, 0);
    assert.equal(submits().length, 0);
  }
});

// ---------------------------------------------------------------- as the identity
// The chain takes all three at principal zero or at an identity the
// signing wallet is in; the fee at the identity's principal comes from
// what is left in the identity itself when that covers the reservation,
// else from the wallet's own balance (chain-exec fees.rs `wallet_payer`).
const PRINCIPAL = "0x" + "1d".repeat(32);
const IDENT = { principalId: PRINCIPAL, kind: "person", status: "active", handle: "sample_proposer", wallets: [] };
// what is left in the identity, in identity.js's words for it (LEFT_NAME,
// "Paid from what's left in your identity")
const ID_FEE = /Fee: up to [0-9.]+ \$fake6529, from what's left in your identity if that covers it, else from this wallet's own balance\./;
const WALLET_FEE = /Fee: up to [0-9.]+ \$fake6529, from this wallet's own balance\./;
const pickAs = (S, A, t) => { const b = all(view(S, A), "button").find((x) => textOf(x).trim() === t); assert.ok(b, `a choice ${t}`); b.click(); };
const asWords = (label) => new RegExp(`${label} This wallet Your identity @sample_proposer`);

test("must fail on 0.31.7: a wallet in an identity sends as the identity once picked: PROPOSAL_EXECUTE opVersion 3 at the identity's principal, the fee's payers in the chain's order", async () => {
  const read = (me) => ruleChange(me, "stopChange", { execute: "carriesOut" });
  const { S, A, au, me } = at(PROP_PATH, { read, pending: WAITING_RECOVERY, ident: IDENT });
  const section = () => textOf(PA.sendSection(S, A, PID, S.rv.props[PID]));
  await ready(S, A);
  assert.match(section(), asWords("Send it as"));
  assert.match(section(), WALLET_FEE, "the wallet itself, by default");
  pickAs(S, A, "Your identity @sample_proposer");
  await ready(S, A);
  assert.match(section(), ID_FEE);
  await go(S, A, "Send it");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), lcx(req.principal), req.nonceLane], [OP.EXECUTE, 3, me, PRINCIPAL, 0]);
  assert.deepEqual(req.body, { proposalId: PID, opType: OP.CANCEL, opVersion: 1 });
  assert.equal(drafted[drafted.length - 1].typedData.message.header.principal, PRINCIPAL);
  assert.equal(described.length, 1, "the node read it first");
  assert.equal(au.calls.length, 1);
  assert.equal(submits().length, 1);
  // a draft at principal zero when the identity was picked: nothing signed
  let armed = false;
  const x = at(PROP_PATH, { read, pending: WAITING_RECOVERY, ident: IDENT, lie: (td) => { if (armed && td.message.header.principal === PRINCIPAL) td.message.header.principal = Z; } });
  await ready(x.S, x.A);
  pickAs(x.S, x.A, "Your identity @sample_proposer");
  await ready(x.S, x.A);
  armed = true;
  await go(x.S, x.A, "Send it");
  assert.match(page(x.S, x.A), /What your validator prepared isn't what you asked for/);
  assert.equal(x.au.calls.length, 0);
  assert.equal(submits().length, 0);
  // no identity, or one that is held: no choice, the wallet itself
  for (const ident of [undefined, { ...IDENT, status: "held" }]) {
    const y = at(PROP_PATH, { read, pending: WAITING_RECOVERY, ident });
    await ready(y.S, y.A);
    assert.doesNotMatch(page(y.S, y.A), /Send it as|Your identity/);
    assert.match(textOf(PA.sendSection(y.S, y.A, PID, y.S.rv.props[PID])), WALLET_FEE);
  }
});

test("must fail on 0.31.7: a stop is proposed as the active identity the wallet is in, with no choice: PROPOSAL_CREATE opVersion 2 at the identity's principal, under the wallet's own rule", async () => {
  const { S, A, au, me } = at(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT });
  await ready(S, A);
  assert.match(page(S, A), /It proposes as your identity @sample_proposer./);
  assert.doesNotMatch(page(S, A), /Propose as|This wallet Your identity/, "no choice of who proposes");
  assert.match(page(S, A), ID_FEE);
  assert.ok(drafts().length >= 1 && drafts().every((b) => lcx(b.principal) === PRINCIPAL), "the fee's draft is the identity's");
  await go(S, A, "Propose stopping it");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), lcx(req.principal), req.nonceLane], [OP.CREATE, 2, me, PRINCIPAL, 0]);
  assert.deepEqual(req.cosigners.map((c) => [c.signer, c.keyType]), [[CODE, 5]], "the wallet's rule for changing its rules, at either principal");
  assert.deepEqual(req.body, { account: SH, expiresAt: WAITING_RECOVERY.appliesAtMs, opType: OP.CANCEL, opVersion: 1, action: { kind: 2, proposalId: Z }, creatorIndices: [] });
  assert.equal(au.calls.length, 1);
  assert.equal(submits().length, 1);
  assert.match(page(S, A), /Your proposal was sent\./);
});

// The fee's payers at the identity, one sentence on every page that
// proposes a change of a shared wallet's rules: the new-rules page's
// (ruleproposal.js IDENTITY_PAYS).
test("must fail on 0.31.7: a stop proposed as the identity, with a kept wallet or a wallet app, says who pays in the new-rules page's words", async () => {
  assert.equal(RP.IDENTITY_PAYS, "from what's left in your identity if that covers it, else from this wallet's own balance");
  const kept = at(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT });
  await ready(kept.S, kept.A);
  assert.ok(page(kept.S, kept.A).includes(`, ${RP.IDENTITY_PAYS}.`), page(kept.S, kept.A));
  const app = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT });
  await ready(app.S, app.A);
  assert.ok(page(app.S, app.A).includes(`, ${RP.IDENTITY_PAYS}.`), page(app.S, app.A));
});

test("must fail on 0.31.7: a recovery is proposed as the active identity too; while the identity isn't read, or the node can't say, nothing is drafted; a wallet in a held identity proposes at principal zero", async () => {
  let { S, A, au, me } = at(RECOVERY_PATH, { ident: IDENT });
  await ready(S, A);
  let main = view(S, A);
  typeIn(main, "Member 1", X1);
  typeIn(main, "Member 2", X2);
  main = view(S, A);
  all(main, "button").find((b) => b.getAttribute("aria-label") === "Remove member 3").click();
  await ready(S, A);
  assert.match(page(S, A), /Propose this recovery\? This computer and your recovery code are needed\. It proposes as your identity @sample_proposer\./);
  assert.match(page(S, A), ID_FEE);
  await go(S, A, "Propose this recovery");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), lcx(req.principal), req.nonceLane], [OP.CREATE, 2, me, PRINCIPAL, 0]);
  assert.deepEqual(req.body, { account: SH, expiresAt: String(NOW + 7 * DAY), opType: OP.RECOVERY, opVersion: 1, action: recoveryBody, creatorIndices: [] });
  assert.equal(au.calls.length, 1);
  assert.equal(submits().length, 1);
  // the identity not read yet, or the node can't say: no draft, no button
  for (const [ident, words] of [["hang", /Checking which identity this wallet is in…/], ["fail", /This validator didn't say which identity this wallet is in, so nothing is offered to sign\. It asks again in a moment\./]]) {
    ({ S, A, au } = at(STOP_PATH, { pending: WAITING_RECOVERY, ident }));
    await ready(S, A);
    assert.match(page(S, A), words);
    assert.doesNotMatch(page(S, A), /Fee:/);
    assert.equal(buttons(view(S, A), "Propose stopping it").length, 0);
    assert.equal(drafts().length, 0, "nothing drafted");
  }
  // a held identity: the wallet itself at principal zero
  ({ S, A, au, me } = at(STOP_PATH, { pending: WAITING_RECOVERY, ident: { ...IDENT, status: "held" } }));
  await ready(S, A);
  assert.doesNotMatch(page(S, A), /Your identity|It proposes as/);
  assert.match(page(S, A), FEE);
  await go(S, A, "Propose stopping it");
  assert.ok(pressed().length >= 1 && pressed().every((r) => r.principal === null), "principal zero");
  assert.equal(submits().length, 1);
  // an identity read whose principal isn't one: the wallet itself
  ({ S, A } = at(STOP_PATH, { pending: WAITING_RECOVERY, ident: { ...IDENT, principalId: "0x1d" } }));
  await ready(S, A);
  assert.doesNotMatch(page(S, A), /It proposes as/);
  assert.ok(drafts().length >= 1 && drafts().every((b) => b.principal === null), "principal zero");
});

test("must fail on 0.31.7: a close as the identity: PROPOSAL_APPROVE opVersion 3, act CLOSE, at the identity's principal", async () => {
  const { S, A, au, me } = at(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), pending: WAITING_RECOVERY, ident: IDENT });
  const section = () => textOf(PA.closeSection(S, A, PID, S.rv.props[PID]));
  await ready(S, A);
  assert.match(section(), asWords("Close it as"));
  assert.match(section(), WALLET_FEE, "the wallet itself, by default");
  pickAs(S, A, "Your identity @sample_proposer");
  await ready(S, A);
  assert.match(section(), ID_FEE);
  await go(S, A, "Close it");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), lcx(req.principal), req.nonceLane, req.body.act], [OP.APPROVE, 3, me, PRINCIPAL, 8, ACT_CLOSE]);
  assert.equal(au.calls.length, 1);
  assert.equal(submits().length, 1);
  assert.match(page(S, A), /Closing it was sent\./);
});

// ---------------------------------------------------------------- the templates
test("the page's operations and act are chain-tx's", () => {
  assert.equal(PA.closeBody(PID, ruleChange(B1, "stopChange")).act, ACT_CLOSE, "proposal_actions.rs ACT_CLOSE");
  assert.deepEqual([PA.POLICY_SET_OP, PA.RECOVERY_OP, PA.CANCEL_OP], [OP.POLICY_SET, OP.RECOVERY, OP.CANCEL]);
  assert.deepEqual([VERSION.CREATE, VERSION.APPROVE, VERSION.EXECUTE], [2, 3, 3]);
  assert.match(SRC, /pub const PAIR_POLICY_CANCEL: Pair = \(code::POLICY_CANCEL, 1\);/);
  assert.match(SRC, /pub const PAIR_RECOVERY_START: Pair = \(code::RECOVERY_START, 1\);/);
  // a proposal's ID: ObjectId(txId, 0, PROPOSAL)
  assert.match(readFileSync(new URL("../../chain-tx/src/ids.rs", import.meta.url), "utf8"), /pub const PROPOSAL: u16 = 0x010B;/);
  const tx = "0x" + "12".repeat(32);
  assert.equal(PA.proposalIdOf(tx), FIX.objectId(tx, 0, 0x010b));
  // the fake node's types: chain-tx's fields, the action struct by its pair
  assert.deepEqual(CREATE_BODY.map(([n]) => n), ["account", "expiresAt", "opType", "opVersion", "action", "creatorIndices"]);
  assert.deepEqual(EXECUTE_BODY, [["proposalId", "bytes32"], ["opType", "uint16"], ["opVersion", "uint16"]]);
  assert.equal(namesOf(OP.CANCEL).create, "ProposalCreate2PolicyCancel");
  assert.equal(namesOf(OP.RECOVERY).action, "RecoveryStartBody");
});

// ---------------------------------------------------------------- a wallet app in the browser
// A wallet a wallet app in the browser holds (MetaMask), with no signing
// rules of its own, takes the same four steps through the browser's
// signing path (rules.js signFirst): the fee drafted and shown first, the
// draft checked whole, the node's reading before the wallet signs, and the
// wallet asked once to sign the page's own typed data. This computer keeps
// no 6529 wallet here.
const MM = "0x7a3f00000000000000000000000000000000c91e";
const TXSIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1c";
function walletApp(account) {
  const w = { calls: [], account, info: { name: "MetaMask", uuid: "MetaMask" } };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : TXSIG; } };
  return w;
}
const signedBy = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
// The page at `path` with MetaMask's wallet MM connected (`o.connected`
// false: none yet), a member of the shared wallet unless `o.acct` and
// `o.read` say otherwise. `o.ownRules`: MM has signing rules of its own.
function atApp(path, o = {}) {
  const me = MM;
  store.clear();
  tab.clear();
  const p = o.read ? o.read(me) : null;
  serve(me, o.ownRules ? WR.twoSignerPolicy([me], CODE) : null, { ...o, app: true, rows: o.rows ? o.rows(me) : [] });
  const acct = o.acct ? o.acct(me) : acctOf(me);
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops: o.ops || OPS, tx: {} }, rulesPreMs: 0, path,
    rv: { shared: { [SH]: { ...acct, pending: o.pending || null } }, wallets: {}, props: p ? { [PID]: p } : {} } };
  WL.resetWallet(S);
  const w = walletApp(me);
  const on = o.connected !== false;
  S.rf = { wallet: on ? w : null, account: on ? me : null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(x) { A.went = x; }, flash() {} };
  return { S, A, w, me, p };
}
const sawDraft = (b, op, v) => opNo(b.opType) === op && Number(b.opVersion) === v;

test("must fail on 0.31.7: a wallet app's member wallet proposes a stop through the browser's signing path: PROPOSAL_CREATE opVersion 2 at principal zero, the fee shown first, the node's reading before the wallet signs", async () => {
  const { S, A, w, me } = atApp(STOP_PATH, { pending: WAITING_RECOVERY });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Propose with a wallet app in your browser M MetaMask 0x7a3f…c91e Connect another Approvals stay open until .+, when the recovery would apply\. Propose stopping the waiting recovery\?/);
  assert.match(t, FEE, "the fee, from the wallet's own balance, before anything is offered to sign");
  assert.ok(drafts().length >= 1 && drafts().every((b) => sawDraft(b, OP.CREATE, 2)), "the fee's draft");
  assert.equal(signedBy(w).length, 0);
  await go(S, A, "Propose stopping it with MetaMask");
  const reqs = pressed();
  assert.ok(reqs.length >= 1);
  for (const req of reqs) {
    assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.principal, req.nonceLane || 0], ["PROPOSAL_CREATE", 2, me, null, 0], "PROPOSAL_CREATE at opVersion 2, the wallet app's wallet at entry 0, principal zero, line 0");
    assert.deepEqual(req.body, { account: SH, expiresAt: WAITING_RECOVERY.appliesAtMs, opType: OP.CANCEL, opVersion: 1, action: { kind: 2, proposalId: Z }, creatorIndices: [] });
  }
  assert.equal(described[0].entry0Key, me, "the node read it first, for this wallet");
  assert.equal(described[0].signatures.length, 0, "before any signature");
  const [typed] = signedBy(w);
  assert.equal(signedBy(w).length, 1, "the wallet asked once");
  assert.equal(typed.primaryType, namesOf(OP.CANCEL).create);
  assert.deepEqual(typed.message.body.creatorIndices, []);
  assert.equal(C.eip712Digest(typed), drafted[drafted.length - 1].txId, "the page's typed data is the draft's");
  assert.equal(submits().length, 1);
  assert.equal(A.went, STOP_PATH, "the screen stays");
  const main = view(S, A);
  assert.match(textOf(main), /Your proposal was sent\. Members can approve it once a block on the 6529 network has it\./);
  const id = FIX.objectId(drafted[drafted.length - 1].txId, 0, 0x010b);
  assert.deepEqual(links(main).filter(([x]) => x === "Open the proposal"), [["Open the proposal", `/proposal/${id}`]]);
  assert.equal(buttons(main, "Propose stopping it with MetaMask").length, 0, "held: a second press can't propose another");
});

test("must fail on 0.31.7: a wallet app's member wallet proposes a recovery from the shared wallet's form: PROPOSAL_CREATE opVersion 2 with the new rules as its action", async () => {
  const { S, A, w, me } = atApp(RECOVERY_PATH);
  await ready(S, A);
  let main = view(S, A);
  typeIn(main, "Member 1", X1);
  typeIn(main, "Member 2", X2);
  main = view(S, A);
  all(main, "button").find((b) => b.getAttribute("aria-label") === "Remove member 3").click();
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Propose with a wallet app in your browser M MetaMask 0x7a3f…c91e Connect another Propose this recovery\?/);
  assert.match(t, FEE);
  await go(S, A, "Propose this recovery with MetaMask");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.principal], ["PROPOSAL_CREATE", 2, me, null]);
  assert.deepEqual(req.body, { account: SH, expiresAt: String(NOW + 7 * DAY), opType: OP.RECOVERY, opVersion: 1, action: recoveryBody, creatorIndices: [] });
  assert.deepEqual(signedBy(w).map((x) => x.primaryType), [namesOf(OP.RECOVERY).create]);
  assert.equal(submits().length, 1);
  assert.match(page(S, A), /Your proposal was sent\./);
});

test("must fail on 0.31.7: any wallet app's wallet sends a stop whose rule is met, member or not: PROPOSAL_EXECUTE opVersion 3 at principal zero", async () => {
  const { S, A, w, me } = atApp(PROP_PATH, { read: () => ruleChange(X1, "stopChange", { execute: "carriesOut" }), acct: () => acctOf(X1), pending: WAITING_RECOVERY });
  await ready(S, A);
  const t = page(S, A);
  // the page's one section for a wallet app: the wallet shown once, with
  // why it can't approve, then what sending does, said once (no kept
  // wallet's section says it)
  assert.match(t, /With a wallet app in your browser M MetaMask 0x7a3f…c91e Not a member of this shared wallet, so it can't approve this\. Connect another 0x7a3f…c91e isn't in an identity\. Approving is done by a wallet of an identity, which pays the fee\. Sending it stops the waiting recovery at once\. The shared wallet keeps the rules it has\. Send it now\?/, "what sending does, said once: no kept wallet's section says it");
  assert.equal(buttons(view(S, A), "Connect another").length, 1, "the wallet shown once");
  assert.equal(t.match(/Sending it stops the waiting recovery at once/g).length, 1);
  assert.match(t, FEE);
  assert.doesNotMatch(t, /Close it/, "it didn't propose this");
  await go(S, A, "Send it with MetaMask");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.principal, req.nonceLane || 0], ["PROPOSAL_EXECUTE", 3, me, null, 0]);
  assert.deepEqual(req.body, { proposalId: PID, opType: OP.CANCEL, opVersion: 1 });
  assert.deepEqual(signedBy(w).map((x) => x.primaryType), ["ProposalExecute3"]);
  assert.equal(submits().length, 1);
  assert.equal(A.went, PROP_PATH);
  assert.match(page(S, A), /Sent\. The waiting recovery stops once a block on the 6529 network has it\./);
  assert.equal(buttons(view(S, A), "Send it with MetaMask").length, 0, "held");
  // a stop with nothing of its kind waiting: the chain would still charge
  // its fee, so it isn't offered
  const z = atApp(PROP_PATH, { read: () => ruleChange(X1, "stopChange", { execute: "carriesOut" }), acct: () => acctOf(X1) });
  await ready(z.S, z.A);
  assert.match(page(z.S, z.A), /No recovery of this shared wallet is waiting now, so sending this stop would do nothing and the chain would still charge its fee\. It isn't offered\./);
  assert.equal(buttons(view(z.S, z.A), "Send it with MetaMask").length, 0);
  assert.equal(drafts().length, 0);
  // a chain without PROPOSAL_EXECUTE at opVersion 3: no send offered
  const ops = { ...OPS, ops: OPS.ops.filter((x) => !(x.name === "PROPOSAL_EXECUTE" && x.opVersion === 3)) };
  const y = atApp(PROP_PATH, { read: () => ruleChange(X1, "stopChange", { execute: "carriesOut" }), acct: () => acctOf(X1), pending: WAITING_RECOVERY, ops });
  await ready(y.S, y.A);
  assert.doesNotMatch(page(y.S, y.A), /Send it now\?/);
  assert.equal(buttons(view(y.S, y.A), "Send it with MetaMask").length, 0);
  assert.equal(drafts().filter((b) => sawDraft(b, OP.EXECUTE, 3)).length, 0);
});

test("must fail on 0.31.7: the wallet app's wallet that proposed it closes it while no other member has approved: PROPOSAL_APPROVE opVersion 3, act CLOSE, on line 0", async () => {
  const { S, A, w, me } = atApp(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), pending: WAITING_RECOVERY });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /This wallet proposed this, and no other member has approved it, so you can close it\. Closing cancels it, and this wallet can then propose again\. Close it\?/);
  assert.match(t, FEE);
  await go(S, A, "Close it with MetaMask");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.principal, req.nonceLane || 0], ["PROPOSAL_APPROVE", 3, me, null, 0], "no line kept for safety: the wallet has no rules of its own");
  assert.deepEqual(req.body, { proposalId: PID, account: SH, opType: OP.CANCEL, opVersion: 1, action: { kind: 2, proposalId: Z }, expiresAt: String(NOW + 2 * DAY), act: ACT_CLOSE });
  assert.deepEqual(signedBy(w).map((x) => x.primaryType), [namesOf(OP.CANCEL).approve]);
  assert.equal(signedBy(w)[0].message.body.act, ACT_CLOSE);
  assert.equal(submits().length, 1);
  assert.match(page(S, A), /Closing it was sent\. It closes once a block on the 6529 network has it\./);
  // once another member has approved, it says why it stays open
  const x = atApp(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me, members: [members0(me)[0], { address: B1, approved: true, mark: "2", counts: true }, members0(me)[2]] }), pending: WAITING_RECOVERY });
  await ready(x.S, x.A);
  assert.match(page(x.S, x.A), /This wallet proposed this\. Another member has approved it, so it can't be closed\. It stays open until .+, and until then this wallet can't propose another change to this shared wallet\./);
  assert.equal(drafts().filter((b) => b.body && b.body.act === ACT_CLOSE).length, 0);
  // another's proposal, its rule not met: neither step, said so in the
  // page's one section for a wallet app
  const y = atApp(PROP_PATH, { read: (me) => ruleChange(me, "stopChange"), pending: WAITING_RECOVERY });
  await ready(y.S, y.A);
  const u = page(y.S, y.A);
  assert.match(u, /With a wallet app in your browser M MetaMask 0x7a3f…c91e A member that hasn't approved yet\. Connect another 0x7a3f…c91e isn't in an identity\. Approving is done by a wallet of an identity, which pays the fee\. To approve, switch in MetaMask to one that is\. This wallet didn't propose this, so it can't close it\. Once its rule is met, any wallet can send it\. Back$/);
  assert.equal(u.match(/didn't propose this/g).length, 1);
  assert.equal(drafts().length, 0);
});

test("must fail on 0.31.7: with another section connecting the wallet ({ connect: false }), the wallet app's steps draw their cards alone: nothing until a wallet is connected, nothing for a wallet with no step, only the send for a stop whose rule is met", async () => {
  const quiet = /With a wallet app in your browser|Connect a wallet|Connect another|didn't propose this/;
  // not connected: nothing at all
  let x = atApp(PROP_PATH, { read: () => ruleChange(X1, "stopChange", { execute: "carriesOut" }), acct: () => acctOf(X1), pending: WAITING_RECOVERY, connected: false });
  await ready(x.S, x.A);
  assert.equal(PA.appSteps(x.S, x.A, PID, x.S.rv.props[PID], { connect: false }), null);
  assert.match(textOf(PA.appSteps(x.S, x.A, PID, x.S.rv.props[PID])), /Connect a wallet from a wallet app in your browser/, "its own section says it");
  // connected, a wallet that didn't propose it, its rule not met: no step, no words
  x = atApp(PROP_PATH, { read: () => ruleChange(X1, "stopChange"), acct: () => acctOf(X1), pending: WAITING_RECOVERY });
  await ready(x.S, x.A);
  assert.equal(PA.appSteps(x.S, x.A, PID, x.S.rv.props[PID], { connect: false }), null);
  assert.match(textOf(PA.appSteps(x.S, x.A, PID, x.S.rv.props[PID])), /This wallet didn't propose this, so it can't close it\./, "its own section says it");
  // connected, a stop whose rule is met: the send card alone
  x = atApp(PROP_PATH, { read: () => ruleChange(X1, "stopChange", { execute: "carriesOut" }), acct: () => acctOf(X1), pending: WAITING_RECOVERY });
  await ready(x.S, x.A);
  const el = PA.appSteps(x.S, x.A, PID, x.S.rv.props[PID], { connect: false });
  const t = textOf(el);
  assert.doesNotMatch(t, quiet);
  assert.match(t, /Send it now\?/);
  assert.deepEqual(all(el, "button").map((b) => textOf(b).trim()), ["Send it with MetaMask"]);
});

test("a rule change's page draws one section for a wallet app: one connect prompt, the wallet shown once, a wallet in no identity told only that approving needs one, and the send reachable when the node gives no approval terms", async () => {
  const read = () => ruleChange(X1, "stopChange", { execute: "carriesOut" });
  const count = (t, re) => (t.match(re) || []).length;
  const heads = (main) => all(main, "h2").filter((e) => textOf(e).trim() === "With a wallet app in your browser").length;
  // no wallet connected: one section, one connect prompt, which names the
  // send and the close as well as the approval
  let x = atApp(PROP_PATH, { read, acct: () => acctOf(X1), pending: WAITING_RECOVERY, connected: false });
  await ready(x.S, x.A);
  let main = view(x.S, x.A);
  let t = textOf(main);
  assert.equal(heads(main), 1, "one section");
  assert.equal(count(t, /from a wallet app in your browser/g), 1, "one connect prompt");
  assert.match(t, /With a wallet app in your browser Connect the member wallet you approve with, from a wallet app in your browser\. A wallet with signing rules of its own approves with its own keys, on the computer that keeps them\. Once its rule is met, any wallet can send it here\. The wallet that proposed it can close it while no other member has approved it\./);
  // connected: the wallet shown once, its send in the same section
  x = atApp(PROP_PATH, { read, acct: () => acctOf(X1), pending: WAITING_RECOVERY });
  await ready(x.S, x.A);
  main = view(x.S, x.A);
  t = textOf(main);
  assert.equal(heads(main), 1, "one section");
  assert.equal(buttons(main, "Connect another").length, 1, "the wallet shown once");
  assert.equal(count(t, /M MetaMask 0x7a3f…c91e/g), 1);
  assert.equal(buttons(main, "Send it with MetaMask").length, 1);
  // a wallet in no identity sends at principal zero: only approving needs
  // an identity
  assert.doesNotMatch(t, /sending are done by a wallet of an identity/);
  assert.match(t, /0x7a3f…c91e isn't in an identity\. Approving is done by a wallet of an identity, which pays the fee\. Sending it stops/);
  assert.doesNotMatch(t, /To approve, switch/);
  // the node gives no approval terms: nothing is approved here, and the
  // send and the close connect the wallet themselves
  const bare = () => { const p = read(); delete p.approve; return p; };
  x = atApp(PROP_PATH, { read: bare, acct: () => acctOf(X1), pending: WAITING_RECOVERY, connected: false });
  await ready(x.S, x.A);
  main = view(x.S, x.A);
  t = textOf(main);
  assert.equal(heads(main), 1);
  assert.equal(count(t, /from a wallet app in your browser/g), 1);
  assert.match(t, /With a wallet app in your browser Connect a wallet from a wallet app in your browser, such as MetaMask, to send this once its rule is met, or to close it if that wallet proposed it\./);
  x = atApp(PROP_PATH, { read: bare, acct: () => acctOf(X1), pending: WAITING_RECOVERY });
  await ready(x.S, x.A);
  main = view(x.S, x.A);
  assert.equal(heads(main), 1);
  assert.equal(buttons(main, "Connect another").length, 1);
  assert.equal(buttons(main, "Send it with MetaMask").length, 1, "its send stays reachable");
  assert.equal(buttons(main, "Approve").length, 0);
});

test("must fail on 0.31.7: who a wallet app's wallet is: not connected, not a member, with rules of its own, or with a proposal open: nothing is drafted", async () => {
  let { S, A } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, connected: false });
  await ready(S, A);
  assert.match(page(S, A), /Propose with a wallet app in your browser Connect a member's wallet from a wallet app in your browser, such as MetaMask\. A wallet with signing rules of its own proposes with its own keys, on the computer that keeps them\./);
  assert.equal(drafts().length, 0);
  ({ S, A } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, acct: () => acctOf(null, { members: [X1, B1, C1] }) }));
  await ready(S, A);
  assert.match(page(S, A), /This wallet isn't a member of this shared wallet, so it can't propose\. Connect a member's wallet\./);
  assert.equal(drafts().length, 0);
  ({ S, A } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ownRules: true }));
  await ready(S, A);
  assert.match(page(S, A), /This wallet has signing rules of its own, so it signs this with its own keys, on the computer that keeps them\./);
  assert.equal(drafts().length, 0);
  ({ S, A } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, rows: (me) => [row(STOP_ID, "recovery", { creator: { member: true, address: me } })] }));
  await ready(S, A);
  const main = view(S, A);
  assert.match(textOf(main), /This wallet already has an open proposal for this shared wallet, and a member can have one open at a time\. Open it\./);
  assert.deepEqual(links(main).filter(([x]) => x === "Open it"), [["Open it", `/proposal/${STOP_ID}`]]);
  assert.equal(drafts().length, 0);
});

test("must fail on 0.31.7: the node's reading stops a wallet app's step before the wallet signs: rules of its own, an unsaid answer, a refusal, or a close the chain would refuse", async () => {
  for (const [reading, words] of [
    [(d) => ({ ...d, walletPolicy: true }), /This wallet has signing rules of its own, so it signs this with its own keys, on the computer that keeps them\. Nothing reached MetaMask\./],
    [(d) => ({ ...d, walletPolicy: undefined }), /This validator didn't say whether this wallet has signing rules of its own\. Nothing reached MetaMask\./],
    [(d) => ({ ...d, admission: { code: "0x0103", words: "no" } }), /The chain's rules would refuse this change as it stands\. Nothing reached MetaMask\./],
  ]) {
    const x = atApp(STOP_PATH, { pending: WAITING_RECOVERY, reading });
    await go(x.S, x.A, "Propose stopping it with MetaMask");
    assert.match(page(x.S, x.A), words);
    assert.equal(signedBy(x.w).length, 0);
    assert.equal(submits().length, 0);
  }
  for (const [reading, words] of [
    [(d) => ({ ...d, effect: { ...d.effect, fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 7 * 65536 } } }), /Another member has approved it, or this wallet didn't propose it, so it can't be closed\. Nothing reached MetaMask\./],
    [(d) => ({ ...d, effect: { ...d.effect, act: "approve" } }), /This validator couldn't read the close before signing\. Nothing reached MetaMask\./],
  ]) {
    const x = atApp(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), pending: WAITING_RECOVERY, reading });
    await go(x.S, x.A, "Close it with MetaMask");
    assert.match(page(x.S, x.A), words);
    assert.equal(signedBy(x.w).length, 0);
    assert.equal(submits().length, 0);
  }
});

test("must fail on 0.31.7: a wallet app's step is held to its draft: another body, a fee above the one shown, or no fee: nothing is signed", async () => {
  // the draft at the press says another stop than the one asked
  let x = atApp(STOP_PATH, { pending: WAITING_RECOVERY, lieFrom: 1, lie: (t) => { t.message.body.action.kind = 1; } });
  await go(x.S, x.A, "Propose stopping it with MetaMask");
  assert.match(page(x.S, x.A), /Your validator prepared something other than what you asked for\. Nothing was signed\./);
  assert.match(String(x.S.pa.flows[`app:stop:${SH}:2:${MM}`].why), /its body isn't the one you chose/, "the reason, under Details");
  assert.equal(signedBy(x.w).length, 0);
  assert.equal(submits().length, 0);
  // fees went up after the card showed one
  x = atApp(PROP_PATH, { read: () => ruleChange(X1, "stopChange", { execute: "carriesOut" }), acct: () => acctOf(X1), pending: WAITING_RECOVERY, fee: (n) => (n >= 1 ? [2n, 1n] : [1n, 1n]) });
  await go(x.S, x.A, "Send it with MetaMask");
  const n = drafts().length;
  assert.match(page(x.S, x.A), /Fees went up while you filled this in\./);
  assert.equal(signedBy(x.w).length, 0);
  assert.equal(submits().length, 0);
  // the card drafts its fee again, and offers it at the new one
  await ready(x.S, x.A);
  assert.ok(drafts().length > n, "the fee drafted again after the stop");
  assert.equal(buttons(view(x.S, x.A), "Send it with MetaMask").length, 1);
  // no fee: nothing offered
  x = atApp(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), pending: WAITING_RECOVERY, draftFail: true });
  await ready(x.S, x.A);
  assert.match(page(x.S, x.A), /This validator couldn't work out the fee, so nothing is offered to sign\./);
  assert.equal(buttons(view(x.S, x.A), "Close it with MetaMask").length, 0);
  // the fee's own draft says another stop: no fee shown, nothing offered
  x = atApp(STOP_PATH, { pending: WAITING_RECOVERY, lie: (t) => { t.message.body.action.kind = 1; } });
  await ready(x.S, x.A);
  assert.match(page(x.S, x.A), /This validator couldn't work out the fee, so nothing is offered to sign\./);
  assert.equal(buttons(view(x.S, x.A), "Propose stopping it with MetaMask").length, 0);
});

test("must fail on 0.31.7: a wallet app's wallet in an identity sends as the identity once picked, and stops when the identity's rules need more than its signature", async () => {
  const read = () => ruleChange(X1, "stopChange", { execute: "carriesOut" });
  let { S, A, w } = atApp(PROP_PATH, { read, acct: () => acctOf(X1), pending: WAITING_RECOVERY, ident: IDENT });
  await ready(S, A);
  assert.match(page(S, A), asWords("Send it as"));
  assert.match(page(S, A), WALLET_FEE, "the wallet by default");
  pickAs(S, A, `Your identity @${IDENT.handle}`);
  await ready(S, A);
  assert.match(page(S, A), ID_FEE);
  await go(S, A, "Send it with MetaMask");
  const reqs = pressed();
  assert.ok(reqs.length >= 1 && reqs.every((r) => lcx(r.principal) === PRINCIPAL), "at the identity's principal");
  assert.equal(signedBy(w)[0].message.header.principal, PRINCIPAL);
  assert.equal(submits().length, 1);
  // the identity's rules need two signatures: a proposal's step can't take
  // another afterwards, so nothing reaches the wallet
  const more = (d) => (lcx(d.header && d.header.principal) === PRINCIPAL ? { ...d, rule: { kind: "rule", class: "policy", entry0Member: true, fewestMore: 2, members: [{ index: 0, address: MM, signed: false, helps: true, entry0: true, bound: true }] } } : d);
  ({ S, A, w } = atApp(PROP_PATH, { read, acct: () => acctOf(X1), pending: WAITING_RECOVERY, ident: IDENT, reading: more }));
  await ready(S, A);
  pickAs(S, A, `Your identity @${IDENT.handle}`);
  await go(S, A, "Send it with MetaMask");
  assert.match(page(S, A), /Your identity's rules need more than this wallet's signature for this, and a proposal's step can't be signed by others afterwards\. Choose “This wallet” above instead\. Nothing reached MetaMask\./);
  assert.equal(signedBy(w).length, 0);
  assert.equal(submits().length, 0);
});

test("must fail on 0.31.7: a wallet app's wallet in an active identity proposes as the identity with no choice, and closes as it once picked", async () => {
  let { S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT });
  await ready(S, A);
  assert.match(page(S, A), /Propose stopping the waiting recovery\? It proposes as your identity @sample_proposer\./);
  assert.doesNotMatch(page(S, A), /Propose as|This wallet Your identity/, "no choice of who proposes");
  assert.match(page(S, A), ID_FEE);
  assert.ok(drafts().length >= 1 && drafts().every((b) => lcx(b.principal) === PRINCIPAL), "the fee's draft is the identity's");
  await go(S, A, "Propose stopping it with MetaMask");
  assert.ok(pressed().length >= 1 && pressed().every((r) => lcx(r.principal) === PRINCIPAL), "at the identity's principal");
  assert.equal(signedBy(w)[0].message.header.principal, PRINCIPAL);
  assert.deepEqual(signedBy(w)[0].message.body.creatorIndices, []);
  assert.equal(submits().length, 1);
  ({ S, A, w } = atApp(PROP_PATH, { read: (me) => ruleChange(me, "stopChange", { creator: me }), pending: WAITING_RECOVERY, ident: IDENT }));
  await ready(S, A);
  assert.match(page(S, A), asWords("Close it as"));
  pickAs(S, A, `Your identity @${IDENT.handle}`);
  await go(S, A, "Close it with MetaMask");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.principal), req.nonceLane || 0, req.body.act], ["PROPOSAL_APPROVE", 3, PRINCIPAL, 0, ACT_CLOSE]);
  assert.equal(signedBy(w)[0].message.header.principal, PRINCIPAL);
  assert.equal(submits().length, 1);
});

test("must fail on 0.31.7: a wallet app's proposal waits for the identity's read, and stops when the identity's rules need more than its signature; a held identity proposes at principal zero", async () => {
  for (const [ident, words] of [["hang", /Checking which identity this wallet is in…/], ["fail", /This validator didn't say which identity this wallet is in, so nothing is offered to sign\. It asks again in a moment\./]]) {
    const { S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident });
    await ready(S, A);
    assert.match(page(S, A), words);
    assert.doesNotMatch(page(S, A), /Fee:/);
    assert.equal(buttons(view(S, A), "Propose stopping it with MetaMask").length, 0);
    assert.equal(drafts().length, 0, "nothing drafted");
    assert.equal(signedBy(w).length, 0);
  }
  // the identity's rules need two signatures: a proposal can't take
  // another afterwards, and it has no other choice of who proposes
  const more = (d) => (lcx(d.header && d.header.principal) === PRINCIPAL ? { ...d, rule: { kind: "rule", class: "policy", entry0Member: true, fewestMore: 2, members: [{ index: 0, address: MM, signed: false, helps: true, entry0: true, bound: true }] } } : d);
  let { S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT, reading: more });
  await go(S, A, "Propose stopping it with MetaMask");
  assert.match(page(S, A), /Your identity's rules need more than this wallet's signature to propose this, and no one can add a signature to a proposal afterwards, so this wallet can't propose it\. Nothing reached MetaMask\./);
  assert.doesNotMatch(page(S, A), /Choose “This wallet”/);
  assert.equal(signedBy(w).length, 0);
  assert.equal(submits().length, 0);
  // a held identity: the wallet itself at principal zero
  ({ S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: { ...IDENT, status: "held" } }));
  await ready(S, A);
  assert.doesNotMatch(page(S, A), /Your identity|It proposes as/);
  assert.match(page(S, A), FEE);
  await go(S, A, "Propose stopping it with MetaMask");
  assert.ok(pressed().length >= 1 && pressed().every((r) => r.principal === null), "principal zero");
  assert.equal(signedBy(w)[0].message.header.principal, Z);
  assert.equal(submits().length, 1);
});

test("must fail on 0.31.7: a reading whose rule this wallet's signature alone meets (fewestMore 1) lets a wallet app's wallet propose as its identity", async () => {
  // fewestMore counts entry 0 while it is unsigned (chain-api policy.rs), so
  // 1 is this wallet's own signature
  const one = (d) => (lcx(d.header && d.header.principal) === PRINCIPAL ? { ...d, rule: { kind: "rule", class: "policy", entry0Member: true, fewestMore: 1, members: [{ index: 0, address: MM, signed: false, helps: true, entry0: true, bound: true }] } } : d);
  const { S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT, reading: one });
  await go(S, A, "Propose stopping it with MetaMask");
  assert.ok(described.length >= 1, "the node read it first");
  assert.doesNotMatch(page(S, A), /need more than this wallet's signature/);
  assert.equal(signedBy(w).length, 1, "the wallet was asked to sign");
  assert.equal(signedBy(w)[0].message.header.principal, PRINCIPAL);
  assert.equal(submits().length, 1);
  // a reading that says nothing of whether this wallet is in the rule, with
  // this wallet its member: only a reading that says it isn't stops it
  const unsaid = (d) => (lcx(d.header && d.header.principal) === PRINCIPAL ? { ...d, rule: { kind: "rule", class: "policy", fewestMore: 1, members: [{ index: 0, address: MM, signed: false, helps: true, bound: true }] } } : d);
  const u = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT, reading: unsaid });
  await go(u.S, u.A, "Propose stopping it with MetaMask");
  assert.doesNotMatch(page(u.S, u.A), /isn't in your identity's rule/);
  assert.equal(signedBy(u.w).length, 1, "no entry0Member: the wallet was asked to sign");
});

test("must fail on 0.31.7: a reading that doesn't say whether this wallet is entry 0's member, with more than one signature needed, stops a wallet app's proposal and send before the wallet signs", async () => {
  // no entry0Member at all: fewestMore alone says one signature isn't enough
  const more = (d) => (lcx(d.header && d.header.principal) === PRINCIPAL ? { ...d, rule: { kind: "rule", class: "policy", fewestMore: 2, members: [{ index: 0, address: MM, signed: false, helps: true, bound: true }] } } : d);
  let { S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT, reading: more });
  await go(S, A, "Propose stopping it with MetaMask");
  assert.equal(described.length, 1, "the node read it");
  assert.match(page(S, A), /Your identity's rules need more than this wallet's signature to propose this, and no one can add a signature to a proposal afterwards, so this wallet can't propose it\. Nothing reached MetaMask\./);
  assert.equal(signedBy(w).length, 0, "nothing signed");
  assert.equal(submits().length, 0, "nothing sent");
  // a send picked as the identity, read the same way
  const read = () => ruleChange(X1, "stopChange", { execute: "carriesOut" });
  ({ S, A, w } = atApp(PROP_PATH, { read, acct: () => acctOf(X1), pending: WAITING_RECOVERY, ident: IDENT, reading: more }));
  await ready(S, A);
  pickAs(S, A, `Your identity @${IDENT.handle}`);
  await go(S, A, "Send it with MetaMask");
  assert.match(page(S, A), /Your identity's rules need more than this wallet's signature for this, and a proposal's step can't be signed by others afterwards\./);
  assert.equal(signedBy(w).length, 0);
  assert.equal(submits().length, 0);
});

test("must fail on 0.31.7: a reading that says this wallet isn't in its identity's rule for the step stops a wallet app's proposal and send before the wallet signs, even when its signature alone would do; one with another first signer doesn't", async () => {
  // the node's reading: entry0 is this wallet (signFirst asks with it as
  // entry0Key), and the identity's rule for the step leaves it out
  const out = (e0, members) => (d) => (lcx(d.header && d.header.principal) === PRINCIPAL ? { ...d, entry0: e0 === undefined ? d.entry0 : e0, rule: { kind: "rule", class: "policy", entry0Member: false, fewestMore: 1, members } } : d);
  const other = [{ index: 0, address: X2, signed: false, helps: true, bound: true }];
  let { S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT, reading: out(undefined, other) });
  await go(S, A, "Propose stopping it with MetaMask");
  assert.equal(described.length, 1, "the node read it");
  const NOT_PROPOSE = /This wallet isn't in your identity's rule for proposing this, so it can't propose it\. Connect one of your identity's wallets that is in that rule\. Nothing reached MetaMask\./;
  assert.match(page(S, A), NOT_PROPOSE);
  assert.equal(w.calls.length, 0, "no request reached the wallet");
  assert.equal(submits().length, 0, "nothing sent");
  // pressed again once the page is drawn again: read again, stopped again
  await go(S, A, "Propose stopping it with MetaMask");
  assert.equal(described.length, 2, "read again");
  assert.match(page(S, A), NOT_PROPOSE);
  assert.equal(w.calls.length, 0, "still no request reached the wallet");
  assert.equal(submits().length, 0);
  // a send picked as the identity, pressed twice
  const NOT_SEND = /This wallet isn't in your identity's rule for this, so it can't sign it for the identity\. Choose “This wallet” above instead\. Nothing reached MetaMask\./;
  const read = () => ruleChange(X1, "stopChange", { execute: "carriesOut" });
  ({ S, A, w } = atApp(PROP_PATH, { read, acct: () => acctOf(X1), pending: WAITING_RECOVERY, ident: IDENT, reading: out(undefined, other) }));
  await ready(S, A);
  pickAs(S, A, `Your identity @${IDENT.handle}`);
  for (const n of [1, 2]) {
    await go(S, A, "Send it with MetaMask");
    assert.equal(described.length, n);
    assert.match(page(S, A), NOT_SEND, `press ${n}`);
    assert.equal(w.calls.length, 0, `press ${n}: no request reached the wallet`);
    assert.equal(submits().length, 0);
  }
  // a reading with no first signer, or another one, says false for every
  // wallet, so this line doesn't stop it
  const mine = [{ index: 0, address: MM, signed: false, helps: true, bound: true }];
  for (const e0 of [null, X2]) {
    ({ S, A, w } = atApp(STOP_PATH, { pending: WAITING_RECOVERY, ident: IDENT, reading: out(e0, mine) }));
    await go(S, A, "Propose stopping it with MetaMask");
    assert.doesNotMatch(page(S, A), /isn't in your identity's rule/, String(e0));
    assert.equal(signedBy(w).length, 1, String(e0));
  }
});

// A wallet its identity's rule leaves out of a proposal is told so in one
// sentence, the new-rules page's (ruleproposal.js NOT_IN_RULE_PROPOSE):
// written once in the page's code, and the one the stop above gives.
test("the sentence for a wallet its identity's rule leaves out of a proposal is written once in the page's code, in ruleproposal.js", () => {
  for (const words of [RP.NOT_IN_RULE_PROPOSE, RP.MORE_SIGNERS_PROPOSE]) {
    const lit = `"${words}"`;
    const where = readdirSync(new URL(DIR)).filter((n) => n.endsWith(".js")).filter((n) => readFileSync(new URL(n, DIR), "utf8").includes(lit));
    assert.deepEqual(where, ["ruleproposal.js"]);
    assert.equal(readFileSync(new URL("ruleproposal.js", DIR), "utf8").split(lit).length - 1, 1);
  }
  assert.equal(RP.NOT_IN_RULE_PROPOSE, "This wallet isn't in your identity's rule for proposing this, so it can't propose it. Connect one of your identity's wallets that is in that rule.");
});
