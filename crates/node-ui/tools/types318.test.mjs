// Rule version 15's shared types for a shared wallet's proposals, in the
// page's one table (chain.js): PROPOSAL_CREATE at opVersion 2 for each of
// the four pairs the chain lists (CREATE2), PROPOSAL_APPROVE at opVersion
// 3 for each (APPROVE3), PROPOSAL_EXECUTE at opVersion 3 (EXECUTE3) and
// the approvals a plain wallet signs for a rule change (BEARER,
// bearerTyped, bearerDigest). Every type is read against chain-tx's own
// sources (proposal_actions.rs `PAIRS`, `names`, `body_struct`, `structs`
// and `bearer_digest`; schema.rs through walletdraft.mjs) and against the
// spec's vectors (crates/chain-tx/vectors/spec/vectors-proposal-actions.json
// `types`). txTypeOf takes each listed pair exactly and nothing else, the
// whole draft check (wallet-api.js rebuildDraft) holds each form's draft
// to the body asked for, and equal fields under two forms sign two
// digests. Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/types318.test.mjs
//
// TYPES318_ASSETS=<an assets folder> runs these against another
// release's pages.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { chainTypes, honestDraft, ctx, CHAIN, NOW, Z, NET } from "./walletdraft.mjs";

const DIR = process.env.TYPES318_ASSETS ? pathToFileURL(process.env.TYPES318_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");

const VECTORS = JSON.parse(readFileSync(new URL("../../chain-tx/vectors/spec/vectors-proposal-actions.json", import.meta.url), "utf8"));
const specType = (name) => VECTORS.types.find((t) => t.type === name);
const PA = readFileSync(new URL("../../chain-tx/src/proposal_actions.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");

// ---------------------------------------------------------------- chain-tx's sources
// The index of the bracket that closes the one at `open`.
function closing(s, open) {
  const pair = { "(": ")", "[": "]", "{": "}" }[s[open]];
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === s[open]) depth++;
    else if (s[i] === pair && --depth === 0) return i;
    else if (s[i] === '"') i = s.indexOf('"', i + 1);
  }
  throw new Error(`no ${pair} for ${s.slice(open, open + 40)}`);
}
// A list's items at its own depth.
function splitTop(s) {
  const out = [];
  let depth = 0, from = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '"') { i = s.indexOf('"', i + 1); continue; }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (c === "," && depth === 0) { out.push(s.slice(from, i).trim()); from = i + 1; }
  }
  if (s.slice(from).trim()) out.push(s.slice(from).trim());
  return out;
}
// A function's body in proposal_actions.rs.
function fnBody(name) {
  const at = PA.search(new RegExp(`\\n\\s*pub fn ${name}\\(`));
  assert.ok(at >= 0, `proposal_actions.rs has fn ${name}`);
  const open = PA.indexOf("{", at);
  return PA.slice(open + 1, closing(PA, open));
}
const constOf = (name) => {
  const m = new RegExp(`pub const ${name}: u(?:8|16|32) = (\\d+);`).exec(PA);
  assert.ok(m, `proposal_actions.rs has ${name}`);
  return Number(m[1]);
};
const { structs: SCHEMA, ops: OPS } = chainTypes();
const codeOfName = (n) => {
  const op = OPS.find((x) => x.name === n);
  assert.ok(op, `schema.rs has ${n}`);
  return op.code;
};
// PAIR_X = (code::NAME, version), by the schema's code for NAME.
const PAIR_CONST = Object.fromEntries([...PA.matchAll(/pub const (PAIR_\w+): Pair = \(code::(\w+), (\d+)\);/g)].map((m) => [m[1], [codeOfName(m[2]), Number(m[3])]]));
// PAIRS, in its order: { id, pair, name }.
const CHAIN_PAIRS = (() => {
  const m = /pub const PAIRS: \[\(Pair, &str\); \d+\] = \[([\s\S]*?)\];/.exec(PA);
  assert.ok(m, "proposal_actions.rs has PAIRS");
  return [...m[1].matchAll(/\((PAIR_\w+), "(\w+)"\)/g)].map((x) => ({ id: x[1], pair: PAIR_CONST[x[1]], name: x[2] }));
})();
// `names(pair)`: [create, createBody, approve, approveBody, bearer|null].
function namesOf(id) {
  const arms = [...fnBody("names").matchAll(/(PAIR_\w+|_) => \(\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",\s*(?:Some\("(\w+)"\)|None),?\s*\)/g)];
  const arm = arms.find((a) => a[1] === id) || arms.find((a) => a[1] === "_");
  assert.ok(arm, `names() has ${id}`);
  return [arm[2], arm[3], arm[4], arm[5], arm[6] || null];
}
// `Action::body_struct(pair)`: the action's struct.
const bodyStructOf = (id) => {
  const m = new RegExp(`${id} => "(\\w+)"`).exec(fnBody("body_struct"));
  assert.ok(m, `body_struct() has ${id}`);
  return m[1];
};
// A field type as `structs()` writes it; `env` its names in scope.
function tyOf(t, env) {
  let m;
  if ((m = /^Ty::BytesN\((\d+)\)$/.exec(t))) return `bytes${m[1]}`;
  if ((m = /^Ty::Uint\((\d+)\)$/.exec(t))) return `uint${m[1]}`;
  // `set<uint32>` maps to `uint32[]`
  if ((m = /^Ty::Set\(Box::new\(Ty::Uint\((\d+)\)\), \d+\)$/.exec(t))) return `uint${m[1]}[]`;
  if ((m = /^st\("(\w+)"\)$/.exec(t))) return m[1];
  if ((m = /^st\((\w+)\)$/.exec(t)) && Object.prototype.hasOwnProperty.call(env, m[1])) return env[m[1]];
  throw new Error(`a type proposal_actions.rs writes as ${t}`);
}
// The structs `structs()` adds to the registry, by name: [[field, type]].
function rv15Structs() {
  const body = fnBody("structs");
  const header = /let header = \|\| (\("header", [^;]+\));/.exec(body);
  assert.ok(header, "structs() names the header");
  assert.match(body, /let \(create, create_body, approve, approve_body, bearer\) = names\(pair\);/);
  assert.match(body, /let Some\(action\) = Action::body_struct\(pair\) else \{ continue \};/);
  assert.match(body, /if let Some\(b\) = bearer \{/);
  const field = (item, env) => {
    if (item === "header()") return field(header[1], env);
    const m = /^\("(\w+)",\s*([\s\S]+)\)$/.exec(item);
    if (!m) throw new Error(`a field proposal_actions.rs writes as ${item}`);
    return [m[1], tyOf(m[2].trim(), env)];
  };
  const entriesOf = (src) => [...src.matchAll(/out\.push\(\(/g)].map((m) => {
    const open = m.index + m[0].length - 1;
    return splitTop(src.slice(open + 1, closing(src, open)));
  });
  const out = {};
  const add = ([n, v], env) => {
    const lit = /^"(\w+)"$/.exec(n);
    const name = lit ? lit[1] : env[n];
    assert.ok(name, `a struct named ${n}`);
    assert.ok(!out[name], `${name} once`);
    const open = v.indexOf("[");
    out[name] = splitTop(v.slice(open + 1, closing(v, open))).map((it) => field(it, env));
  };
  const loopAt = body.indexOf("for (pair, _) in PAIRS {");
  assert.ok(loopAt >= 0, "structs() goes through PAIRS");
  const open = body.indexOf("{", loopAt), end = closing(body, open);
  const loop = body.slice(open + 1, end);
  for (const p of CHAIN_PAIRS) {
    const [create, create_body, approve, approve_body, bearer] = namesOf(p.id);
    const env = { create, create_body, approve, approve_body, action: bodyStructOf(p.id), b: bearer };
    for (const x of entriesOf(loop)) if (x[0] !== "b" || bearer) add(x, env);
  }
  for (const x of entriesOf(body.slice(end + 1))) add(x, {});
  return out;
}
const RV15 = rv15Structs();
const two = (list) => list.map(([n, t]) => [n, t]);
const ALL = { ...Object.fromEntries(Object.entries(SCHEMA).map(([k, v]) => [k, two(v)])), ...RV15 };
// `primary` and every struct it reaches, from chain-tx's tables.
function reach(primary, all = ALL) {
  const out = {};
  const todo = [primary];
  while (todo.length) {
    const n = todo.pop();
    if (out[n]) continue;
    assert.ok(all[n], `chain-tx has ${n}`);
    out[n] = two(all[n]);
    for (const [, t] of all[n]) { const b = t.replace(/\[\]$/, ""); if (all[b]) todo.push(b); }
  }
  return out;
}
// The structs an action names: the action's own, then those it reaches.
const actionStructs = (action) => reach(action, Object.fromEntries(Object.entries(SCHEMA).map(([k, v]) => [k, two(v)])));

// EIP-712's encodeType of `primary` over `types` ({ name: [[field, type]] }).
function encodeType(primary, types) {
  const deps = new Set();
  const walk = (t) => { for (const [, ty] of types[t]) { const b = ty.replace(/\[\]$/, ""); if (types[b] && b !== primary && !deps.has(b)) { deps.add(b); walk(b); } } };
  walk(primary);
  const one = (t) => `${t}(${types[t].map(([n, ty]) => `${ty} ${n}`).join(",")})`;
  return one(primary) + [...deps].sort().map(one).join("");
}
const utf8 = (s) => [...new TextEncoder().encode(s)];
// The page's types of a transaction form and of a bearer approval.
const pageTx = (x) => ({ [x.primary]: [["header", "TxHeader"], ["body", `${x.primary}Body`]], [`${x.primary}Body`]: x.body, TxHeader: C.TX_HEADER, ...(x.structs || {}) });
const pageBearer = (x) => ({ [x.primary]: x.fields, ...x.structs });
const asTypes = (types) => ({ EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], ...Object.fromEntries(Object.entries(types).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])) });

// Each chain pair's kind in the page's tables.
const KIND = { PAIR_TRANSFER: "payment", PAIR_POLICY_SET: "policySet", PAIR_RECOVERY_START: "recovery", PAIR_POLICY_CANCEL: "stopChange" };
const CREATE = 0x0108, APPROVE = 0x0109, EXECUTE = 0x010c;
const LISTED = CHAIN_PAIRS.map((p) => [KIND[p.id], p.pair]);
const NOT_SIGNED = "this app doesn't sign that kind of change";

// ---------------------------------------------------------------- the tables
test("each pair chain-tx lists has its create, member approval and carry-out forms in the page's tables, and no other pair has one", () => {
  assert.deepEqual(CHAIN_PAIRS.map((p) => p.id), ["PAIR_TRANSFER", "PAIR_POLICY_SET", "PAIR_RECOVERY_START", "PAIR_POLICY_CANCEL"]);
  assert.deepEqual(CHAIN_PAIRS.map((p) => p.pair), [[0x0901, 1], [0x0105, 1], [0x0106, 1], [0x010b, 1]]);
  const kinds = Object.values(KIND).sort();
  assert.deepEqual(Object.keys(C.CREATE2).sort(), kinds);
  assert.deepEqual(Object.keys(C.APPROVE3).sort(), kinds);
  assert.deepEqual(Object.keys(C.BEARER).sort(), CHAIN_PAIRS.filter((p) => namesOf(p.id)[4]).map((p) => KIND[p.id]).sort());
  assert.deepEqual([C.PAYMENT_PAIR, C.POLICY_SET_PAIR, C.RECOVERY_START_PAIR, C.POLICY_CANCEL_PAIR], CHAIN_PAIRS.map((p) => p.pair));
  const [cv, av, ev] = [constOf("CREATE_VERSION"), constOf("APPROVE_VERSION"), constOf("EXECUTE_VERSION")];
  assert.match(PA, /\(code::PROPOSAL_CREATE, CREATE_VERSION\),\s*\(code::PROPOSAL_APPROVE, APPROVE_VERSION\),\s*\(code::PROPOSAL_EXECUTE, EXECUTE_VERSION\),/);
  for (const p of CHAIN_PAIRS) {
    const k = KIND[p.id];
    const [create, createBody, approve, approveBody, bearer] = namesOf(p.id);
    const action = bodyStructOf(p.id);
    const structs = actionStructs(action);
    for (const [x, op, v, primary, bodyName] of [[C.CREATE2[k], "PROPOSAL_CREATE", cv, create, createBody], [C.APPROVE3[k], "PROPOSAL_APPROVE", av, approve, approveBody]]) {
      assert.equal(x.op, codeOfName(op), `${primary}'s operation`);
      assert.equal(x.version, v, `${primary}'s opVersion`);
      assert.deepEqual(x.pair, p.pair, `${primary}'s pair`);
      assert.equal(x.primary, primary);
      assert.equal(bodyName, `${primary}Body`, "the body is named for its form");
      assert.deepEqual(RV15[primary], [["header", "TxHeader"], ["body", bodyName]]);
      assert.deepEqual(x.body, RV15[bodyName], `${bodyName}, field for field`);
      assert.equal(x.action, action, `${primary}'s action`);
      assert.deepEqual(x.structs, structs, `${primary}'s action structs, schema.rs's`);
    }
    if (bearer) {
      const x = C.BEARER[k];
      assert.equal(x.primary, bearer);
      assert.deepEqual(x.pair, p.pair);
      assert.deepEqual(x.fields, RV15[bearer], `${bearer}, field for field`);
      assert.equal(x.action, action);
      assert.deepEqual(x.structs, structs);
    } else assert.ok(!Object.prototype.hasOwnProperty.call(C.BEARER, k), `${k} has no bearer approval here (1.12's ApproveProposal)`);
  }
  assert.equal(C.EXECUTE3.op, codeOfName("PROPOSAL_EXECUTE"));
  assert.equal(C.EXECUTE3.version, ev);
  assert.equal(C.EXECUTE3.primary, "ProposalExecute3");
  assert.deepEqual(RV15.ProposalExecute3, [["header", "TxHeader"], ["body", "ProposalExecute3Body"]]);
  assert.deepEqual(C.EXECUTE3.body, RV15.ProposalExecute3Body);
  assert.deepEqual(C.EXECUTE3.pairs, CHAIN_PAIRS.map((p) => p.pair), "every pair the chain lists, as ProposalExecute3::check reads pair_name");
  assert.match(fnBody("pair_name"), /PAIRS\.iter\(\)\.find/);
  assert.match(PA, /if pair_name\(self\.pair\(\)\)\.is_none\(\) \{\s*return Err\(Reject::field\(codes::APPROVAL_FORM, 2, 0\)\);/);
  assert.deepEqual(C.ACT, { APPROVE: constOf("ACT_APPROVE"), WITHDRAW: constOf("ACT_WITHDRAW"), CLOSE: constOf("ACT_CLOSE") });
});

test("Sign a request finds another opVersion's form only by an operation's chain name: PROPOSAL_CREATE's payment", () => {
  // cosign.js checkRequestTyped reads TX_TYPES_PAIRS[opName], the name a
  // node gives: a key that is no chain name would find a form there
  assert.deepEqual(Object.keys(C.TX_TYPES_PAIRS), ["PROPOSAL_CREATE"]);
  for (const k of Object.keys(C.TX_TYPES_PAIRS)) assert.ok(OPS.some((o) => o.name === k), `${k} is a chain name`);
  assert.equal(C.TX_TYPES_PAIRS.PROPOSAL_CREATE, C.CREATE2.payment);
});

test("every type in the spec's vectors has the spec's encodeType and typeHash in the page's tables and in chain-tx's", () => {
  const page = {};
  for (const x of [...Object.values(C.CREATE2), ...Object.values(C.APPROVE3), C.EXECUTE3, C.TX_TYPES.POLICY_SET, C.TX_TYPES.RECOVERY_START, C.TX_TYPES.POLICY_CANCEL]) {
    page[x.primary] = pageTx(x);
    page[`${x.primary}Body`] = pageTx(x);
  }
  for (const x of Object.values(C.BEARER)) page[x.primary] = pageBearer(x);
  const fresh = ["ProposalCreate2PolicySet", "ProposalCreate2PolicySetBody", "ProposalCreate2RecoveryStart", "ProposalCreate2RecoveryStartBody", "ProposalCreate2PolicyCancel", "ProposalCreate2PolicyCancelBody",
    "ApprovePolicySet", "ApproveRecoveryStart", "ApprovePolicyCancel", "ProposalApprove3PolicySet", "ProposalApprove3PolicySetBody", "ProposalExecute3", "ProposalExecute3Body"];
  for (const n of fresh) assert.ok(specType(n), `the vectors have ${n}`);
  assert.equal(VECTORS.types.length, 24);
  for (const v of VECTORS.types) {
    assert.ok(page[v.type], `the page holds ${v.type}`);
    const enc = encodeType(v.type, page[v.type]);
    assert.equal(enc, v.encodeType, v.type);
    assert.equal("0x" + C.keccak256(utf8(enc)), v.typeHash, v.type);
    assert.equal(encodeType(v.type, reach(v.type)), v.encodeType, `chain-tx's ${v.type}`);
  }
});

// ---------------------------------------------------------------- txTypeOf
const at = (opType, opVersion) => ({ opType, opVersion });

test("txTypeOf takes each listed pair exactly, by code, hex and chain name: create at 2, member approval at 3, carry out at 3", () => {
  for (const [k, [t, v]] of LISTED) {
    for (const vc of [undefined, null, 1]) {
      for (const op of [CREATE, "0x0108", "PROPOSAL_CREATE"]) assert.equal(C.txTypeOf(op, 2, vc, at(t, v)), C.CREATE2[k], `create ${k} ${op} ${vc}`);
      for (const op of [APPROVE, "0x0109", "PROPOSAL_APPROVE"]) assert.equal(C.txTypeOf(op, 3, vc, at(t, v)), C.APPROVE3[k], `approve ${k} ${op} ${vc}`);
      for (const op of [EXECUTE, "0x010c", "PROPOSAL_EXECUTE"]) assert.equal(C.txTypeOf(op, 3, vc, { proposalId: Z, opType: t, opVersion: v }), C.EXECUTE3, `execute ${k} ${op} ${vc}`);
    }
  }
});

test("an unlisted pair, no pair, another opVersion, another operation or a variant case is refused", () => {
  // rule changes, a recovery, a stop and a payment at other versions, and
  // operations no proposal carries
  const unlisted = [[0x0105, 2], [0x0106, 2], [0x010b, 2], [0x0901, 2], [0x0105, 0], [0x0901, 0], [0x010a, 1], [0x0108, 1], [0x0109, 1], [0x010c, 1], [0x0140, 1], [0x0903, 1], [0, 0]];
  for (const [t, v] of unlisted) {
    assert.equal(C.txTypeOf(CREATE, 2, undefined, at(t, v)), null, `create ${t}/${v}`);
    assert.equal(C.txTypeOf(APPROVE, 3, undefined, at(t, v)), null, `approve ${t}/${v}`);
    assert.equal(C.txTypeOf(EXECUTE, 3, undefined, at(t, v)), null, `execute ${t}/${v}`);
  }
  for (const b of [null, undefined, {}, { opType: 0x0105 }, { opVersion: 1 }, "0x0105", 0x0105]) {
    for (const [op, v] of [[CREATE, 2], [APPROVE, 3], [EXECUTE, 3]]) assert.equal(C.txTypeOf(op, v, undefined, b), null, `${op}/${v} ${JSON.stringify(b)}`);
  }
  for (const [, [t, v]] of LISTED) {
    // a listed pair at another opVersion of its operation
    for (const n of [0, 3, 4, 99]) assert.equal(C.txTypeOf(CREATE, n, undefined, at(t, v)), null, `create at ${n}`);
    for (const n of [0, 2, 4, 99]) assert.equal(C.txTypeOf(APPROVE, n, undefined, at(t, v)), null, `approve at ${n}`);
    for (const n of [0, 2, 4, 99]) assert.equal(C.txTypeOf(EXECUTE, n, undefined, at(t, v)), null, `execute at ${n}`);
    // opVersion 1 is the old form, whose body names no pair
    assert.equal(C.txTypeOf(CREATE, 1, undefined, at(t, v)), C.TX_TYPES.PROPOSAL_CREATE);
    assert.equal(C.txTypeOf(APPROVE, 1, undefined, at(t, v)), C.TX_TYPES.PROPOSAL_APPROVE);
    assert.equal(C.txTypeOf(EXECUTE, 1, undefined, at(t, v)), C.TX_TYPES.PROPOSAL_EXECUTE);
    // another operation at those opVersions
    for (const op of [0x0105, 0x0106, 0x010b, 0x0901, 0x010a]) {
      assert.equal(C.txTypeOf(op, 3, undefined, at(t, v)), null, `${op} at 3`);
      assert.ok(!Object.values(C.CREATE2).includes(C.txTypeOf(op, 2, undefined, at(t, v))), `${op} at 2 is no proposal form`);
    }
    // a variant case: none of these forms has one
    for (const vc of [0, 2, 3, "2", 99]) {
      assert.equal(C.txTypeOf(CREATE, 2, vc, at(t, v)), null, `create case ${vc}`);
      assert.equal(C.txTypeOf(APPROVE, 3, vc, at(t, v)), null, `approve case ${vc}`);
      assert.equal(C.txTypeOf(EXECUTE, 3, vc, at(t, v)), null, `execute case ${vc}`);
    }
  }
});

// ---------------------------------------------------------------- the whole draft check
const W = "0x" + "a1".repeat(20);
const W2 = "0x" + "b2".repeat(20);
const ID1 = "0x" + "1d".repeat(32);
const SH = "0x" + "5e".repeat(32);
const PID = "0x" + "d0".repeat(32);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const EXP = String(NOW + 7 * 86_400_000);
const POLICY = () => ({ version: 1, members: [{ kind: 1, id: word(W) }, { kind: 1, id: word(W2) }], nodes: [{ class: 2, op: 1, inputs: [0, 1], arg: "0x02" }] });
const STOP = () => ({ kind: 1, proposalId: Z });
const ACTION = { policySet: POLICY, recovery: POLICY, stopChange: STOP };
const PAIR_OF = { policySet: [0x0105, 1], recovery: [0x0106, 1], stopChange: [0x010b, 1] };
const createBody = (k, o = {}) => ({ account: SH, expiresAt: EXP, opType: PAIR_OF[k][0], opVersion: PAIR_OF[k][1], action: ACTION[k](), creatorIndices: [], ...o });
const approveBody = (k, o = {}) => ({ proposalId: PID, account: SH, opType: PAIR_OF[k][0], opVersion: PAIR_OF[k][1], action: ACTION[k](), expiresAt: EXP, act: 1, ...o });
const executeBody = (k, o = {}) => ({ proposalId: PID, opType: PAIR_OF[k][0], opVersion: PAIR_OF[k][1], ...o });
const req = (opType, opVersion, body, o = {}) => ({ opType, opVersion, principal: ID1, signer: W, keyType: 1, nonceLane: 0, body, ...o });
const at15 = (o = {}) => ctx({ chain: { ...CHAIN, rule_version: 15 }, ...o });
const rv15 = (t) => { t.message.header.ruleVersion = 15; };
// A value as the node writes it (chain-api typed_data): integers of 32
// bits or less as numbers, wider ones as decimal strings, bytes in lower
// case.
function nodeValue(type, v, structs) {
  if (type.endsWith("[]")) return v.map((x) => nodeValue(type.slice(0, -2), x, structs));
  if (structs[type]) return Object.fromEntries(structs[type].map(([n, t]) => [n, nodeValue(t, v[n], structs)]));
  const u = /^uint(\d+)$/.exec(type);
  if (u) return Number(u[1]) <= 32 ? Number(v) : String(BigInt(v));
  if (/^bytes\d*$/.test(type)) return String(v).toLowerCase();
  throw new Error(`no value for ${type}`);
}
// The chain's type of a request: its form's by its pair (names), or
// ProposalExecute3.
function chainPrimary(r) {
  if (Number(r.opType) === EXECUTE) return "ProposalExecute3";
  const p = CHAIN_PAIRS.find((x) => x.pair[0] === r.body.opType && x.pair[1] === r.body.opVersion);
  const [create, , approve] = namesOf(p.id);
  return Number(r.opType) === CREATE ? create : approve;
}
// The node's draft of `r` in chain-tx's own types (never the page's
// copy), `primary` the type it writes (the request's own unless a lying
// node names another), `change` a lying node's edit before its txId is
// figured.
function nodeDraft(r, change = () => {}, primary = chainPrimary(r)) {
  const base = honestDraft({ opType: 0x010b, principal: r.principal, signer: r.signer, keyType: r.keyType, nonceLane: r.nonceLane, body: STOP() }, { change: rv15 }, C.eip712Digest);
  const types = reach(primary);
  const typedData = {
    domain: base.typedData.domain, primaryType: primary, types: asTypes(types),
    message: { header: { ...base.typedData.message.header }, body: nodeValue(`${primary}Body`, r.body, types) },
  };
  change(typedData);
  return { ...base, opType: Number(r.opType), opVersion: r.opVersion, typedData, txId: C.eip712Digest(typedData) };
}
const FORMS = [
  ["a rules change proposed", "policySet", () => req(CREATE, 2, createBody("policySet"))],
  ["a recovery proposed", "recovery", () => req(CREATE, 2, createBody("recovery"))],
  ["a stop proposed", "stopChange", () => req(CREATE, 2, createBody("stopChange"))],
  ["a rules change approved by a member", "policySet", () => req(APPROVE, 3, approveBody("policySet"), { principal: null })],
  ["a rules change carried out", "policySet", () => req(EXECUTE, 3, executeBody("policySet"), { principal: null })],
  ["a recovery carried out", "recovery", () => req(EXECUTE, 3, executeBody("recovery"), { principal: null })],
  ["a stop carried out", "stopChange", () => req(EXECUTE, 3, executeBody("stopChange"), { principal: null })],
  ["a payment carried out", "payment", () => req(EXECUTE, 3, executeBody("stopChange", { opType: 0x0901, opVersion: 1 }), { principal: null })],
];

test("each new form's honest draft, in chain-tx's types, passes the whole draft check with the node's own ID", () => {
  for (const [what, , r] of FORMS) {
    const d = nodeDraft(r());
    const x = API.rebuildDraft(d, r(), at15());
    assert.deepEqual(x.problems, [], what);
    assert.equal(x.txId, d.txId, what);
    assert.equal(x.typed.primaryType, chainPrimary(r()), what);
  }
});

test("a draft with any field of its body changed, or written as another pair's form, is refused", () => {
  // [what, whether the body has it, the change]
  const changes = [
    ["account", (b) => "account" in b, (b) => { b.account = "0x" + "77".repeat(32); }],
    ["expiresAt", (b) => "expiresAt" in b, (b) => { b.expiresAt = String(NOW + 8 * 86_400_000); }],
    ["proposalId", (b) => "proposalId" in b, (b) => { b.proposalId = "0x" + "d1".repeat(32); }],
    ["the pair's operation", () => true, (b) => { b.opType = b.opType === 0x0105 ? 0x0106 : 0x0105; }],
    ["the pair's version", () => true, (b) => { b.opVersion = 2; }],
    ["creatorIndices", (b) => "creatorIndices" in b, (b) => { b.creatorIndices = [0]; }],
    ["act", (b) => "act" in b, (b) => { b.act = 2; }],
    ["the policy's version", (b) => !!(b.action && b.action.members), (b) => { b.action.version = 2; }],
    ["a member", (b) => !!(b.action && b.action.members), (b) => { b.action.members[1].id = word("0x" + "ee".repeat(20)); }],
    ["a member's kind", (b) => !!(b.action && b.action.members), (b) => { b.action.members[0].kind = 2; }],
    ["a rule's class", (b) => !!(b.action && b.action.nodes), (b) => { b.action.nodes[0].class = 3; }],
    ["a rule's inputs", (b) => !!(b.action && b.action.nodes), (b) => { b.action.nodes[0].inputs = [1, 0]; }],
    ["a rule's part", (b) => !!(b.action && b.action.nodes), (b) => { b.action.nodes[0].arg = "0x03"; }],
    ["the stop's kind", (b) => !!(b.action && "kind" in b.action), (b) => { b.action.kind = 2; }],
    ["the stop's proposal", (b) => !!(b.action && "kind" in b.action), (b) => { b.action.proposalId = PID; }],
  ];
  let n = 0;
  for (const [what, , r] of FORMS) {
    for (const [field, has, f] of changes) {
      if (!has(r().body)) continue;
      const d = nodeDraft(r(), (t) => f(t.message.body));
      const x = API.rebuildDraft(d, r(), at15());
      assert.ok(x.problems.length > 0, `${what}: ${field}`);
      assert.equal(x.txId, undefined, `${what}: ${field}`);
      n++;
    }
  }
  assert.ok(n >= 30, `${n} changes`);
  // equal fields under another pair's form: a rules change and a recovery
  // carry the same fields, so only the form tells them apart
  for (const [r, other] of [
    [() => req(CREATE, 2, createBody("policySet")), "ProposalCreate2RecoveryStart"],
    [() => req(CREATE, 2, createBody("recovery")), "ProposalCreate2PolicySet"],
    [() => req(APPROVE, 3, approveBody("policySet"), { principal: null }), "ProposalApprove3RecoveryStart"],
  ]) {
    const d = nodeDraft(r(), () => {}, other);
    const x = API.rebuildDraft(d, r(), at15());
    assert.ok(x.problems.includes("it is another kind of change"), JSON.stringify(x.problems));
  }
});

test("a request at an unlisted pair, opVersion or variant case gets no draft check: this app doesn't sign it", () => {
  const r = () => req(EXECUTE, 3, executeBody("policySet"), { principal: null });
  const d = nodeDraft(r());
  for (const bad of [{ body: executeBody("policySet", { opVersion: 2 }) }, { body: executeBody("policySet", { opType: 0x010a }) }, { opVersion: 2 }, { opVersion: 4 }, { variantCase: 2 }]) {
    assert.deepEqual(API.checkDraft(d, { ...r(), ...bad }, at15()), [NOT_SIGNED], JSON.stringify(bad));
  }
  const c = () => req(CREATE, 2, createBody("policySet"));
  const dc = nodeDraft(c());
  for (const bad of [{ body: createBody("policySet", { opVersion: 2 }) }, { opVersion: 3 }, { variantCase: 3 }, { opType: APPROVE }]) {
    assert.deepEqual(API.checkDraft(dc, { ...c(), ...bad }, at15()), [NOT_SIGNED], JSON.stringify(bad));
  }
});

// ---------------------------------------------------------------- digests
const HEADER = () => nodeDraft(req(CREATE, 2, createBody("policySet"))).typedData.message.header;
const DOMAIN = { name: "6529 Network", version: "1", salt: NET };
const digestOf = (primary, types, message) => C.eip712Digest({ domain: DOMAIN, primaryType: primary, types: asTypes(types), message });

test("the same fields under two forms sign two digests: v1 and v2 or v3, a rules change and a recovery, a member's approval and a plain wallet's", () => {
  const h = HEADER();
  const tx = (x, body) => digestOf(x.primary, pageTx(x), { header: h, body: nodeValue(`${x.primary}Body`, body, pageTx(x)) });
  const all = [];
  const add = (what, dg) => { assert.match(String(dg), /^0x[0-9a-f]{64}$/, what); all.push([what, dg]); };
  // a rules change and a recovery: field for field the same
  add("create policySet", tx(C.CREATE2.policySet, createBody("policySet")));
  add("create recovery, a rules change's fields", digestOf(C.CREATE2.recovery.primary, pageTx(C.CREATE2.recovery), { header: h, body: nodeValue(`${C.CREATE2.recovery.primary}Body`, createBody("policySet"), pageTx(C.CREATE2.recovery)) }));
  add("approve3 policySet", tx(C.APPROVE3.policySet, approveBody("policySet")));
  add("approve3 recovery, a rules change's fields", digestOf(C.APPROVE3.recovery.primary, pageTx(C.APPROVE3.recovery), { header: h, body: nodeValue(`${C.APPROVE3.recovery.primary}Body`, approveBody("policySet"), pageTx(C.APPROVE3.recovery)) }));
  // the old forms at opVersion 1 with the same proposal
  add("execute3", tx(C.EXECUTE3, executeBody("policySet")));
  add("execute v1", tx(C.TX_TYPES.PROPOSAL_EXECUTE, { proposalId: PID, repReads: [] }));
  add("approve v1", tx(C.TX_TYPES.PROPOSAL_APPROVE, { proposalId: PID, approvals: [] }));
  // the rules change sent directly, POLICY_SET at opVersion 1, its body the action
  add("policy set v1", tx(C.TX_TYPES.POLICY_SET, POLICY()));
  // a plain wallet's approval of the same terms, each kind
  const terms = { networkId: NET, proposalId: PID, account: SH, expiresAt: EXP };
  add("bearer policySet", C.bearerDigest("policySet", { ...terms, action: POLICY() }));
  add("bearer recovery, a rules change's action", C.bearerDigest("recovery", { ...terms, action: POLICY() }));
  add("bearer stop", C.bearerDigest("stopChange", { ...terms, action: STOP() }));
  add("approve3 stop", tx(C.APPROVE3.stopChange, approveBody("stopChange")));
  const seen = new Map();
  for (const [what, dg] of all) {
    assert.ok(!seen.has(dg), `${what} signs ${seen.get(dg)}'s digest`);
    seen.set(dg, what);
  }
});

// The chain's bearer digest (proposal_actions.rs bearer_digest), rebuilt
// from the record: the type's hash from the spec's vectors, then the
// proposal's id, the account, the pair, the action's hash and the closing
// time, in the 6529 Network domain of `networkId`.
function chainBearerDigest(name, networkId, proposalId, account, pair, actionHash, expiresAt) {
  const bytes = (h) => { const s = String(h).slice(2); return Array.from({ length: s.length / 2 }, (_, i) => parseInt(s.slice(2 * i, 2 * i + 2), 16)); };
  const w = (x) => bytes("0x" + BigInt(x).toString(16).padStart(64, "0"));
  const k = (b) => bytes("0x" + C.keccak256(b));
  const domain = k([...k(utf8("EIP712Domain(string name,string version,bytes32 salt)")), ...k(utf8("6529 Network")), ...k(utf8("1")), ...bytes(networkId)]);
  const msg = k([...bytes(specType(name).typeHash), ...bytes(proposalId), ...bytes(account), ...w(pair[0]), ...w(pair[1]), ...bytes(actionHash), ...w(expiresAt)]);
  return "0x" + C.keccak256([0x19, 0x01, ...domain, ...msg]);
}

test("a plain wallet's approval digest is the chain's bearer_digest, from the record's actionHash, the one GET proposal gives", () => {
  // the words bearer_digest hashes, in order
  const order = [...fnBody("bearer_digest").matchAll(/words\.extend_from_slice\(([^;]+)\);/g)].map((m) => m[1].trim());
  assert.deepEqual(order, ["&registry().type_hash(name)", "proposal_id", "account", "&word(pair.0.into())", "&word(pair.1.into())", "action_hash", "&word(expires_at.into())"]);
  assert.match(fnBody("bearer_digest"), /keccak256_parts\(&\[b"\\x19\\x01", &crate::envelope::domain_separator\(network_id\), &msg\]\)/);
  const terms = { networkId: NET, proposalId: PID, account: SH, expiresAt: EXP };
  for (const [k, action] of [["policySet", POLICY()], ["recovery", POLICY()], ["stopChange", STOP()]]) {
    const x = C.BEARER[k];
    const actionHash = C.structHashOf(x.action, action, x.structs);
    const want = chainBearerDigest(x.primary, NET, PID, SH, x.pair, actionHash, EXP);
    assert.equal(C.bearerDigest(k, { ...terms, action }), want, k);
    assert.equal(C.eip712Digest(C.bearerTyped(k, { ...terms, action })), want, k);
  }
});

test("the bearer approval's typed data is written as the node writes it, its pair the kind's, and nothing that doesn't fit its type is signed", () => {
  const up = (s) => "0x" + s.slice(2).toUpperCase();
  const o = { networkId: up(NET), proposalId: up(PID), account: up(SH), expiresAt: Number(EXP), action: { version: 1, members: [{ kind: 1, id: up(word(W)) }], nodes: [{ class: 2, op: 1, inputs: [0], arg: "0xAB" }] } };
  const t = C.bearerTyped("policySet", o);
  assert.deepEqual(t.domain, { name: "6529 Network", version: "1", salt: NET });
  assert.equal(t.primaryType, "ApprovePolicySet");
  assert.deepEqual(t.message, { proposalId: PID, account: SH, opType: 0x0105, opVersion: 1, action: { version: 1, members: [{ kind: 1, id: word(W) }], nodes: [{ class: 2, op: 1, inputs: [0], arg: "0xab" }] }, expiresAt: EXP });
  assert.deepEqual(Object.keys(t.types).sort(), ["ApprovePolicySet", "EIP712Domain", "PolicyMember", "PolicyNode", "PolicySetBody"]);
  // a whole number as a number, a decimal string or a bigint
  for (const e of [EXP, BigInt(EXP)]) assert.deepEqual(C.bearerTyped("policySet", { ...o, expiresAt: e }).message, t.message);
  // the pair is the kind's, whatever the caller passes
  assert.deepEqual(C.bearerTyped("policySet", { ...o, opType: 0x0106, opVersion: 2 }).message, t.message);
  assert.equal(C.bearerTyped("stopChange", { ...o, action: { kind: 2, proposalId: up(PID), extra: 1 } }).message.action.proposalId, PID);
  assert.deepEqual(Object.keys(C.bearerTyped("stopChange", { ...o, action: { kind: 2, proposalId: PID, extra: 1 } }).message.action), ["kind", "proposalId"]);
  // a kind with no bearer approval here, or no kind at all
  for (const k of ["payment", "changeRules", "constructor", "__proto__", "toString", "", undefined, null]) assert.equal(C.bearerTyped(k, o), null, String(k));
  for (const terms of [null, undefined, "0x", 5, []]) assert.equal(C.bearerTyped("policySet", terms), null, String(terms));
  // a kind only every object's prototype has is no kind here
  Object.defineProperty(Object.prototype, "inherited", { value: C.BEARER.policySet, configurable: true });
  try { assert.equal(C.bearerTyped("inherited", o), null); } finally { delete Object.prototype.inherited; }
  // a value its type can't hold
  const bad = {
    "an empty closing time": { expiresAt: "" },
    "a fraction": { expiresAt: "1.5" },
    "a negative time": { expiresAt: -1 },
    "a time past 64 bits": { expiresAt: (1n << 64n).toString() },
    "a hex time": { expiresAt: "0x10" },
    "a spaced time": { expiresAt: " 5" },
    "an unsafe number": { expiresAt: 2 ** 60 },
    "a short id": { proposalId: "0x" + "d0".repeat(31) },
    "a long account": { account: SH + "00" },
    "an odd hex": { proposalId: PID.slice(0, -1) },
    "a number for bytes": { account: 5 },
    "a list for bytes": { account: [SH] },
    "a fraction as a number": { expiresAt: 1.5 },
    "a struct as text": { action: "0x" },
    "inputs as bytes, not a list": { action: { ...o.action, nodes: [{ class: 2, op: 1, inputs: new Uint8Array([0]), arg: "0x" }] } },
    "another network's form": { networkId: "6529" },
    "no action": { action: undefined },
    "members not a list": { action: { ...o.action, members: { 0: o.action.members[0] } } },
    "a member past 8 bits": { action: { ...o.action, members: [{ kind: 256, id: word(W) }] } },
    "a missing member id": { action: { ...o.action, members: [{ kind: 1 }] } },
    "an input past 8 bits": { action: { ...o.action, nodes: [{ class: 2, op: 1, inputs: [300], arg: "0x" }] } },
    "an odd-length rule part": { action: { ...o.action, nodes: [{ class: 2, op: 1, inputs: [0], arg: "0xabc" }] } },
  };
  for (const [what, ch] of Object.entries(bad)) {
    assert.equal(C.bearerTyped("policySet", { ...o, ...ch }), null, what);
    assert.equal(C.bearerDigest("policySet", { ...o, ...ch }), null, what);
  }
  // every term moves the digest
  const base = C.bearerDigest("policySet", o);
  for (const [what, ch] of Object.entries({
    proposalId: { proposalId: "0x" + "d1".repeat(32) }, account: { account: "0x" + "77".repeat(32) }, expiresAt: { expiresAt: Number(EXP) + 1 },
    networkId: { networkId: "0x" + "5a18".repeat(16) }, "a member": { action: { ...o.action, members: [{ kind: 1, id: word(W2) }] } },
    "a rule's part": { action: { ...o.action, nodes: [{ class: 2, op: 1, inputs: [0], arg: "0xac" }] } },
  })) assert.notEqual(C.bearerDigest("policySet", { ...o, ...ch }), base, what);
});
