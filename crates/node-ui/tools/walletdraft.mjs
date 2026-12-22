// The node's side of the Wallet tab's drafts, for the tests: the chain's
// EIP-712 types read from chain-tx's own schema table (crates/chain-tx/
// src/schema.rs), never from the page's copy of them, and an honest draft
// of a request built from them as chain-api's POST /v1/draft builds it
// (draft.rs and send.rs typed_data): integers of 32 bits or less as JSON
// numbers and wider ones as decimal strings, bytes and addresses in lower
// case, an absent optional as zero, the default window from the node's
// time, and the fee limit 2.25 times the worst case at the chain's fees.
// Standard library only; nothing here is shipped.

import { readFileSync } from "node:fs";

const SCHEMA = new URL("../../chain-tx/src/schema.rs", import.meta.url);

// ---------------------------------------------------------------- schema.rs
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
// The registry's source being read (chainTypes), for its closures.
let SRC = "";
// A closure `let NAME = || EXPR;` or `let NAME = || -> T { EXPR }` in the
// registry's build: its expression, or null.
function closureOf(name) {
  const m = new RegExp(`let ${name}\\s*=\\s*\\|\\|\\s*(?:->\\s*\\w+\\s*)?`).exec(SRC);
  if (!m) return null;
  let i = m.index + m[0].length;
  if (SRC[i] === "{") return SRC.slice(i + 1, closing(SRC, i)).trim();
  // an expression up to the `;` at its own depth
  let depth = 0;
  for (let j = i; j < SRC.length; j++) {
    const c = SRC[j];
    if (c === '"') { j = SRC.indexOf('"', j + 1); continue; }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (c === ";" && depth === 0) return SRC.slice(i, j).trim();
  }
  return null;
}
// A CE type's EIP-712 name, as Ty::eip712_name gives it, and whether it is
// optional.
function tyOf(e) {
  e = e.trim();
  if (e === "Ty::Address") return { type: "address" };
  if (e === "Ty::Bool") return { type: "bool" };
  const m = /^(\w+)\(/.exec(e);
  if (!m) throw new Error(`a type schema.rs writes as ${e}`);
  const args = splitTop(e.slice(m[0].length, closing(e, m[0].length - 1)));
  switch (m[1]) {
    case "u": return { type: `uint${args[0]}` };
    case "i": return { type: `int${args[0]}` };
    case "bn": return { type: `bytes${args[0]}` };
    case "bytes": case "cid": return { type: "bytes" };
    case "string": return { type: "string" };
    case "st": return { type: /"(\w+)"/.exec(args[0])[1] };
    case "opt": return { type: tyOf(args[0]).type, optional: true };
    case "list": case "set": return { type: `${tyOf(args[0]).type}[]` };
    default: {
      // a closure that makes a type (GrantScope's `scope_list()`)
      const body = args.length === 0 ? closureOf(m[1]) : null;
      if (body !== null) return tyOf(body);
      throw new Error(`a type schema.rs writes as ${e}`);
    }
  }
}
// `vec![("name", TYPE), ...]` as [[name, type, optional]].
function vecFields(e) {
  const open = e.indexOf("[");
  return splitTop(e.slice(open + 1, closing(e, open))).map((t) => {
    const [n, ty] = splitTop(t.slice(1, closing(t, 0)));
    const x = tyOf(ty);
    return [/"(\w+)"/.exec(n)[1], x.type, !!x.optional];
  });
}
// A fields expression: vec![..], `[a, b, ..].concat()`, fn() (its body: a
// vec, or `let mut f = ..; f.push(..); f`), a closure call, a fn of one
// Fields argument that extends its own list with it, or a variable with
// its pushes.
function fieldsOf(src, e) {
  e = e.trim().replace(/,$/, "").trim().replace(/\.clone\(\)$/, "");
  if (e.startsWith("vec![")) return vecFields(e);
  if (e.startsWith("[") && /\]\s*\.concat\(\)$/.test(e)) return splitTop(e.slice(1, closing(e, 0))).flatMap((x) => fieldsOf(src, x));
  const call = /^(\w+)\(\)$/.exec(e);
  if (call) {
    const at = src.search(new RegExp(`fn ${call[1]}\\(\\) -> Fields \\{`));
    if (at < 0) {
      const body = closureOf(call[1]);
      if (body === null) throw new Error(`fields schema.rs writes as ${e}`);
      return fieldsOf(src, body);
    }
    const open = src.indexOf("{", at);
    const body = src.slice(open + 1, closing(src, open)).trim();
    if (body.startsWith("vec![")) return vecFields(body);
    const v = /^let mut (\w+) = ([^;]+);/.exec(body);
    return withPushes(src, body, v[1], fieldsOf(src, v[2]));
  }
  // serving_grant_fields(vec![..]): `fn NAME(own: Fields) -> Fields { let
  // mut f = vec![..]; f.extend(own); f }`
  const withArg = /^(\w+)\(([\s\S]+)\)$/.exec(e);
  if (withArg) {
    const def = new RegExp(`fn ${withArg[1]}\\((\\w+): Fields\\) -> Fields \\{`).exec(src);
    if (def) {
      const open = src.indexOf("{", def.index);
      const body = src.slice(open + 1, closing(src, open)).trim();
      const v = /^let mut (\w+) = ([^;]+);/.exec(body);
      const own = fieldsOf(src, v[2]);
      const ext = new RegExp(`\\b${v[1]}\\.extend\\(${def[1]}\\)`).test(body) ? fieldsOf(src, withArg[2]) : [];
      return [...own, ...ext];
    }
  }
  if (/^\w+$/.test(e)) {
    const v = new RegExp(`let (?:mut )?${e}(?:: Fields)? = ([^;]+);`).exec(src);
    if (v[1].trim().startsWith("vec![")) {
      const at = v.index + v[0].indexOf("vec![");
      return withPushes(src, src.slice(at + v[0].length - v[0].indexOf("vec![")), e, vecFields(src.slice(at, closing(src, src.indexOf("[", at)) + 1)));
    }
    return withPushes(src, src.slice(v.index + v[0].length), e, fieldsOf(src, v[1]));
  }
  throw new Error(`fields schema.rs writes as ${e}`);
}
function withPushes(src, after, name, fields) {
  const out = [...fields];
  const re = new RegExp(`\\b${name}\\.push\\(`, "g");
  let m;
  // the pushes that follow the variable's own statement, up to its use
  const end = after.search(new RegExp(`s\\.insert\\(|\\n\\s*${name}\\s*\\n`));
  const scope = end < 0 ? after : after.slice(0, end + 1);
  while ((m = re.exec(scope))) {
    const open = m.index + m[0].length - 1;
    const t = scope.slice(open + 1, closing(scope, open)).trim();
    const [n, ty] = splitTop(t.slice(1, closing(t, 0)));
    const x = tyOf(ty);
    out.push([/"(\w+)"/.exec(n)[1], x.type, !!x.optional]);
  }
  return out;
}
// Rust source with every `//` comment removed to its line's end, except
// inside a string literal.
function uncommented(s) {
  return s.split("\n").map((line) => {
    let inStr = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (inStr) { if (c === "\\") i++; else if (c === '"') inStr = false; }
      else if (c === '"') inStr = true;
      else if (c === "/" && line[i + 1] === "/") return line.slice(0, i);
    }
    return line;
  }).join("\n");
}
let cached = null;
// The chain's structs by name, [[name, type, optional]], and its envelope
// operations: { code, name, primary } and opVersion 2's primaries.
export function chainTypes() {
  if (cached) return cached;
  // the registry's code, not its tests' private structs (EIP-712's own Mail)
  const full = readFileSync(SCHEMA, "utf8").replace(/\r\n/g, "\n");
  // its line comments dropped (outside string literals): a comment inside a
  // field list, as DecisionConfig's, would read as fields
  const src = uncommented(full.includes("#[cfg(test)]") ? full.slice(0, full.indexOf("#[cfg(test)]")) : full);
  SRC = src;
  const structs = {};
  const ins = /\bs\.insert\(\s*"(\w+)",\s*/g;
  let m;
  while ((m = ins.exec(src))) {
    const open = m.index + "s.insert".length;
    const args = splitTop(src.slice(open + 1, closing(src, open)));
    try { structs[m[1]] = fieldsOf(src, args[1]); } catch (_) { /* a struct no draft here names */ }
  }
  // a variant body's cases (SERVING_GRANT_CASES: [(1, "ServingGrantPost"),
  // (2, "ServingGrantOwn")]), and each later case's body, inserted as
  // `s.insert(body_name(own), ..)` with `let own = SERVING_GRANT_CASES[1].1;`
  const casesOf = {};
  const cdef = /pub const (\w+)_CASES: \[\(u16, &str\); \d+\] = \[([^\]]*)\];/g;
  while ((m = cdef.exec(src))) casesOf[m[1]] = [...m[2].matchAll(/\((\d+),\s*"(\w+)"\)/g)].map((c) => ({ case: Number(c[1]), primary: c[2] }));
  const later = /let (\w+) = (\w+)_CASES\[(\d+)\]\.1;/g;
  while ((m = later.exec(src))) {
    const c = (casesOf[m[2]] || [])[Number(m[3])];
    const at = src.indexOf(`s.insert(body_name(${m[1]}),`, m.index);
    if (!c || at < 0) continue;
    const open = at + "s.insert".length;
    const args = splitTop(src.slice(open + 1, closing(src, open)));
    try { structs[`${c.primary}Body`] = fieldsOf(src, args[1]); } catch (_) { /* unread: the table test says so */ }
    structs[c.primary] = [["header", "TxHeader", false], ["body", `${c.primary}Body`, false]];
  }
  // The registry extends its literal rows with the delegate module's rows.
  // Read the same declarations so the coverage check includes both operations.
  let opSource = src;
  if (src.includes("rows.extend(crate::wallet_delegates::op_rows());")) {
    const delegates = uncommented(readFileSync(new URL("wallet_delegates.rs", SCHEMA), "utf8").replace(/\r\n/g, "\n"));
    const codes = new Map([...delegates.matchAll(/pub const (WALLET_DELEGATE_\w+): u16 = (0x[\da-fA-F]+);/g)].map(([, name, code]) => [name, code]));
    const start = delegates.indexOf("pub fn op_rows()");
    const open = delegates.indexOf("{", start);
    if (start < 0 || open < 0 || codes.size !== 2) throw new Error("unread wallet delegate operation table");
    opSource += delegates.slice(open + 1, closing(delegates, open)).replace(/\(\s*(WALLET_DELEGATE_\w+),/g, (_, name) => "(" + codes.get(name) + ",");
  }
  const ops = [];
  const row = /\(\s*(0x[0-9A-Fa-f]{4}),\s*"(\w+)",\s*Some\("(\w+)"\),\s*Some\(/g;
  while ((m = row.exec(opSource))) {
    const open = m.index + m[0].length - 1;
    const e = opSource.slice(open + 1, closing(opSource, open));
    const op = { code: parseInt(m[1], 16), name: m[2], primary: m[3] };
    try { structs[`${m[3]}Body`] = fieldsOf(src, e); } catch (_) { op.unread = true; }
    structs[m[3]] = [["header", "TxHeader", false], ["body", `${m[3]}Body`, false]];
    if (casesOf[m[2]]) op.cases = casesOf[m[2]];
    ops.push(op);
  }
  cached = { structs, ops };
  return cached;
}

// The two profiles extend the class body without adding a general wallet
// type. Read those fields from their own registries, separately from s.
export function classProfiles() {
  const { structs } = chainTypes();
  const profiles = {};
  for (const fn of ["declaration_registry", "joint_registry"]) {
    const start = SRC.indexOf('pub fn ' + fn + '()');
    if (start < 0) throw new Error("schema.rs is missing " + fn);
    const brace = SRC.indexOf("{", start);
    const src = SRC.slice(brace + 1, closing(SRC, brace));
    const code = src.replace(/\s+/g, "");
    const step = /letstep=vec!(\[[^;]+\]);assert!\(structs\.insert\("Step",step\)\.is_none\(\)\);/.exec(code);
    const fields = /class\.extend\((\[[^;]+\])\);assert!\(structs\.insert\("ClassAdd2Body",class\)\.is_none\(\)\);/.exec(code);
    const primary = /letprimary=vec!(\[[^;]+\]);assert!\(structs\.insert\("ClassAdd2",primary\)\.is_none\(\)\);/.exec(code);
    if (!code.includes('letmutclass=structs["ClassAddBody"].clone();assert_eq!(class.len(),18);')
        || !step || !fields || !primary || !fields[1].includes('("schedule",list(st("Step"),8))')
        || !fields[1].includes('("equipParents",list(bn(32),4))')) {
      throw new Error("Cannot read the class extension in " + fn);
    }
    profiles[fn] = { step: vecFields(step[1]), primary: vecFields(primary[1]),
      body: [...structs.ClassAddBody, ...vecFields(fields[1])] };
  }
  return profiles;
}
// The primary types of a variant body's case: SERVING_GRANT's case 2 is
// ServingGrantOwn; null for another operation or case.
export function casePrimaryOf(opType, variantCase) {
  const op = chainTypes().ops.find((x) => x.code === Number(opType));
  const c = op && op.cases ? op.cases.find((x) => x.case === Number(variantCase)) : null;
  return c ? c.primary : null;
}
// The primary type of (opType, opVersion), as Registry::primary_type.
export function primaryOf(opType, opVersion = 1) {
  const { structs, ops } = chainTypes();
  const op = ops.find((x) => x.code === Number(opType));
  if (!op) return null;
  const name = Number(opVersion) === 1 ? op.primary : `${op.primary}${opVersion}`;
  return structs[name] ? name : null;
}
// The types a draft of `primary` carries: the domain, the primary and every
// struct it reaches, each as [{ name, type }].
export function typesOf(primary) {
  const { structs } = chainTypes();
  const out = { EIP712Domain: structs.EIP712Domain.map(([name, type]) => ({ name, type })) };
  const todo = [primary];
  while (todo.length) {
    const n = todo.pop();
    if (out[n]) continue;
    out[n] = structs[n].map(([name, type]) => ({ name, type }));
    for (const [, t] of structs[n]) { const b = t.replace(/\[\]$/, ""); if (structs[b]) todo.push(b); }
  }
  return out;
}

// ---------------------------------------------------------------- the node's draft
export const Z = "0x" + "0".repeat(64);
export const NET = "0x" + "5a17".repeat(16);
export const NOW = Date.UTC(2026, 11, 3, 12, 0, 0);
// GET /chain as the page holds it: rule version 9, base fees near rule
// version 5's floors (a transfer about 0.003).
export const CHAIN = {
  network_id: NET, rule_version: 9, currency: { asset_id: "0x" + "0".repeat(64), symbol: "$fake6529" },
  fees: { base: [{ resource: 0, kind: "bytes", per_unit: "1000000000" }, { resource: 1, kind: "ru", per_unit: "20000000000" }], transfer_max_work: 185300, transfer_most: "6900000000000000" },
};
// The check's context: this chain, the node's time and this computer's
// clock, both NOW.
export const ctx = (o = {}) => ({ chain: CHAIN, mainnet: false, now: NOW, clock: NOW, ...o });
const word = (a) => "0x" + "0".repeat(24) + String(a).slice(2).toLowerCase();
function nodeValue(type, v, structs) {
  const none = v === null || v === undefined;
  if (type.endsWith("[]")) return (v || []).map((x) => nodeValue(type.slice(0, -2), x, structs));
  // an absent optional struct is its zero, field by field (Registry::zero)
  if (structs[type]) return Object.fromEntries(structs[type].map(([n, t]) => [n, nodeValue(t, none ? undefined : v[n], structs)]));
  const u = /^u?int(\d+)$/.exec(type);
  if (u) { const n = BigInt(none ? 0 : String(v)); return Number(u[1]) <= 32 ? Number(n) : n.toString(); }
  const bn = /^bytes(\d+)$/.exec(type);
  if (bn) return none ? "0x" + "00".repeat(Number(bn[1])) : String(v).toLowerCase();
  if (type === "address") return none ? "0x" + "0".repeat(40) : String(v).toLowerCase();
  if (type === "bytes") return none ? "0x" : String(v).toLowerCase();
  if (type === "string") return none ? "" : String(v);
  if (type === "bool") return !!v;
  throw new Error(`no value for ${type}`);
}
// An operation's code from a request's opType: a code, 0x hex or its name.
export function codeOf(opType) {
  if (typeof opType === "string" && !/^0x/i.test(opType)) { const op = chainTypes().ops.find((x) => x.name === opType); return op ? op.code : NaN; }
  return Number(opType);
}
// Unsigned bytes whose header is `h`'s, as chain-tx writes them (schema
// 0x4001 version 1, the network, the header's first fields with no grant),
// then filler to `n` bytes: what rules.js headerOfUnsigned and wallet-api
// headerOfBytes read.
export function unsignedOf(h, net, n) {
  const hex = (x, bytes) => BigInt(x).toString(16).padStart(2 * bytes, "0");
  const raw = (x) => String(x).slice(2).toLowerCase();
  const head = "40010001" + raw(net) + hex(h.ruleVersion, 4) + raw(h.principal) + hex(h.keyType, 1) + raw(h.keyId) + "00" + hex(h.nonceLane, 4) + hex(h.nonce, 8) + hex(h.notBefore, 8) + hex(h.expiresAt, 8);
  return "0x" + head + "ab".repeat(Math.max(0, n - head.length / 2));
}
// The node's draft of a request `req` (the identity route's, chain-api
// draft.rs): `o.now` the node's time, `o.change(typedData)` a dishonest
// node's edit, made before its txId is figured (so the digest still
// matches, as a lying node's would). The node takes a tip as asked; a fee
// mode, a sponsor and an Ethereum read only with `o.honor` (a later route
// that takes them: this one drafts none). `o.realBytes`: unsigned bytes
// whose header is the draft's own.
export function honestDraft(req, o = {}, eip712Digest) {
  const { structs } = chainTypes();
  const code = codeOf(req.opType);
  const primary = req.variantCase !== undefined && Number(req.variantCase) !== 1 ? casePrimaryOf(code, req.variantCase) : primaryOf(code, req.opVersion || 1);
  if (!primary) throw new Error(`no type for ${req.opType}/${req.opVersion}`);
  // the node's own rule (chain-api draft.rs): `newSigners` only on a
  // POLICY_SET or RECOVERY_START at opVersion 2, else 400
  const takes = Number(req.opVersion || 1) === 2 && [0x0105, 0x0106].includes(code);
  if (req.newSigners !== undefined && !takes) throw Object.assign(new Error("newSigners: only on a POLICY_SET or RECOVERY_START at opVersion 2"), { status: 400 });
  const now = o.now === undefined ? NOW : o.now;
  const expiresAt = req.expiresAt !== undefined ? String(req.expiresAt) : String(now + (req.validForMs === undefined ? 3_600_000 : Number(req.validForMs)));
  const notBefore = req.notBefore !== undefined ? String(req.notBefore) : String(now - 60_000);
  const maxWork = req.maxWork !== undefined ? String(req.maxWork) : "425300";
  const entries = 1 + (req.cosigners || []).length + (req.newSigners || []).length;
  const unsignedBytes = 300 + 40 * ((req.body && req.body.nodes) || []).length;
  const sizeBytes = unsignedBytes + 120 * entries;
  const per = (k) => BigInt(CHAIN.fees.base.find((b) => b.kind === k).per_unit);
  const worst = BigInt(maxWork) * per("ru") + BigInt(sizeBytes) * per("bytes");
  const maxFee = req.maxFee !== undefined ? String(req.maxFee) : (worst * 2n + worst / 4n).toString();
  const hon = (k, d) => (o.honor && req[k] !== undefined ? req[k] : d);
  const header = {
    ruleVersion: CHAIN.rule_version, principal: req.principal ? String(req.principal).toLowerCase() : Z, keyType: req.keyType === undefined ? 1 : req.keyType, keyId: word(req.signer), authRef: Z,
    nonceLane: req.nonceLane || 0, nonce: req.nonce !== undefined ? String(req.nonce) : "7", notBefore, expiresAt, ethRefNumber: String(hon("ethRefNumber", "0")), ethRefHash: String(hon("ethRefHash", Z)).toLowerCase(),
    feeMode: Number(hon("feeMode", 3)), sponsorRef: String(hon("sponsorRef", Z)).toLowerCase(), maxFee, maxWork, tipPerRU: req.tipPerRu !== undefined ? String(req.tipPerRu) : "0",
  };
  const body = nodeValue(`${primary}Body`, req.body || {}, structs);
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: primary, types: typesOf(primary), message: { header, body } };
  if (o.change) o.change(typedData);
  return {
    txId: eip712Digest(typedData), opType: code, opVersion: Number(req.opVersion || 1), typedData,
    unsigned: o.realBytes ? unsignedOf(typedData.message.header, typedData.domain.salt, unsignedBytes) : "0x" + "ab".repeat(unsignedBytes),
    signatures: [], fee: { maxWork: String(typedData.message.header.maxWork), worst: worst.toString(), maxFee: String(typedData.message.header.maxFee), sizeBytes },
  };
}
