// The Transactions page's records with values (3 Dec): the
// record of every type the chain ran up to rule version 9, and of the
// waves' twenty, names what the node read of the transaction (its `op`,
// chain-api tx_ops.rs): the handle, the wallet, the member, the votes, the
// date. The record card's details list (txdetails.js) shows each of the
// op's own values under a plain name. And chain-api's tx_ops.rs, read
// here: every operation a block can hold has a record sentence, and every
// field its row writes has a plain name or a stated reason it isn't shown.
// Curation's four types, as the page signs them (chain.js TX_TYPES), are
// held to the spec's vectors.
//
//   node --test crates/node-ui/tools/txrecords312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { actions } from "./fixtures.mjs";

installDom();
const R = await import("../assets/records.js");
// the families' records too, as the page has them once it loads (the
// decisions' are the waves family's, settle.js txRecords)
await import("../assets/txfamilies.js");
const D = await import("../assets/txdetails.js");
const E = await import("../assets/explorer.js");
const L = await import("../assets/lib.js");
const I = await import("../assets/identity.js");

const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const STORY = FAKE.stories.awards, CHAIN = STORY.chain;
const clone = (x) => JSON.parse(JSON.stringify(x));
const short = (x, a, b) => L.short(x, a, b);

// ---------------------------------------------------------------- fixtures
// Made-up accounts: wallets 0x and 40 hex, identities and objects 0x and 64.
const WALLET = "0x6daa00000000000000000000000000000000dad1";
const W2 = "0x5e8400000000000000000000000000000000f134";
const W3 = "0x7c1100000000000000000000000000000000c3a9";
const YOU = "0x9f3300000000000000000000000000000000e5b7";
const ID = "0x" + "ab".repeat(30) + "cd01";
const BOB = "0x" + "5b".repeat(32);
const WAVE = "0x" + "7a".repeat(32), DECISION = "0x" + "6d".repeat(32), ENTRY = "0x" + "4e".repeat(32), GRANT = "0x" + "9a".repeat(32);
const CATEGORY = "0x" + "c4".repeat(32), KEY = "0x" + "e2".repeat(32), HASH = "0x" + "d3".repeat(32);
// Fri 1 Jan 2027 00:00 UTC, in ms and in seconds
const JAN1 = 1798761600000;
const NAMES = { [ID]: { handle: "samplealice", kind: "identity" }, [BOB]: { handle: "samplebob", kind: "identity" } };
// the made-up handles in their at-sign form, built here so the source
// itself holds no handle
const at = (x) => "\x40" + x;
const ALICE = at("samplealice"), BOBH = at("samplebob"), CAROL = at("samplecarol");
const ctx = (names = NAMES) => ({ unit: "$fake6529", mine: (a, own) => own === true || (own == null && a === YOU), name: (a) => names[a] || null });
// A TxView of `kind` signed by `from`, final in a block, its op decoded.
function txv(kind, from, op, o = {}) {
  return { id: "0x" + kind.slice(2).padStart(64, "8"), kind, from, to: null, amount: null, asset: null, fee: "220000000000000000", max_fee: "800000000000000000",
    computation: 100, nonce: 1, state: "final", result: { ok: true, code: "0x0000", detail: 0, words: "It went through." },
    block: { height: 57693, root: "0x" + "9d".repeat(32), position: 0, of: 1, time: JAN1 - 86400000, final: true, safe: true },
    final_time: JAN1 - 86000000, final_eta: null, own: null, op, ...o };
}
const said = (t, names) => R.sentence(R.txRecord(t, ctx(names)), ctx(names));
const asked = (t) => said({ ...t, state: "waiting_for_block", block: null, result: null, fee: null });
const tried = (t) => said({ ...t, state: "failed", result: { ok: false, code: "0x2101", detail: 0 } });
const yours = (t) => said({ ...t, own: "out" });

// A policy as tx_ops.rs writes one: version 1's members by kind word; a
// wallet's own rules (version 2) with each member's kind and its word.
const policy1 = (n) => ({ version: 1, members: [WALLET, W2, W3].slice(0, n).map((id) => ({ kind: "wallet", id })), nodes: 3 });
const policy2 = { version: 2, members: [{ kind: 1, kind_name: "wallet", id: W2 }, { kind: 1, kind_name: "wallet", id: W3 }, { kind: 3, kind_name: "helper", id: YOU }],
  nodes: 9, classes: ["money", "policy", "recovery", "everyday"], daily_limit: "100000000000000000000", recovery_delay_days: 7, solo_stop: W3, words: "Wallet rules set" };

// ---------------------------------------------------------------- tx_ops.rs
// The operations a block can hold (tx_ops.rs ENTRIES, each `code` named by
// a chain-tx constant or written as hex) and the fields their rows write.
const TX_OPS = readFileSync(new URL("../../chain-api/src/tx_ops.rs", import.meta.url), "utf8");
const TX_DIR = new URL("../../chain-tx/src/", import.meta.url);
const U16 = /pub const ([A-Z][A-Z0-9_]*): u16 = (0x[0-9A-Fa-f]{4});/g;
// ops.rs's `pub mod code`, which `code::NAME` names; any other module's
// u16 constants by their last name, where one value goes with it (an
// object kind may share an op's name: ids.rs kind::PTDH_GRANT).
const OPS_RS = readFileSync(new URL("ops.rs", TX_DIR), "utf8");
const codeAt = OPS_RS.indexOf("pub mod code {");
const CODE = new Map([...OPS_RS.slice(codeAt, OPS_RS.indexOf("\n}\n", codeAt)).matchAll(U16)].map((m) => [m[1], m[2].toLowerCase()]));
const CONSTS = new Map();
for (const f of readdirSync(TX_DIR).filter((x) => x.endsWith(".rs"))) {
  for (const m of readFileSync(new URL(f, TX_DIR), "utf8").matchAll(U16)) {
    if (!CONSTS.has(m[1])) CONSTS.set(m[1], new Set());
    CONSTS.get(m[1]).add(m[2].toLowerCase());
  }
}
// Each row's code as `0x` and 4 hex, lower case; a name no constant gives
// one value is an error, so a row can't go unread.
function entriesOf(src) {
  const start = src.indexOf("pub const ENTRIES");
  const body = src.slice(start, src.indexOf("\n];", start));
  const rows = [...body.matchAll(/Entry \{\s*code: ([A-Za-z0-9_:]+),\s*name: "([a-z0-9_]+)"/g)];
  assert.equal(rows.length, [...body.matchAll(/\bEntry \{/g)].length, "every row of ENTRIES read");
  return rows.map(([, c, name]) => {
    if (/^0x[0-9a-f]{4}$/i.test(c)) return { code: c.toLowerCase(), name };
    const last = c.split("::").pop();
    if (c === `code::${last}` && CODE.has(last)) return { code: CODE.get(last), name };
    const vs = CONSTS.get(last);
    assert.ok(vs && vs.size === 1, `${c}: one chain-tx constant gives its value`);
    return { code: [...vs][0], name };
  });
}
// The field names the rows write: a json! object's keys, a map's insert,
// a value set by name. Comments aside.
function fieldsOf(src) {
  const code = src.replace(/\/\/.*$/gm, "");
  const keys = [...code.matchAll(/"([a-z][a-z0-9_]*)"\s*:/g), ...code.matchAll(/\binsert\("([a-z][a-z0-9_]*)"/g), ...code.matchAll(/\["([a-z][a-z0-9_]*)"\]\s*=/g)].map((m) => m[1]);
  return [...new Set(keys)].sort();
}
const missing = (src) => entriesOf(src).filter((e) => !R.hasRecord(e.code)).map((e) => `${e.code} ${e.name}`);

test("tx_ops.rs: every operation a block can hold has its own record sentence", () => {
  const rows = entriesOf(TX_OPS);
  assert.ok(rows.length >= 64, `ENTRIES read whole: ${rows.length}`);
  assert.deepEqual(missing(TX_OPS), [], "an operation with no record sentence");
  // the check itself: a row with no sentence, by hex or by a constant, fails it
  const extra = TX_OPS.replace("pub const ENTRIES: &[Entry] = &[", "pub const ENTRIES: &[Entry] = &[\n    Entry {\n        code: 0x0FFF,\n        name: \"made_up\",\n        fields: |_, _| None,\n    },");
  assert.deepEqual(missing(extra), ["0x0fff made_up"]);
  assert.equal(R.hasRecord("0x0FFF"), false);
  assert.equal(R.hasRecord("0x0103"), true);
  assert.equal(R.hasRecord("constructor"), false, "only the table's own codes");
});

test("tx_ops.rs: every field its rows write has a plain name, or a stated reason it isn't shown", () => {
  // as the details list shows them: an operation with its own screen
  // (txdetails.js OWN_SCREEN) has no details there, so its fields aren't
  // read; nothing is hidden for it, so a later operation's field of the
  // same name still needs a plain name
  const keys = fieldsOf(shownOf(TX_OPS));
  assert.ok(keys.length > 150, `the rows' fields read whole: ${keys.length}`);
  const named = new Set(Object.keys(D.FIELDS));
  assert.deepEqual(keys.filter((k) => !named.has(k) && !D.HIDDEN.has(k)), [], "a field with no plain name and no reason");
  assert.deepEqual([...D.HIDDEN].filter((k) => named.has(k)), [], "a field both named and hidden");
  assert.deepEqual([...named, ...D.HIDDEN].filter((k) => !keys.includes(k)), [], "a name for a field no row writes");
  // the check itself: a new field with no name fails it
  const extra = TX_OPS.replace('"handle": text(&o.handle),', '"handle": text(&o.handle), "made_up_field": 1,');
  assert.deepEqual(fieldsOf(shownOf(extra)).filter((k) => !named.has(k) && !D.HIDDEN.has(k)), ["made_up_field"]);
  // and a field only an own-screen operation writes (its "price"), written
  // by another operation too, needs its plain name there
  assert.ok(fieldsOf(TX_OPS).includes("price") && !keys.includes("price"));
  const later = TX_OPS.replace('"handle": text(&o.handle),', '"handle": text(&o.handle), "price": 1,');
  assert.deepEqual(fieldsOf(shownOf(later)).filter((k) => !named.has(k) && !D.HIDDEN.has(k)), ["price"]);
  // each plain name reads as words: no field's code name, no underscore
  for (const [k, [label]] of Object.entries(D.FIELDS)) {
    for (const l of typeof label === "function" ? [label({}), label({ type: "role_grant", scope: WAVE }), label({ type: "vote_set" }), label({ type: "policy_cancel" }), label({ type: "capability_grant" }), label({ scope: "identity" })] : [label]) {
      assert.match(l, /^[A-Z][A-Za-z' ,]+$/, `${k}: ${l}`);
    }
  }
});

// The words tx_ops.rs writes as values (a code's word: `(KIND, "word")`, a
// match's `"device"`, a tuple's `("signed", …)`): every lower-case text in
// its code but a field's name (`"x":`, `insert("x"`, `["x"]`), a row's
// `name`, and a count's nouns.
// A list of field names can include lower-case names, even after the
// first comma. Only remove a literal list when its loop uses the names
// as keys. The same strings as values still need words on the page.
function withoutFieldLists(src) {
  return src
    .replace(/let omit: &\[&str\] = match code \{(?:\s*(?:0x[\da-f]+(?: \| 0x[\da-f]+)*|_) => &\[[\w", ]*\],)+\s*\};(?=\s*for name in omit \{\s*(?:op\.)?fields\.remove\(\*name\))/g, "")
    .replace(/let keep: &\[&str\] = match code \{(?:\s*0x[\da-f]+ => &\[[\w", ]*\],)+\s*_ => return None,\s*\};(?=\s*let mut fields = serde_json::Map::new\(\);\s*for &key in keep \{\s*fields\.insert\(key\.into\(\), data\["message"\]\["body"\]\.get\(key\))/g, "")
    .replace(/for k in \[(?:\s*"\w+",)+\s*\](?= \{\s*if let Some\(v\) = data\["message"\]\["body"\]\.get\(k\))/g, "");
}

function wordsOf(src) {
  const withoutNames = withoutFieldLists(src);
  const code = withoutNames.replace(/\/\/.*$/gm, "").replace(/count\([^;]*?"[^"]*"\s*,\s*"[^"]*"\)/g, "");
  const out = [];
  for (const m of code.matchAll(/(name:\s*)?(insert\()?(\[)?"([a-z][a-z0-9_]*)"(\s*:)?/g)) if (!m[1] && !m[2] && !m[3] && !m[5]) out.push(m[4]);
  return [...new Set(out)].sort();
}

// tx_ops.rs as far as Chain's details list shows it: without the rows of
// operations with their own screen (txdetails.js OWN_SCREEN) or whose
// screens are 6529.io's (txdetails.js ON_6529IO), whose details it leaves
// out, and without the constants and functions only those rows use.
const unshown = (name) => Object.prototype.hasOwnProperty.call(D.OWN_SCREEN, name) || D.ON_6529IO.has(name);
function shownOf(src) {
  let s = src.replace(/\n    Entry \{\n        code: [^\n]*\n        name: "([a-z0-9_]+)",[\s\S]*?\n    \},/g, (m, name) => (unshown(name) ? "" : m));
  for (let again = true; again;) {
    again = false;
    for (const m of [...s.matchAll(/\n(const ([A-Z][A-Z0-9_]*)\b[\s\S]*?;\n|fn ([a-z][a-z0-9_]*)\([\s\S]*?\n\}\n)/g)]) {
      const name = m[2] || m[3];
      if (s.split(new RegExp(`\\b${name}\\b`)).length - 1 > 1) continue;
      s = s.replace(m[0], "\n");
      again = true;
    }
  }
  return s;
}

test("key lists never hide a value or a list used for another purpose", () => {
  const omit = 'let omit: &[&str] = match code { 0x1031 | 0x1032 => &["proof", "evidence"], _ => &[], };';
  const remove = "for name in omit { fields.remove(*name)?; }";
  const keep = 'let keep: &[&str] = match code { 0x1441 => &["serial", "holder"], _ => return None, };';
  const copy = 'let mut fields = serde_json::Map::new(); for &key in keep { fields.insert(key.into(), data["message"]["body"].get(key)?.clone()); }';
  const keys = 'for k in ["quantity", "party",]';
  const select = ' { if let Some(v) = data["message"]["body"].get(k) { fields.insert(k.into(), v.clone()); } }';
  for (const [list, loop, word] of [[omit, remove, "evidence"], [keep, copy, "holder"], [keys, select, "party"]]) {
    assert.deepEqual(wordsOf(list + loop), []);
    assert.deepEqual(wordsOf(list), [word]);
    assert.deepEqual(wordsOf(list + loop + ' let result = "' + word + '";'), [word]);
    assert.deepEqual(wordsOf(list + " { consume_other_values(); }"), [word]);
  }
});

test("tx_ops.rs: every word it writes as a value has the page's words", () => {
  const fields = 'let omit: &[&str] = match code { 0x0b13 => &["proof", "evidence"], _ => &[], };';
  const remove = "for name in omit { op.fields.remove(*name)?; }";
  assert.deepEqual(wordsOf(fields + remove), []);
  assert.deepEqual(wordsOf(fields + remove + ' let result = "evidence";'), ["evidence"]);
  assert.deepEqual(wordsOf(fields), ["evidence"]);
  const words = wordsOf(shownOf(TX_OPS));
  assert.ok(words.length > 60 && words.includes("moderator") && words.includes("wallet_only") && words.includes("signed"), `the rows' words read whole: ${words.length}`);
  assert.ok(!words.includes("signer") && !words.includes("handle"), "a count's nouns and a field's name aren't words");
  assert.deepEqual(words.filter((w) => !D.knownWord(w)), [], "a word with no page word: it would read as Another kind");
  // the check itself: a new word with no page word fails it
  const extra = TX_OPS.replace('(wo::role::CURATOR, "curator")', '(wo::role::CURATOR, "curator"), (9, "made_up_word")');
  assert.notEqual(extra, TX_OPS);
  assert.deepEqual(wordsOf(shownOf(extra)).filter((w) => !D.knownWord(w)), ["made_up_word"]);
  assert.equal(D.knownWord("constructor"), false);
  // only the rows Chain's details list shows: an operation with its own
  // screen keeps its words to it; any other row's word still counts
  const inject = (name) => shownOf(TX_OPS.replace(`name: "${name}",`, `name: "${name}",\n        made: (1, "made_up_own_word"),`));
  assert.ok(!wordsOf(inject("nft_mint")).includes("made_up_own_word"), "an own-screen row's word is left out");
  assert.ok(wordsOf(inject("role_grant")).includes("made_up_own_word"), "another row's word counts");
  assert.ok(wordsOf(TX_OPS).filter((w) => !D.knownWord(w)).every((w) => !wordsOf(shownOf(TX_OPS)).includes(w)), "only own-screen rows' words go without page words");
  assert.ok(shownOf(TX_OPS).includes('name: "role_grant"') && !shownOf(TX_OPS).includes('name: "nft_mint"'));
  assert.deepEqual(Object.keys(D.OWN_SCREEN).filter((n) => !entriesOf(TX_OPS).some((e) => e.name === n)), [], "every own-screen operation is a row");
  assert.deepEqual([...D.ON_6529IO].filter((n) => !entriesOf(TX_OPS).some((e) => e.name === n)), [], "every operation whose screens are 6529.io's is a row");
  // a device's or a group's row: its fields and words are left out, another row's kept
  assert.ok(!shownOf(TX_OPS).includes('name: "private_group_payer_set"') && !shownOf(TX_OPS).includes('name: "mls_device_set"'));
  assert.ok(!wordsOf(inject("private_group_create")).includes("made_up_own_word"), "a 6529.io row's word is left out");
});

// tx_ops.rs's NOT_RUN, read from its own text: the operations no rule
// version runs, so no row reads one yet. The page may name one of them
// ahead of its row, to its code; any other name the page has needs a row.
const NOT_RUN_LINE = /\npub const NOT_RUN: \[u16; (\d+)\] = \[([^\]]*)\];/;
function notRunOf(src) {
  const m = src.match(NOT_RUN_LINE);
  assert.ok(m, "tx_ops.rs's NOT_RUN read");
  const codes = m[2].split(",").map((c) => c.trim()).filter((c) => c !== "");
  assert.ok(codes.length === Number(m[1]) && codes.every((c) => /^0x[0-9a-f]{4}$/i.test(c)), "every code of NOT_RUN read");
  return codes.map((c) => c.toLowerCase());
}

test("tx_ops.rs: each operation's name is the page's, to the same code", () => {
  const rows = entriesOf(TX_OPS);
  assert.deepEqual(rows.filter((e) => R.OP_CODE[e.name] !== e.code).map((e) => `${e.name} ${e.code}`), [], "a name the page maps to no code or another");
  const rowless = (src) => {
    const notRun = notRunOf(src);
    return Object.keys(R.OP_CODE).filter((n) => !rows.some((e) => e.name === n) && !notRun.includes(R.OP_CODE[n]));
  };
  assert.deepEqual(rowless(TX_OPS), [], "a name no row has, for an operation NOT_RUN doesn't list");
  // the check itself: each name the page has ahead of its row, its code
  // taken off NOT_RUN, needs a row
  const ahead = Object.keys(R.OP_CODE).filter((n) => !rows.some((e) => e.name === n));
  for (const n of ahead) {
    assert.equal(CODE.get(n.toUpperCase()), R.OP_CODE[n], `${n}: chain-tx's code::${n.toUpperCase()}, to the page's code`);
    const off = TX_OPS.replace(NOT_RUN_LINE, (m, k, list) => {
      const kept = list.split(",").map((c) => c.trim()).filter((c) => c !== "" && c.toLowerCase() !== R.OP_CODE[n]);
      return `\npub const NOT_RUN: [u16; ${Number(k) - 1}] = [${kept.join(", ")}];`;
    });
    assert.deepEqual(rowless(off), [n], `${n} off NOT_RUN`);
  }
});

// ---------------------------------------------------------------- the sentences
test("identities: the handle, the wallet, the rules' members, by the node's fields", () => {
  const create = txv("0x0101", WALLET, { type: "identity_create", identity: ID, handle: "samplecarol", legacy_id: null, doc_cid: null });
  assert.equal(said(create), `${short(WALLET)} created an identity with the handle ${CAROL}.`);
  assert.equal(yours(create), `You created an identity with the handle ${CAROL}.`);
  assert.equal(asked(create), `${short(WALLET)} asked to create an identity with the handle ${CAROL}.`);
  assert.equal(said({ ...create, op: { ...create.op, handle: null } }), `${short(WALLET)} created an identity.`, "from rule version 8, no handle with it");

  const cleared = txv("0x0102", ID, { type: "profile_replace", version: 3, doc_cid: null });
  assert.equal(said(cleared), `${ALICE} cleared what its identity shows.`);
  assert.equal(yours(cleared), "You cleared what your identity shows.");
  assert.equal(said({ ...cleared, op: { ...cleared.op, doc_cid: "0x01551220" + "c1".repeat(32) } }), `${ALICE} edited its identity.`);

  const claim = txv("0x0103", ID, { type: "handle_claim", handle: "samplebob", previous: null });
  assert.equal(said(claim), `${ALICE} claimed the handle ${BOBH}.`);
  const change = { ...claim, op: { type: "handle_claim", handle: "samplebob", previous: "samplealice" } };
  assert.equal(said(change), `${ALICE} changed its handle from ${ALICE} to ${BOBH}.`);
  assert.equal(yours(change), `You changed your handle from ${ALICE} to ${BOBH}.`);
  assert.equal(tried(change), `${ALICE} tried to change its handle from ${ALICE} to ${BOBH}.`);

  const rules = txv("0x0105", ID, { type: "policy_set", ...policy1(3) });
  assert.equal(said(rules), `${ALICE} set new signing rules with 3 wallets; a looser rule waits before it applies.`);
  assert.equal(asked(rules), `${ALICE} asked to set new signing rules with 3 wallets.`, "what waits is said only once done");
  const own = txv("0x0105", WALLET, { type: "policy_set", ...policy2 });
  assert.equal(said(own), `${short(WALLET)} set new signing rules with 2 signers and 1 recovery helper, and everyday payments up to 100.00 $fake6529 a day; a looser rule waits before it applies.`);
  assert.equal(said({ ...own, op: { ...own.op, classes: ["money", "policy", "recovery"] } }), `${short(WALLET)} set new signing rules with 2 signers and 1 recovery helper; a looser rule waits before it applies.`, "no everyday class: no daily limit");
  const recovery = txv("0x0106", WALLET, { type: "recovery_start", ...policy2, starters: [1] });
  assert.equal(said(recovery), `${short(WALLET)} started a recovery to new signing rules with 2 signers and 1 recovery helper, which waits before it applies.`);
  assert.equal(tried(recovery), `${short(WALLET)} tried to start a recovery to new signing rules with 2 signers and 1 recovery helper.`);
  assert.equal(said(txv("0x010a", ID, { type: "shared_create", account: "0x" + "15".repeat(32), ...policy1(3) })), `${ALICE} created a shared wallet with 3 members.`);

  const stop = (kind, proposal = null) => said(txv("0x010b", ID, { type: "policy_cancel", kind, proposal }));
  assert.equal(stop("weakening"), `${ALICE} stopped a waiting change to its signing rules.`);
  assert.equal(stop("recovery"), `${ALICE} stopped a recovery.`);
  assert.equal(stop("proposal", GRANT), `${ALICE} cancelled a proposed payment.`);
  assert.equal(stop(null), `${ALICE} cancelled a waiting change or proposal.`, "a kind this page has no word for: the plain sentence");

  // a wallet joins, leaves, keeps: the wallet first, by its address
  assert.equal(said(txv("0x010f", ID, { type: "identity_join", wallet: W2 })), `${short(W2)} joined identity ${ALICE}.`);
  assert.equal(said(txv("0x010f", ID, { type: "identity_join", wallet: YOU })), `You joined identity ${ALICE}.`);
  assert.equal(said(txv("0x010e", ID, { type: "identity_leave", wallet: W2 })), `${short(W2)} left identity ${ALICE}.`);
  assert.equal(said(txv("0x010d", ID, { type: "identity_keep", wallet: W2 })), `${short(W2)} voted to keep identity ${ALICE} together.`);
  assert.equal(said(txv("0x010d", ID, null)), `A wallet of identity ${ALICE} voted to keep it together.`, "no fields: as before");
  assert.equal(said(txv("0x0110", ID, { type: "identity_remove", wallet: W2 })), `${ALICE} removed the wallet ${short(W2)}.`);
});

test("delegations and permissions: the delegate or the grantee, and until when", () => {
  const deleg = (kind, o = {}) => txv(kind, ID, { type: kind === "0x0120" ? "delegation_set" : "delegation_revoke", scope: "identity", holder: ID, collection: I.ALL_COLLECTIONS, all_collections: true,
    delegate: W2, use_case: 2, all_tokens: true, token_id: null, ...(kind === "0x0120" ? { expiry_s: String(JAN1 / 1000) } : {}), ...o });
  assert.equal(said(deleg("0x0120")), `${ALICE} gave ${short(W2)} a delegation, until Fri 1 Jan 2027.`);
  assert.equal(said(deleg("0x0120", { expiry_s: null })), `${ALICE} gave ${short(W2)} a delegation, with no end date.`);
  assert.equal(said(deleg("0x0120", { expiry_s: String(I.NEVER) })), `${ALICE} gave ${short(W2)} a delegation, with no end date.`, "NFTDelegation's never");
  assert.equal(R.NEVER_S, I.NEVER, "one never");
  assert.equal(said(deleg("0x0120", { use_case: 998 })), `${ALICE} appointed ${short(W2)} as a delegation manager, until Fri 1 Jan 2027.`);
  assert.equal(said(deleg("0x0121")), `${ALICE} revoked the delegation to ${short(W2)}.`);
  assert.equal(said(deleg("0x0121", { use_case: 998 })), `${ALICE} cancelled ${short(W2)} as a delegation manager.`);
  assert.equal(said(deleg("0x0121", { delegate: YOU })), `${ALICE} revoked the delegation to you.`);

  const permit = (o) => txv("0x0301", ID, { type: "capability_grant", grant: GRANT, grantee_kind: "key", grantee: KEY, grantee_key_type: 2, grantee_key_type_name: "ed25519",
    grantee_public_key: "0x" + "e2".repeat(32), ops: ["vote_set"], flags: 0, flag_names: [], scopes: [], budgets: [], not_before: 0, expires_at: JAN1, accept_mode: "none", ...o });
  assert.equal(said(permit()), `${ALICE} gave an app or device permission to vote on a submission on its behalf, until Fri 1 Jan 2027.`);
  assert.equal(yours(permit()), "You gave an app or device permission to vote on a submission on your behalf, until Fri 1 Jan 2027.");
  assert.equal(said(permit({ grantee_kind: "identity", grantee: BOB, expires_at: 0 })), `${ALICE} gave ${BOBH} permission to vote on a submission on its behalf.`);
  assert.equal(said(permit({ grantee_kind: null })), `${ALICE} gave someone permission to act for it.`, "a grantee kind with no word: the plain sentence");
  // what it may sign: up to three kinds by name, more counted, none as "act"
  assert.equal(said(permit({ ops: ["vote_set", "poll_ballot_set", "profile_replace"] })), `${ALICE} gave an app or device permission to vote on a submission, answer a poll and edit its identity on its behalf, until Fri 1 Jan 2027.`);
  assert.equal(yours(permit({ ops: ["poll_ballot_set", "profile_replace"] })), "You gave an app or device permission to answer a poll and edit your identity on your behalf, until Fri 1 Jan 2027.");
  assert.equal(said(permit({ ops: ["vote_set", "poll_ballot_set", "rating_set", "submission_create"] })), `${ALICE} gave an app or device permission to sign 4 kinds of transaction on its behalf, until Fri 1 Jan 2027.`);
  assert.equal(said(permit({ ops: ["0x7777"] })), `${ALICE} gave an app or device permission to sign 1 kind of transaction on its behalf, until Fri 1 Jan 2027.`, "a kind this page has no record of: counted");
  assert.equal(said(permit({ ops: ["identity_join"] })), `${ALICE} gave an app or device permission to sign 1 kind of transaction on its behalf, until Fri 1 Jan 2027.`, "a kind whose sentence starts with another wallet: counted");
  assert.equal(said(permit({ ops: [] })), `${ALICE} gave an app or device permission to act on its behalf, until Fri 1 Jan 2027.`);
  // whose it is, said once: "on its behalf", never "for it" after a kind that names its own
  for (const ops of [["profile_replace"], ["poll_ballot_set", "profile_replace"], []]) {
    for (const w of [said(permit({ ops })), yours(permit({ ops }))]) assert.doesNotMatch(w, /\bfor (it|you)\b/, w);
  }
  assert.equal(R.opAsk("constructor"), null);
  assert.equal(R.opAsk("rating_set", { from: ID }, ctx()), "give a rating");
  const answer = (accept) => txv("0x0302", ID, { type: "capability_accept", grant: GRANT, version: 0, accept });
  assert.equal(said(answer(true)), `${ALICE} accepted a permission it was given.`);
  assert.equal(yours(answer(false)), "You turned down a permission you were given.");
});

test("the waves' twenty: what the node read, never a wave's or a decision's ID", () => {
  const wave = (kind, type, o) => said(txv(kind, ID, { type, ...o }));
  assert.equal(wave("0x0401", "group_create", { group: GRANT, controller: null, visibility: "public", def_hash: null, predicate_mode: "list_only", clauses: [], includes: [{ kind: "identity", member: BOB }, { kind: "address", member: W2 }], excludes: [] }), `${ALICE} created a group of 2 members.`);
  const clause = (metric) => ({ metric, category: null, rater: null, min: "1000", max: "0" });
  assert.equal(wave("0x0401", "group_create", { predicate_mode: "all_clauses", clauses: [clause("tdh"), clause("level"), clause("tdh")], includes: [], excludes: [] }), `${ALICE} created a group set by TDH and level.`);
  assert.equal(wave("0x0402", "group_replace", { group: GRANT, version: 2, predicate_mode: "list_only", clauses: [], includes: [{ kind: "identity", member: BOB }], excludes: [] }), `${ALICE} changed a group to 1 member.`);
  assert.equal(wave("0x0402", "group_replace", { predicate_mode: "all_clauses", clauses: [clause("rep")], includes: [], excludes: [] }), `${ALICE} changed a group to one set by REP.`);
  assert.equal(wave("0x0403", "role_grant", { scope: WAVE, role: "moderator", member: BOB, expires_at: 0, version: 0 }), `${ALICE} made ${BOBH} a moderator of a wave.`);
  assert.equal(wave("0x0403", "role_grant", { scope: WAVE, role: "admin", member: BOB, expires_at: JAN1, version: 0 }), `${ALICE} made ${BOBH} an admin of a wave, until Fri 1 Jan 2027.`);
  assert.equal(wave("0x0403", "role_grant", { scope: WAVE, role: null, member: BOB, expires_at: 0, version: 0 }), `${ALICE} gave ${BOBH} a role in a wave.`);
  assert.equal(wave("0x0404", "role_revoke", { scope: WAVE, role: "curator", member: BOB, version: 1 }), `${ALICE} took back the curator role in a wave from ${BOBH}.`);
  assert.equal(wave("0x0501", "wave_create", { wave: WAVE, wave_type: "chat", controller: null }), `${ALICE} created a chat wave.`);
  assert.equal(wave("0x0501", "wave_create", { wave: WAVE, wave_type: null }), `${ALICE} created a wave.`);
  assert.equal(wave("0x0502", "wave_policy_replace", { wave: WAVE, decision: DECISION }), `${ALICE} changed a decision's rules.`);
  assert.equal(wave("0x0502", "wave_policy_replace", { wave: WAVE, decision: null }), `${ALICE} changed a wave's rules.`);
  assert.equal(wave("0x0503", "wave_close", { wave: WAVE, version: 4, disposition: "archive" }), `${ALICE} closed and archived a wave.`);
  const mod = (n) => ({ wave: WAVE, policy_version: 1, action: "disqualify", subjects: Array.from({ length: n }, () => ({ subject: ENTRY, version: 1 })), reason_hash: null, until: 0 });
  assert.equal(wave("0x0504", "moderation_decide", mod(1)), `${ALICE} disqualified a submission in a wave.`);
  assert.equal(wave("0x0504", "moderation_decide", mod(3)), `${ALICE} disqualified 3 submissions in a wave.`);
  assert.equal(wave("0x0601", "wave_pause_set", { decision: DECISION, start: JAN1 - 86400000, end: JAN1 }), `${ALICE} paused a decision until Fri 1 Jan 2027.`, "started at its block: until");
  // a start after its block: from and until; on one day, by the hour
  assert.equal(wave("0x0601", "wave_pause_set", { decision: DECISION, start: JAN1, end: JAN1 + 2 * 86400000 }), `${ALICE} paused a decision from Fri 1 Jan 2027 until Sun 3 Jan 2027.`);
  assert.equal(wave("0x0601", "wave_pause_set", { decision: DECISION, start: JAN1 + 12 * 3600000, end: JAN1 + 18 * 3600000 }), `${ALICE} paused a decision on Fri 1 Jan 2027 from 12:00 to 18:00 UTC.`);
  assert.equal(wave("0x0601", "wave_pause_set", { decision: DECISION, start: JAN1, end: 0 }), `${ALICE} paused a decision from Fri 1 Jan 2027.`, "no end set");
  assert.equal(asked(txv("0x0601", ID, { type: "wave_pause_set", decision: DECISION, start: JAN1 - 86400000, end: JAN1 })), `${ALICE} asked to pause a decision from Thu 31 Dec 2026 until Fri 1 Jan 2027.`, "no block yet: from its start");
  assert.equal(wave("0x0601", "wave_pause_set", { decision: DECISION, start: 0, end: 0 }), `${ALICE} set a pause in a decision.`);
  const vote = (amount) => txv("0x0606", ID, { type: "vote_set", decision: DECISION, config_version: 1, entry: ENTRY, amount, prior_version: "0", budget_scope: "decision" });
  assert.equal(said(vote("500")), `${ALICE} voted 500 on a submission.`);
  assert.equal(said(vote("-1200")), `${ALICE} voted −1,200 on a submission.`);
  assert.equal(said(vote("0")), `${ALICE} took back its vote on a submission.`);
  assert.equal(yours(vote("0")), "You took back your vote on a submission.");
  assert.equal(asked(vote("500")), `${ALICE} asked to vote 500 on a submission.`);
  assert.equal(wave("0x0607", "poll_create", { poll: GRANT, wave: WAVE, option_count: 3, max_choices: 1, close_time: JAN1 }), `${ALICE} created a poll with 3 choices, closing Fri 1 Jan 2027.`);
  assert.equal(wave("0x0608", "poll_ballot_set", { poll: GRANT, selection: 5, prior_version: 0, wallet: W2 }), `${ALICE} answered a poll, choosing options 1 and 3.`);
  assert.equal(wave("0x0608", "poll_ballot_set", { poll: GRANT, selection: 2, prior_version: 0, wallet: W2 }), `${ALICE} answered a poll, choosing option 2.`);
  assert.deepEqual([0, -1, 1.5, 2 ** 32, "x"].map(R.pollChoices), [[], [], [], [], []], "no choice from a value that isn't one");
  assert.deepEqual(R.pollChoices(2 ** 31), [32]);
  assert.equal(wave("0x060a", "vote_release", { decision: DECISION, voter: ID }), `${ALICE} took back its votes in a decision.`);
  assert.equal(said(txv("0x060a", WALLET, { type: "vote_release", decision: DECISION, voter: BOB })), `${short(WALLET)} released the votes of ${BOBH} in a decision.`);
  assert.equal(wave("0x0610", "decision_create", { decision: DECISION, wave: WAVE, config: { kind: "rank" } }), `${ALICE} created a decision that ranks its submissions.`);
  assert.equal(wave("0x0610", "decision_create", { decision: DECISION, wave: WAVE, config: { kind: "approve" } }), `${ALICE} created a decision that approves submissions by vote.`);
});

test("ratings and awards: what was given and to whom; how awards are paid, how much was claimed", () => {
  const rate = (o) => txv("0x0701", ID, { type: "rating_set", matter: "rep", target_kind: "identity", target: BOB, category: CATEGORY, category_name: "Samplecraft", value: "1000", prior_version: "0", ...o });
  assert.equal(said(rate()), `${ALICE} rated ${BOBH} 1,000 REP for Samplecraft.`);
  assert.equal(said(rate({ value: "0" })), `${ALICE} took back the REP for Samplecraft given to ${BOBH}.`);
  assert.equal(said(rate({ matter: "nic", category: null, category_name: null, value: "-50" })), `${ALICE} rated ${BOBH} −50 NIC.`);
  assert.equal(said(rate({ target_kind: "wave", target: WAVE, category: null, category_name: null, value: "200" })), `${ALICE} rated a wave 200 REP.`);
  assert.equal(said(rate({ target: YOU.padEnd(66, "0") })), `${ALICE} rated ID ${short(YOU.padEnd(66, "0"))} 1,000 REP for Samplecraft.`);
  assert.equal(said(rate({ value: "lots" })), `${ALICE} gave a rating.`, "a value that isn't a number: the plain sentence");

  const delivery = (mode) => txv("0x0904", WALLET, { type: "award_delivery_set", mode });
  assert.equal(said(delivery("auto")), `${short(WALLET)} chose to have its awards paid automatically.`);
  assert.equal(yours(delivery("claim")), "You chose to have your awards held until claimed.");
  assert.equal(said(delivery(null)), `${short(WALLET)} chose how its awards are paid.`);
  const claim = (o) => txv("0x0905", WALLET, { type: "award_claim", amount: "8200000000000000000", all: false, max_credits: 64, ...o });
  assert.equal(yours(claim()), "You claimed 8.20 $fake6529 of your awards.");
  assert.equal(yours(claim({ amount: "0", all: true })), "You claimed all your awards.");
  assert.equal(tried(claim()), `${short(WALLET)} tried to claim 8.20 $fake6529 of its awards.`);
});

test("without the node's fields, or with another type's, each type keeps its plain sentence", () => {
  const plainOf = { "0x0101": "created an identity", "0x0103": "claimed a handle", "0x0105": "set new signing rules; a looser rule waits before it applies", "0x0403": "gave a role in a wave",
    "0x0606": "voted on a submission", "0x0701": "gave a rating", "0x0905": "claimed its awards", "0x0120": "added a delegation" };
  for (const [kind, words] of Object.entries(plainOf)) {
    assert.equal(said(txv(kind, ID, null)), `${ALICE} ${words}.`, `${kind}: no op`);
    assert.equal(said(txv(kind, ID, { type: "balance_transfer", amount: "5", recipient: W2 })), `${ALICE} ${words}.`, `${kind}: another type's op`);
  }
});

test("the new sentences: plain words, a sentence each, no code, no field's name", () => {
  const BANNED = /\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|simply|just|easily|nonce|principal|body|coming soon)\b|!/i;
  const RAW = /0x0[0-9a-f]{3}\b|\b[A-Z]+_[A-Z_]+\b|Operation/i;
  const ops = [
    txv("0x0101", WALLET, { type: "identity_create", handle: "samplecarol" }), txv("0x0102", ID, { type: "profile_replace", doc_cid: null }),
    txv("0x0103", ID, { type: "handle_claim", handle: "samplebob", previous: "samplealice" }), txv("0x0105", WALLET, { type: "policy_set", ...policy2 }),
    txv("0x0106", ID, { type: "recovery_start", ...policy1(2) }), txv("0x010b", ID, { type: "policy_cancel", kind: "weakening" }),
    txv("0x0301", ID, { type: "capability_grant", grantee_kind: "key", grantee: KEY, expires_at: JAN1 }), txv("0x0403", ID, { type: "role_grant", role: "moderator", member: BOB }),
    txv("0x0606", ID, { type: "vote_set", amount: "500" }), txv("0x0701", ID, { type: "rating_set", matter: "rep", target_kind: "identity", target: BOB, category_name: "Samplecraft", value: "3" }),
    txv("0x0904", WALLET, { type: "award_delivery_set", mode: "claim" }), txv("0x0905", WALLET, { type: "award_claim", amount: "1", all: false }),
  ];
  for (const t of ops) {
    for (const w of [said(t), yours(t), asked(t), tried(t)]) {
      assert.doesNotMatch(w, BANNED, w);
      assert.doesNotMatch(w, RAW, w);
      assert.match(w, /^[A-Z@0]/, `starts as a sentence: ${w}`);
      assert.match(w, /\.$/, `ends as one: ${w}`);
      assert.doesNotMatch(w, /\byou (?:its|was)\b|\bof you\b|\{/i, `a "you" or a pronoun that doesn't read: ${w}`);
    }
  }
});

// ---------------------------------------------------------------- the details list
// The rows as the page reads them: "Name: value", each element's words
// apart, white space as one space.
const flat = (x) => textOf(L.h("div", x));
const when = (s) => L.whenHere(s).replace(/\s+/g, " ").trim();
const rowsText = (t, names) => D.opDetails(t, { ...ctx(names), href: (a) => `/chain/account/${a}` }).map(([k, v]) => `${k}: ${flat(v)}`);

test("the details name the recorded minute, release request and action count without showing omitted items", () => {
  const anchor = { type: "anchor_post", namespace: 3, window: JAN1 / 60000, mode: 2, root: HASH, leafCount: 3, detailsOmitted: true };
  assert.deepEqual(rowsText(txv("0x1020", WALLET, anchor)), [
    "List: Champion commitments", `Minute covered: ${when(JAN1 / 1000)}`, `List's fingerprint: ${short(HASH, 6, 4)}`,
  ]);
  const release = { type: "bind_release", workId: ID, classIndex: 1, step: 255, move: 1, value: "0" };
  assert.deepEqual(rowsText(txv("0x1446", WALLET, release)), ["Requested change: Remove the identity restriction"]);
  const request = { type: "mixed_request", count: 2, opTypes: [0x0701, 0x0606], detailsOmitted: true };
  assert.deepEqual(rowsText(txv("0x0702", WALLET, request)), ["Actions in the request: 2"]);
  assert.deepEqual(rowsText(txv("0x0702", WALLET, { ...request, count: -1, root: HASH })), []);
});

test("pool swaps show the signed limit without claiming a fill", () => {
  const t = txv("0x1504", WALLET, { type: "pool_swap", pool: GRANT, asset_in: ID, amount_in: "1000000000000000001", min_out: "42" });
  assert.deepEqual(rowsText(t), [
    `Pool: ${short(GRANT, 6, 4)}`, `Asset to swap: ${short(ID, 6, 4)}`,
    "Offered, base units: 1,000,000,000,000,000,001", "Minimum return, base units: 42",
  ]);
  assert.match(said(t), /placed a swap in a pool/);
});

test("the details list: each value under a plain name, the chain's checks and proofs left out", () => {
  assert.deepEqual(rowsText(txv("0x0403", ID, { type: "role_grant", scope: WAVE, role: "moderator", member: BOB, expires_at: JAN1, version: 3 })),
    [`Wave: ${short(WAVE, 6, 4)}`, "Role: Moderator", `Member: ${BOBH} ${BOB}`, `Ends: ${when(JAN1 / 1000)}`]);
  // a rating's category by its name; the ID the chain derives from it left out
  assert.deepEqual(rowsText(txv("0x0701", ID, { type: "rating_set", matter: "rep", target_kind: "identity", target: BOB, category: CATEGORY, category_name: "Samplecraft", value: "-1000", prior_version: "2" })),
    ["What: REP", "Given to: An identity", `To: ${BOBH} ${BOB}`, "Category: Samplecraft", "Amount: −1,000"]);
  // this computer's own account as "you", beside its address
  assert.deepEqual(rowsText(txv("0x0105", WALLET, { type: "policy_set", ...policy2 })),
    [`Members: A wallet: ${W2} A wallet: ${W3} A recovery helper: you ${YOU}`, "Rules for: Money, Signing rules, Recovery and Everyday", "Everyday payments a day: 100.00 $fake6529", "A recovery waits: 7 days", `May stop a recovery alone: ${W3}`]);
  assert.deepEqual(rowsText(txv("0x0120", ID, { type: "delegation_set", scope: "identity", holder: ID, collection: I.ALL_COLLECTIONS, all_collections: true, delegate: W2, use_case: 2, all_tokens: false, token_id: "42", expiry_s: String(JAN1 / 1000) })),
    ["Whose: Every wallet of the identity", `For: ${ALICE} ${ID}`, `Collection: Any collection ${I.ALL_COLLECTIONS}`, "Every collection: Yes", `Delegate: ${W2}`, "Use: Minting / Allowlist", "Every token: No", "Token: #42", `Ends: ${when(JAN1 / 1000)}`]);
  assert.deepEqual(rowsText(txv("0x0608", ID, { type: "poll_ballot_set", poll: GRANT, selection: 6, prior_version: 1, wallet: YOU })),
    [`Poll: ${short(GRANT, 6, 4)}`, "Choices: Options 2 and 3", "Wallet: you " + YOU]);
  assert.deepEqual(rowsText(txv("0x0606", ID, { type: "vote_set", decision: DECISION, config_version: 1, entry: ENTRY, amount: "1500", prior_version: "4", budget_scope: "entry" })),
    [`Decision: ${short(DECISION, 6, 4)}`, `Submission: ${short(ENTRY, 6, 4)}`, "Votes: 1,500", "Vote credit: Per submission"]);
  // nested: a decision's settings, a proposal's payment, each line by the same names
  const dec = rowsText(txv("0x0610", ID, { type: "decision_create", decision: DECISION, wave: WAVE, version: 2, submit_group: { group: GRANT, version: 1 }, vote_group: null, metadata_cid: null,
    config: { kind: "rank", credit_source: "tdh", credit_param: null, creditor: null, credit_scope: "decision", credit_mode: "current", min_vote: "1", max_vote: "5000", per_entry_cap: "0", participation_start: JAN1, participation_end: 0, voting_start: 0, voting_end: 0, first_result: 0, gaps: ["86400000", "3600000"], rolling: true, schedule_end: 0, time_lock: "0", winners_per_result: 3, max_entries_per_author: 2, outcome_template_hash: null, ballots: "public", threshold: "0", hold_ms: "5400000", max_winners: 0 } }));
  assert.deepEqual(dec.slice(0, 3), [`Decision: ${short(DECISION, 6, 4)}`, `Wave: ${short(WAVE, 6, 4)}`, `Who submits: ${short(GRANT, 6, 4)}`]);
  assert.equal(dec[3], `Settings: Kind: Ranks its submissions Votes come from: TDH Vote credit: Per decision Credit counted: As it stands when each vote is cast Smallest vote: 1 Largest vote: 5,000 Most votes for one submission: 0 Submissions open: ${when(JAN1 / 1000)} Between results: 1 day 1 hour Repeats: Yes Winners each result: 3 Most submissions each: 2 Ballots: Public Votes to approve: 0 Held for: 1 hour and 30 minutes Most winners: 0`);
  // a 64-digit account the node doesn't name: "ID" and the whole ID
  const SH = "0x" + "15".repeat(32);
  assert.deepEqual(rowsText(txv("0x0108", ID, { type: "proposal_create", proposal: GRANT, account: SH, expires_at: 0, action: { type: "balance_transfer", recipient: W2, recipient_kind: "address", amount: "40000000000000000000", asset: HASH, memo: null } })),
    [`Proposal: ${short(GRANT, 6, 4)}`, `Shared wallet: ID ${SH}`, `Action: Kind: A transfer To: ${W2} Kind of account: A wallet Amount: 40.00 $fake6529 Asset: ${short(HASH, 6, 4)}`]);
  // the account of a validator seat (rule version 12) is the wallet for
  // the seat, never a shared wallet; a shared wallet's still says so
  assert.deepEqual(rowsText(txv("0x0141", ID, { type: "validator_seat_set", account: W2, words: "Validator seat set" })), [`Wallet for the validator seat: ${W2}`]);
  assert.deepEqual(rowsText(txv("0x010a", ID, { type: "shared_create", account: SH, ...policy1(3) })).filter((r) => r.startsWith("Shared wallet")), [`Shared wallet: ID ${SH}`]);
  // a permission: what the app or device may sign, each kind in words
  assert.deepEqual(rowsText(txv("0x0301", ID, { type: "capability_grant", grant: GRANT, grantee_kind: "key", grantee: KEY, grantee_key_type: 2, grantee_key_type_name: "ed25519",
    grantee_public_key: "0x" + "e2".repeat(32), ops: ["vote_set", "profile_replace", "0x7777"], flags: 1, flag_names: ["proxy_use"], scopes: [{ object_kind: 5, object_kind_name: "wave", object: WAVE }],
    budgets: [{ kind: "fee", asset: null, limit: "2000000000000000000" }, { kind: "rep", asset: null, limit: "500" }], not_before: 0, expires_at: JAN1, accept_mode: "none" })),
  [`Permission: ${short(GRANT, 6, 4)}`, "Given to: An app or device", `To: ${short(KEY, 6, 4)}`, "Kind of key: An app's key", `Key: ${short("0x" + "e2".repeat(32), 6, 4)}`,
    "May sign: Vote on a submission Edit its identity Another kind of transaction", "Also: May act through another app", `Limited to: A wave ${short(WAVE, 6, 4)}`,
    "Limits: Fees: up to 2.00 $fake6529 REP: up to 500", `Ends: ${when(JAN1 / 1000)}`, "Must accept: No"]);
  // a detail: who may set it, in words
  assert.deepEqual(rowsText(txv("0x0131", ID, { type: "profile_statement_set", statement: HASH, slot: 2, version: 0, statement_type: 0x8001, statement_class: "wallet_only", content_hash: HASH, set_by: "wallet" })).filter((r) => r.startsWith("Who may set it")), ["Who may set it: Only a wallet of the identity"]);
  // a list longer than the details show: the rest counted
  const many = rowsText(txv("0x0401", ID, { type: "group_create", group: GRANT, predicate_mode: "list_only", clauses: [], includes: Array.from({ length: D.DETAILS_MAX + 3 }, () => ({ kind: "address", member: W2 })), excludes: [] }));
  assert.match(many.find((r) => r.startsWith("Listed:")), new RegExp(`and 3 more$`));
  // a word the page doesn't know: "Another kind", never the word itself
  assert.deepEqual(rowsText(txv("0x0403", ID, { type: "role_grant", scope: WAVE, role: "made_up_role", member: BOB, expires_at: 0, version: 0 }))[1], "Role: Another kind");
  // a transfer's page shows its recipient and amount already: only the rest
  assert.deepEqual(rowsText({ ...txv("0x0901", WALLET, { type: "balance_transfer", recipient: W2, recipient_kind: "address", amount: "5", asset: HASH, memo: KEY }), kind: "transfer" }), [`Note: ${short(KEY, 6, 4)}`]);
  // no op, an op of no fields: no rows
  assert.deepEqual(D.opDetails(txv("0x0103", ID, null)), []);
  assert.deepEqual(D.opDetails(txv("0x0103", ID, [])), []);
});

test("escrow and fee sponsors: each value in their screens' words, a prize's places by place, no limit said as such", () => {
  const ESC = "0x" + "e5".repeat(32);
  const e18 = (n) => `${n}000000000000000000`;
  assert.deepEqual(rowsText(txv("0x0b01", WALLET, { type: "escrow_create", escrow: ESC, template: "controlled", asset: HASH, target: e18(30), initial_amount: e18(10), controller_kind: "address", controller: W2,
    decision: null, result_time: null, deadline: JAN1, refund_to: null, payouts: [{ rank: 0, payee: W3, amount: e18(30) }] })),
  [`Escrow: ${short(ESC, 6, 4)}`, "Kind: A held payment", "Total: 30.00 $fake6529", "Put in now: 10.00 $fake6529", `Who can release it: A wallet: ${W2}`,
    `Comes back if not paid out by: ${when(JAN1 / 1000)}`, `Pays out to: ${W3} , 30.00 $fake6529`]);
  // an identity that can release it, its handle not known here: said as an identity all the same
  const UNKNOWN = "0x" + "77".repeat(32);
  assert.ok(rowsText(txv("0x0b01", WALLET, { type: "escrow_create", escrow: ESC, template: "controlled", asset: HASH, target: e18(1), initial_amount: e18(1), controller_kind: "identity", controller: UNKNOWN }))
    .includes(`Who can release it: An identity: ID ${UNKNOWN}`));
  // the asset is the chain's own currency, always, and Total names it: only a transfer's other ops show it
  assert.ok(!rowsText(txv("0x0b01", WALLET, { type: "escrow_create", escrow: ESC, asset: HASH })).some((r) => r.startsWith("Asset")));
  assert.deepEqual(rowsText(txv("0x0b01", WALLET, { type: "escrow_create", escrow: ESC, template: "prize", asset: HASH, target: e18(30), initial_amount: e18(30), controller_kind: null, controller: null,
    decision: DECISION, result_time: JAN1, deadline: JAN1 + 7 * 86_400_000, refund_to: W2, payouts: [{ rank: 1, payee: null, amount: e18(20) }, { rank: 2, payee: null, amount: e18(10) }] })),
  [`Escrow: ${short(ESC, 6, 4)}`, "Kind: A prize", "Total: 30.00 $fake6529", "Put in now: 30.00 $fake6529", `Decision: ${short(DECISION, 6, 4)}`,
    `Winners known at: ${when(JAN1 / 1000)}`, `Comes back if not paid out by: ${when(JAN1 / 1000 + 7 * 86_400)}`, `Money comes back to: ${W2}`, "Pays the winners: 1st place, 20.00 $fake6529 2nd place, 10.00 $fake6529"]);
  assert.deepEqual(rowsText(txv("0x0b02", WALLET, { type: "escrow_fund", escrow: ESC, amount: e18(5) })), [`Escrow: ${short(ESC, 6, 4)}`, "Amount: 5.00 $fake6529"]);
  assert.deepEqual(rowsText(txv("0x0a01", WALLET, { type: "fee_sponsor_set", allowance: GRANT, beneficiaries: [{ kind: "address", member: W2 }], ops: ["balance_transfer"],
    per_action_cap: "100000000000000000", per_beneficiary_cap: "0", total_cap: e18(20), per_beneficiary_day_cap: "0", per_beneficiary_day_fail_cap: "50000000000000000",
    flags: 3, flag_names: ["covers_failures", "allows_tips"], expires_at: JAN1 })),
  [`Sponsorship: ${short(GRANT, 6, 4)}`, `Who it pays for: A wallet: ${W2}`, "Transactions it pays for: Make a transfer", "Most for one transaction: 0.10 $fake6529",
    "Most for each one it pays for: No limit", "Set aside: 20.00 $fake6529", "Most for each one it pays for, each day: No limit", "Failed transactions, most for each one it pays for, each day: 0.05 $fake6529",
    "Also pays for: Failed transactions and Tips", `Ends: ${when(JAN1 / 1000)}`]);
  // failed transactions not paid for: no limit for them shown
  assert.ok(!rowsText(txv("0x0a01", WALLET, { type: "fee_sponsor_set", allowance: GRANT, per_beneficiary_day_fail_cap: "0", flag_names: [] })).some((r) => r.startsWith("Failed")));
  // the kinds it pays for, as those it pays for do them: they hold the proxy TDH, whoever set it up
  const paysFor = (from) => rowsText(txv("0x0a01", from, { type: "fee_sponsor_set", allowance: GRANT, ops: ["ptdh_rate"] })).filter((r) => r.startsWith("Transactions"));
  assert.deepEqual(paysFor(YOU), ["Transactions it pays for: Give a rating with proxy TDH they hold"]);
  assert.deepEqual(paysFor(WALLET), ["Transactions it pays for: Give a rating with proxy TDH they hold"]);
  assert.deepEqual(rowsText(txv("0x0a02", WALLET, { type: "fee_sponsor_revoke", allowance: GRANT })), [`Sponsorship: ${short(GRANT, 6, 4)}`]);
  // an op's name in a list of kinds reads as its record asks it
  assert.equal(R.opAsk("escrow_create", {}, {}), "set up an escrow");
  assert.equal(R.opAsk("fee_sponsor_revoke", {}, {}), "stop paying fees for others");
});

test("paid channels: the channel, the provider, the money and the dates; the signatures left out", () => {
  const CH = "0x" + "da".repeat(32), VK = "0x" + "0d".repeat(32);
  const e17 = (n) => `${n}00000000000000000`;
  assert.deepEqual(rowsText(txv("0x1010", WALLET, { type: "channel_open", channel: CH, provider: W2, amount: e17(50), expires_at: JAN1, voucher_key_type: 2, voucher_key_type_name: "ed25519", voucher_key: VK })),
    [`Paid channel: ${short(CH, 6, 4)}`, `Provider: ${W2}`, "Amount: 5.00 $fake6529", `Ends: ${when(JAN1 / 1000)}`, "Kind of voucher key: An app's key", `Voucher key: ${short(VK, 6, 4)}`]);
  assert.deepEqual(rowsText(txv("0x1012", W2, { type: "channel_claim", channel: CH, cumulative: e17(20), increase: e17(5), seq: "2", last_receipt: null, issued_at: JAN1, signature: "0x" + "0b".repeat(64) })),
    [`Paid channel: ${short(CH, 6, 4)}`, "Owed in all: 2.00 $fake6529", "Added by this voucher: 0.50 $fake6529", "Voucher number: 2", `Voucher dated: ${when(JAN1 / 1000)}`]);
  assert.deepEqual(rowsText(txv("0x1013", W2, { type: "channel_close_coop", channel: CH, final_paid: e17(35), payer_sig: "0x" + "4f".repeat(64), provider_sig: null, valid_until: JAN1 })),
    [`Paid channel: ${short(CH, 6, 4)}`, "Paid to the provider in all: 3.50 $fake6529", `Counts until: ${when(JAN1 / 1000)}`]);
  assert.equal(R.opAsk("channel_open", {}, {}), "open a paid channel");
});

test("delayed payments: delayed or cancelled in the record's words, the delayed transaction by its record's name, its bytes left out", () => {
  const HID = "0x" + "42".repeat(32);
  // the fields in the node's order (tx_ops.rs payment_hold)
  const held = (action, type, op, id = null, body = "0x" + "ab".repeat(40)) =>
    txv("0x0142", WALLET, { type: "payment_hold", action, held_op_type: type, held_op: op, held_op_version: 1, held_body: body, hold_id: id });
  assert.deepEqual(rowsText(held("hold", 0x0901, "balance_transfer")), ["Action: Delayed", "Delayed transaction: Transfer"]);
  assert.deepEqual(rowsText(held("hold", 0x1010, "channel_open")), ["Action: Delayed", "Delayed transaction: AI payments"]);
  assert.deepEqual(rowsText(held("hold", 0x7777, "0x7777")), ["Action: Delayed", "Delayed transaction: Another kind"]);
  // a cancel delays no transaction: one delayed payment by its ID, or all of them
  assert.deepEqual(rowsText(held("cancel", 0, "0x0000", HID, "0x")), ["Action: Cancelled", `Delayed payment: ${short(HID, 6, 4)}`]);
  assert.deepEqual(rowsText(held("cancel", 0, "0x0000", null, "0x")), ["Action: Cancelled"]);
  assert.equal(R.OP_CODE.payment_hold, "0x0142");
  assert.equal(R.labelOf("0x0142"), "Delayed payment");
  assert.equal(R.labelOf("0x7777"), null);
});

test("curation: a curator's change says whether it added, moved or removed a submission; every value under a plain name", () => {
  const CUR = "0x" + "c5".repeat(32), PLACE = "0x40" + "00".repeat(15), ZERO = "0x" + "00".repeat(16);
  const DOC = "0x01551220" + "3c".repeat(32);
  // an add names no place before it (version 0); a move names its place's version
  const set = (act, version, order_key = PLACE) => txv("0x0508", ID, { type: "curation_entry_set", curation: CUR, curation_version: 2, entry: ENTRY, act, version, order_key });
  assert.equal(said(set("set", 0)), `${ALICE} added a submission to a curation.`);
  assert.equal(said(set("set", 3)), `${ALICE} moved a submission in a curation.`);
  assert.equal(said(set("remove", 3, ZERO)), `${ALICE} removed a submission from a curation.`);
  assert.equal(asked(set("set", 0)), `${ALICE} asked to add a submission to a curation.`);
  assert.equal(tried(set("remove", 3, ZERO)), `${ALICE} tried to remove a submission from a curation.`);
  // a failed "set" that named a version was an add if the curation didn't
  // hold the submission (its version check failed), else a move
  assert.equal(tried(set("set", 3)), `${ALICE} tried to add or move a submission in a curation.`);
  assert.equal(asked(set("set", 3)), `${ALICE} asked to move a submission in a curation.`);
  assert.equal(tried(set("set", 0)), `${ALICE} tried to add a submission to a curation.`);
  // no fields, or an act this page doesn't know: the plain words
  assert.equal(said(set("made_up", 0)), `${ALICE} added, moved or removed a submission in a curation.`);
  assert.equal(said(txv("0x0508", ID, null)), `${ALICE} added, moved or removed a submission in a curation.`);
  assert.deepEqual(rowsText(set("set", 3)), [`Curation: ${short(CUR, 6, 4)}`, `Submission: ${short(ENTRY, 6, 4)}`, "What the curator does: Add or move a submission", `Place in the list: ${short(PLACE, 6, 4)}`]);
  assert.deepEqual(rowsText(set("remove", 3, ZERO))[2], "What the curator does: Take a submission out");
  // a wave's admins make, change and close one: the wave's and the curation's versions left out
  const create = txv("0x0505", ID, { type: "curation_create", curation: CUR, wave: WAVE, wave_version: 1, curators: { group: GRANT, version: 0 }, metadata_cid: DOC, order_key: PLACE });
  assert.equal(said(create), `${ALICE} created a curation in a wave.`);
  assert.deepEqual(rowsText(create), [`Curation: ${short(CUR, 6, 4)}`, `Wave: ${short(WAVE, 6, 4)}`, `Curators' group: ${short(GRANT, 6, 4)}`, `Details document: ${short(DOC, 6, 4)}`, `Place in the list: ${short(PLACE, 6, 4)}`]);
  const replace = txv("0x0506", ID, { type: "curation_replace", curation: CUR, version: 1, curators: { group: GRANT, version: 3 }, metadata_cid: DOC, order_key: PLACE });
  assert.equal(said(replace), `${ALICE} changed a curation.`);
  assert.deepEqual(rowsText(replace), [`Curation: ${short(CUR, 6, 4)}`, `Curators' group: ${short(GRANT, 6, 4)}`, `Details document: ${short(DOC, 6, 4)}`, `Place in the list: ${short(PLACE, 6, 4)}`]);
  const close = txv("0x0507", ID, { type: "curation_close", curation: CUR, version: 2 });
  assert.equal(said(close), `${ALICE} closed a curation.`);
  assert.deepEqual(rowsText(close), [`Curation: ${short(CUR, 6, 4)}`]);
  for (const [name, code] of [["curation_create", "0x0505"], ["curation_replace", "0x0506"], ["curation_close", "0x0507"], ["curation_entry_set", "0x0508"]]) {
    assert.equal(R.OP_CODE[name], code);
    assert.equal(R.labelOf(code), "Curation");
  }
  assert.equal(R.opAsk("curation_entry_set", {}, {}), "add, move or remove a submission in a curation");
});

test("curation: the four types the page signs are the spec's vectors' (vectors-curation.json `types` and `bodies`)", async () => {
  const C = await import("../assets/chain.js");
  const V = JSON.parse(readFileSync(new URL("../../chain-tx/vectors/spec/vectors-curation.json", import.meta.url), "utf8"));
  // EIP-712's encodeType of `primary` over `types` ({ name: [[field, type]] })
  const encodeType = (primary, types) => {
    const deps = new Set();
    const walk = (t) => { for (const [, ty] of types[t]) { const b = ty.replace(/\[\]$/, ""); if (types[b] && b !== primary && !deps.has(b)) { deps.add(b); walk(b); } } };
    walk(primary);
    const one = (t) => `${t}(${types[t].map(([n, ty]) => `${ty} ${n}`).join(",")})`;
    return one(primary) + [...deps].sort().map(one).join("");
  };
  const FOUR = [["CURATION_CREATE", 0x0505], ["CURATION_REPLACE", 0x0506], ["CURATION_CLOSE", 0x0507], ["CURATION_ENTRY_SET", 0x0508]];
  assert.deepEqual(Object.keys(V.types).sort(), FOUR.flatMap(([n]) => [C.TX_TYPES[n].primary, `${C.TX_TYPES[n].primary}Body`]).sort());
  for (const [name, code] of FOUR) {
    const x = C.TX_TYPES[name], body = `${x.primary}Body`;
    assert.equal(x.op, code, `${name}'s code`);
    // the types the page signs a transaction with: TxHeader, the body and its structs
    const types = { [x.primary]: [["header", "TxHeader"], ["body", body]], [body]: x.body, TxHeader: C.TX_HEADER, ...(x.structs || {}) };
    for (const t of [x.primary, body]) {
      const enc = encodeType(t, types);
      assert.equal(enc, V.types[t].encodeType, t);
      assert.equal("0x" + C.keccak256([...new TextEncoder().encode(enc)]), V.types[t].typeHash, `${t}'s typeHash`);
    }
    assert.equal(C.structHashOf(body, V.bodies[body].fields, types), V.bodies[body].hashStruct, `${body}'s hashStruct`);
  }
});

test("every value reads without a field's code name, an underscore word or a code", () => {
  const RAW = /\b[a-z]+_[a-z_]+\b|0x0[0-9a-f]{3}\b|\bnonce\b|\bslot\b/i;
  // each field with a value of its kind, and each word the node writes
  const words = ["rep", "nic", "identity", "address", "wallet", "helper", "key", "admin", "moderator", "curator", "public", "chat", "archive", "rank", "approve", "current",
    "list_only", "all_clauses", "money", "policy", "recovery", "everyday", "stop", "any_bound", "anchor_only", "none", "required", "secp256k1", "ed25519", "grant", "group", "wave",
    "decision", "entry", "result", "award", "asset", "sponsor_allowance", "float", "proved", "tee", "upstream", "inference", "vm", "hosting", "ipfs", "egress", "proxy_use",
    "unlimited", "decisions", "wave_rep", "tdh", "card_set_tdh", "level", "weakening", "proposal", "fee", "fee_cycle", "auto", "claim", "keep", "pause",
    "resume", "signed", "own", "kept", "swapped", "lock", "unlock", "disqualify", "device", "profile", "wallet_only", "controlled", "prize", "covers_failures", "allows_tips", "made_up"];
  // a handle and a category's name are a person's own text, shown as typed
  const OWN_TEXT = new Set(["handle", "previous", "category_name"]);
  for (const [field] of Object.entries(D.FIELDS).filter(([f]) => !OWN_TEXT.has(f))) {
    for (const w of words) {
      const t = txv("0x0403", ID, { type: "role_grant", [field]: w });
      for (const [k, v] of D.opDetails(t, ctx())) assert.doesNotMatch(`${k} ${flat(v)}`, RAW, `${field} = ${w}`);
    }
  }
});

// ---------------------------------------------------------------- the transaction's page
function page(t, names = {}) {
  const S = { path: `/chain/tx/${t.id}`, search: "", chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push(url);
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/tx/${t.id}`) return ok(clone(t));
    const m = /^\/api\/v1\/chain\/id\/identities\/(0x[0-9a-f]{64})$/.exec(p);
    if (m) return names[m[1]] !== undefined ? ok({ read: {}, data: { principalId: m[1], kind: "person", handle: names[m[1]] } }) : bad({ status: 404 });
    if (p === "/api/v1/chain") return ok(CHAIN);
    if (p === "/api/v1/awards") return ok(STORY.awards);
    if (p === "/api/v1/chain/me") return ok(STORY.me);
    bad({ status: 404 });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  return { v: E.explorerPage(S, actions()), asked };
}
const sectionNamed = (v, name) => all(v.main, "section.exsec").find((x) => textOf(all(x, "h2")[0]) === name);

test("the transaction's page: the sentence with its values, then the details of the change under Details", () => {
  const t = txv("0x0403", ID, { type: "role_grant", scope: WAVE, role: "moderator", member: BOB, expires_at: JAN1, version: 3 });
  const { v, asked: urls } = page(t, { [ID]: "samplealice", [BOB]: "samplebob" });
  // the member's handle is read, as the signer's is
  for (const a of [ID, BOB]) assert.ok(urls.includes(E.nameUrl(a)), `reads ${a}'s handle`);
  assert.equal(textOf(all(v.main, "h1")[0]), `${ALICE} made ${BOBH} a moderator of a wave, until Fri 1 Jan 2027.`);
  const secs = all(v.main, "section.exsec").map((x) => textOf(all(x, "h2")[0]));
  assert.deepEqual(secs, ["Details", "Details of the change"], "after Details");
  const w = sectionNamed(v, "Details of the change");
  assert.deepEqual(all(w, "dt").map(textOf), ["Wave", "Role", "Member", "Ends"]);
  assert.match(textOf(w), new RegExp(`Member ${BOBH} ${BOB}`));
  // the member links its page
  assert.ok(all(w, "a").some((a) => a.getAttribute("href") === `/chain/account/${BOB}`));
  const RAW = /0x0[0-9a-f]{3}\b|\b[A-Z]+_[A-Z_]+\b|Operation/i;
  assert.doesNotMatch(textOf(v.main).replace(t.id, "").replace(short(t.id, 8, 6), "").replace(short(t.id, 6, 4), ""), RAW);
  // no fields: no section; an AI provider's change keeps its own section, not this one
  assert.equal(sectionNamed(page(txv("0x0403", ID, null)).v, "Details of the change"), undefined);
  // a transfer: its recipient and amount stay where they were, with nothing more to add
  assert.equal(sectionNamed(page({ ...txv("0x0901", WALLET, { type: "balance_transfer", recipient: W2, recipient_kind: "address", amount: "5000000000000000000", asset: HASH, memo: null }), kind: "transfer", to: W2, amount: "5000000000000000000" }).v, "Details of the change"), undefined);
});

test("an operation with its own screen and no plain words here yet: no details of the change, so no raw names", async () => {
  // with the fields it shares with other operations (recipient) as well as
  // its own, which the details list would otherwise draw under their names
  const t = txv("0x1408", ID, { type: "nft_mint", class_index: 2, quantity: "3", receipt: true, units_per_award: 1, recipient: BOB, recipient_kind: "identity" });
  const { v } = page(t, { [ID]: "samplealice" });
  assert.equal(sectionNamed(v, "Details of the change"), undefined);
  assert.doesNotMatch(textOf(v.main), /class_index|units_per_award|Another kind/);
  assert.equal(D.ownScreen(t), true);
  assert.equal(D.ownScreen(txv("0x0403", ID, { type: "role_grant" })), false);
  // every one of them has its own screen, one its family's module names
  const M = await import("../assets/models.js"), A = await import("../assets/assets.js"), N = await import("../assets/nft.js");
  const K = await import("../assets/market.js"), P = await import("../assets/batch.js");
  const screens = new Set([...Object.values(M.MD), A.CREATE_PATH, A.MINT_PATH, A.BURN_PATH, N.COLLECTION_NEW, N.WORK_NEW, N.MINT_PATH, N.SEND_PATH, N.BURN_PATH, N.ACCEPT_PATH, N.CLASS_PATH, N.CLAIM_PATH,
    K.SELL_PATH, K.CANCEL_PATH, K.BUY_PATH, P.BATCH_PATH]);
  for (const [op, at] of Object.entries(D.OWN_SCREEN)) assert.ok(screens.has(at), `${op}: ${at}`);
  assert.equal(Object.keys(D.OWN_SCREEN).length, 17);
});

test("a batch payment's page: each payment its own row under Details, and no details of the change", () => {
  const HOLD = { until: JAN1 + 30 * 86400000, state: "waiting", at: null };
  const t = txv("0x0909", WALLET, { type: "batch_transfer", asset: "0x" + "80".repeat(32), outputs: [{ recipient: W2, amount: "5000000000000000000" }, { recipient: W3, amount: "1245000000000000000000" }], total: "1250000000000000000000" },
    { held_outputs: [HOLD, null] });
  const { v } = page(t);
  assert.match(textOf(all(v.main, "h1")[0]), /paid 2 people 1,250\.00 \$fake6529 in total\.$/);
  const det = textOf(sectionNamed(v, "Details"));
  assert.ok(det.includes(`Payment 1 ${W2} 5.00 $fake6529 . Waiting to be claimed until `), det);
  assert.ok(det.includes(`Payment 2 ${W3} 1,245.00 $fake6529 Computation`), "landed at once: no claim line");
  assert.doesNotMatch(det, /Payment 3/);
  // paid in the chain's currency, never shown as an asset of its own
  assert.doesNotMatch(det, /\bAsset\b|community asset/);
  assert.equal(sectionNamed(v, "Details of the change"), undefined);
  assert.doesNotMatch(textOf(v.main), /batch_transfer|outputs|recipient/);
});

test("a messaging device's or a private group's change: its label and sentence, no details of the change, so no raw names", () => {
  const G = "0x" + "47".repeat(32);
  const payer = txv("0x0515", ID, { type: "private_group_payer_set", group: G, day_cap: "5000000000000000000", pay_until: JAN1 });
  const { v } = page(payer, { [ID]: "samplealice" });
  assert.equal(sectionNamed(v, "Details of the change"), undefined);
  assert.doesNotMatch(textOf(v.main), /day_cap|pay_until|Another kind/);
  assert.match(textOf(v.main), /changed who pays for a private group's key changes/);
  const device = txv("0x0210", ID, { type: "mls_device_set", key_id: KEY, mls_sig_key: HASH, suites: [1], last_resort_kp: "0x00", inbox: HASH, version: 0 });
  assert.equal(sectionNamed(page(device, { [ID]: "samplealice" }).v, "Details of the change"), undefined);
  for (const t of [payer, device]) assert.equal(D.noDetails(t), true);
  assert.equal(D.noDetails(txv("0x1408", ID, { type: "nft_mint" })), true, "an own-screen operation too");
  assert.equal(D.noDetails(txv("0x0403", ID, { type: "role_grant" })), false);
  assert.equal(D.ON_6529IO.size, 8);
  for (const n of D.ON_6529IO) assert.ok(!Object.prototype.hasOwnProperty.call(D.OWN_SCREEN, n), `${n}: in one list only`);
});

test("the accounts a record names are read for their handles, a key's or a wave's ID never", () => {
  const acc = (op) => R.recordAccounts(txv("0x0000", ID, op));
  assert.deepEqual(acc({ type: "role_grant", scope: WAVE, member: BOB }), [BOB]);
  assert.deepEqual(acc({ type: "rating_set", target_kind: "identity", target: BOB }), [BOB]);
  assert.deepEqual(acc({ type: "rating_set", target_kind: "wave", target: WAVE }), []);
  assert.deepEqual(acc({ type: "capability_grant", grantee_kind: "key", grantee: KEY }), []);
  assert.deepEqual(acc({ type: "capability_grant", grantee_kind: "identity", grantee: BOB }), [BOB]);
  assert.deepEqual(acc({ type: "vote_release", decision: DECISION, voter: BOB }), [BOB]);
  assert.deepEqual(acc({ type: "group_create", group: GRANT, includes: [{ kind: "identity", member: BOB }, { kind: "address", member: W2 }] }), [BOB]);
  assert.deepEqual(acc({ type: "decision_create", decision: DECISION, wave: WAVE, config: { creditor: BOB } }), [BOB]);
  assert.deepEqual(acc(null), []);
});

test("a curation records a post reference without claiming to verify the post", () => {
  const CUR = "0x" + "c5".repeat(32), PLACE = "0x40" + "00".repeat(15);
  const set = (act, version) => txv("0x0509", ID, { type: "curation_post_set", curation: CUR, curation_version: 2, post: ENTRY, act, version, order_key: PLACE });
  assert.equal(said(set("set", 0)), `${ALICE} added a post reference to a curation.`);
  assert.equal(said(set("set", 2)), `${ALICE} moved a post reference in a curation.`);
  assert.equal(asked(set("remove", 2)), `${ALICE} asked to remove a post reference from a curation.`);
  assert.equal(tried(set("set", 2)), `${ALICE} tried to add or move a post reference in a curation.`);
  assert.deepEqual(rowsText(set("set", 2)), [`Curation: ${short(CUR, 6, 4)}`, `Post reference: ${short(ENTRY, 6, 4)}`, "What the curator does: Add or move a post reference", `Place in the list: ${short(PLACE, 6, 4)}`]);
  assert.equal(R.OP_CODE.curation_post_set, "0x0509");
});

test("a standing claim needs the block and a successful result, with a separate fee and no invented payout", () => {
  const op = { type: "standing_claim", items: [{ standingId: ENTRY, day: "1" }], evidence: "0x" };
  const tx = txv("0x0b15", WALLET, op, { fee: "369356486878426552", fee_paid_by: null });
  const placed = { ...tx, state: "in_block", block: { ...tx.block, final: false, safe: false }, final_time: null };
  const read = (row) => textOf(page(row).v.main);
  for (const t of [placed, tx]) {
    const record = R.txRecord(t);
    assert.equal(record.label, "Standing claim");
    assert.equal(record.state.done, true);
    const view = read(t);
    assert.match(view, /claimed a standing payment/);
    assert.match(view, /fee came from the claim/);
    assert.match(view, /amount received/);
    assert.match(view, /0\.37/);
    assert.match(view, /0\.369356486878426552/);
    assert.equal(all(page(t).v.main, "details").length > 0, true);
  }
  assert.match(read(placed), /not final yet/i);
  assert.doesNotMatch(read(tx), /not final yet/i);
  const unknown = { ...tx };
  delete unknown.fee_paid_by;
  assert.doesNotMatch(read(unknown), /fee came from the claim/);
  assert.doesNotMatch(read({ ...tx, fee_paid_by: { sponsor: W2, mode: 2 } }), /fee came from the claim/);
  for (const change of [
    { state: "waiting_for_block" }, { block: null }, { result: null },
    { result: { ok: true, code: "0x1001" } }, { state: "failed", result: { ok: false, code: "0x1002" } },
    { op: null }, { op: { ...op, opVersion: 2 } }, { op: { ...op, items: [] } },
    { op: { ...op, type: "another_claim" } }, { op: { ...op, evidence: 0 } },
  ]) {
    const t = { ...tx, ...change };
    assert.doesNotMatch(read(t), /claimed a standing payment|fee came from the claim|send it again/i);
  }
  for (const bad of ["", "-2", "0.04", "0x10", "9".repeat(50), 3.14, null]) {
    assert.doesNotMatch(read({ ...tx, fee: bad }), /fee came from the claim|Exact fee/i);
  }
});

test("proposal receipts distinguish an incomplete action, acceptance of a vote and an already closed proposal", () => {
  const t = txv("0x0108", ID, { type: "proposal_create", proposal: ENTRY, action: { type: "ethCallApprove", opVersion: 1 } });
  const read = (row) => textOf(page(row).v.main);
  assert.match(read(t), /Approve an Ethereum call/);
  assert.match(read(t), /full proposal/);
  const unknown = { ...t, op: { ...t.op, action: { type: "another_action", opVersion: 2 } } };
  assert.doesNotMatch(read(unknown), /shared wallet|proposed a payment|Approve an Ethereum call/);
  for (const [kind, type] of [["0x0109", "proposal_approve"], ["0x010c", "proposal_execute"]]) {
    const req = txv(kind, ID, { type, proposal: ENTRY, action: { type: "network_proposal" } });
    assert.match(read(req), /proposal status/);
    assert.doesNotMatch(read(req), /carried out|approved a proposed payment/);
    const closed = { ...req, state: "failed", result: { ok: false, code: "0x2208", words: "Closed." } };
    assert.doesNotMatch(read({ ...closed, fee: null }), /fee was charged|fee came from|Exact fee/i);
    assert.match(read(closed), /already closed/);
    assert.doesNotMatch(read(closed), /already applied|try again|send it again/i);
    assert.doesNotMatch(read({ ...closed, state: "waiting_for_block" }), /already closed/);
  }
});

test("unknown changes never borrow currency, account or voucher labels", () => {
  const row = txv("0x0d03", ID, { type: "eth_call_approve", amount: "300", seq: "99", id: BOB });
  const view = page(row).v;
  assert.match(textOf(view.main), /doesn't describe yet/);
  assert.doesNotMatch(textOf(view.main), /Voucher number|Details of the change/);
  assert.equal(R.hasRecord("0x0fff"), false);
});

test("a payment label needs the decoded action and a vote by itself is not execution", () => {
  for (const [kind, type] of [["0x0108", "proposal_create"], ["0x0109", "proposal_approve"], ["0x010c", "proposal_execute"]]) {
    assert.doesNotMatch(said(txv(kind, ID, null)), /payment/);
    assert.match(said(txv(kind, ID, { type, action: { type: "balance_transfer" } })), /payment/);
  }
});

test("the list and release have separate names and no raw key proof is displayed", () => {
  const op = { type: "champion_list", champion: ENTRY, term: 42, step: 1, seats: HASH, signature: KEY, digest: GRANT };
  const pageText = textOf(page(txv("0x1136", WALLET, op)).v.main);
  assert.match(pageText, /Key term/);
  assert.match(pageText, /Key creation step 1/);
  for (const field of [HASH, KEY, GRANT]) assert.ok(!pageText.includes(field));
  assert.match(said(txv("0x1137", WALLET, { type: "champion_release", champion: ENTRY })), /released a champion/);
});

test("a future action and an absent target cannot masquerade as an Ethereum request or a cleared Main Stage", () => {
  const create = (action) => textOf(page(txv("0x0108", ID, { type: "proposal_create", proposal: ENTRY, action })).v.main);
  const other = create({ type: "ethCallApprove", opVersion: 5 });
  assert.doesNotMatch(other, /Approve an Ethereum call|payment from/);
  assert.match(other, /doesn't identify/);
  const missing = create({ type: "main_stage_set", opVersion: 1 });
  assert.match(missing, /full proposal/);
  assert.doesNotMatch(missing, /asks to clear/);
  assert.match(create({ type: "main_stage_set", opVersion: 1, decision: null }), /asks to clear/);
});

test("a fee is copied from the receipt in decimal units even when it rounds up or has one base unit", () => {
  const op = { type: "standing_claim", items: [{ standingId: ENTRY, day: 1 }], evidence: "0x00" };
  const t = txv("0x0b15", WALLET, op, { fee: "1", fee_paid_by: null });
  const large = { ...t, fee: "1999999999999999999999" };
  assert.equal(R.txRecord(t).fee.exact, "0.000000000000000001");
  assert.equal(R.txRecord(large).fee.exact, "1999.999999999999999999");
  assert.equal(R.txRecord({ ...large, state: "waiting_for_block" }).fee.paid, false);
  assert.equal(R.txRecord({ ...large, op: { ...op, items: [{ day: 1 }] } }).type, "unknown");
  assert.match(textOf(page(t).v.main), /current chain rules don't allow/);
  const unrecorded = txv("0x0b15", WALLET, op);
  assert.match(textOf(page(unrecorded).v.main), /Fee source Not recorded/);
});
test("missing claim data and a displaced block do not establish a payout or an invitation to retry", () => {
  const t = txv("0x0b15", WALLET, null);
  assert.match(textOf(page(t).v.main), /amount and fee source are unknown/);
  assert.equal(R.txRecord({ ...t, op: { type: "standing_claim", evidence: "0x", items: [], extra: "1" } }).type, "unknown");
  const row = R.txRecord({ ...t, state: "waiting_for_block", own: "out" });
  assert.equal(row.state.done, false);
  assert.equal(row.fee.paid, false);
  assert.doesNotMatch(row.state.note || "", /send it again|retry/);
});


// These are the decoded fields the block reader gives a transaction.
// No one needs to enter a proof or a wallet key on a receipt.
test("payment and storage receipts describe only a matching request and block", () => {
  const zero = "0x" + "00".repeat(32), word = "0x" + "00".repeat(12) + WALLET.slice(2);
  const assetId = CHAIN.currency.asset_id, amount = "1250000000000000000", time = String(JAN1);
  const store = { cid: "0x01551220" + "27".repeat(32), storeRoot: HASH, storeBytes: "1048576" };
  const key = { keyType: 1, key: word, expiresAt: time, cap: amount, expiresAtSeconds: String(JAN1 / 1000) };
  const condition = [{ op: 33, inputs: [], arg: "0x0000000000000001" }];
  const opened = { assetId, rate: amount, seats: 4, mode: 1, deposit: "50100000000000000000", storeId: zero,
    newStore: "0x", flags: 0, condition, watchers: [], note: zero };
  const unit = { workId: ENTRY, classIndex: 1, serial: "2" };
  const grant = { right: 2, use: 0, mode: 1, mayEnd: 1, grantee: word, endMs: time, quantity: "1" };
  const list = [
    ["1108", "founder_resign", { champion: ENTRY, version: 1 }, "The founder stepped"],
    ["110a", "runner_opt_in", { champion: ENTRY, version: 1, enabled: true }, "A runner preference"],
    ["110b", "watcher_register", { champion: ENTRY, version: 1, enabled: true }, "Registration alone does"],
    ["110c", "executor_register", { champion: ENTRY, version: 1, enabled: true }, "Registration alone does"],
    ["1427", "resale_lower", { workId: ENTRY, classIndex: 1, detailsOmitted: true }, "Check the current"],
    ["1431", "state_fire", { workId: ENTRY, classIndex: 1, serial: "1", transition: 1, resultTime: "1" }, "Check the latest"],
    ["1432", "machine_set", { workId: ENTRY, scope: 1, detailsOmitted: true }, "This defines how"],
    ["1433", "script_set", { workId: ENTRY, scriptGrade: 1, script: ENTRY, runtime: ENTRY, profileHash: ENTRY, detailsOmitted: true }, "Registration does not"],
    ["1437", "conserve", { workId: ENTRY, kind: 1, item: 1, family: 1, renditionHash: ENTRY, recordHash: ENTRY, as: 1, funding: 1, fromMs: "1", toMs: "1", cost: "1", detailsOmitted: true }, "The record describes"],
    ["1438", "endow_pay", { workId: ENTRY, amount: "1" }, "The contribution is"],
    ["1439", "endow_draw", { workId: ENTRY, as: 1, amount: "1", family: 1, funding: 1, operator: ENTRY, receipt: ENTRY, fromMs: "1", toMs: "1", cost: "1" }, "Check the current"],
    ["143a", "attest", { subjectKind: 1, workId: ENTRY, classIndex: 1, serial: "1", schema: 1, bind: ENTRY, expiresMs: "1", revocable: 1, docHash: ENTRY, ref: ENTRY, slot: 1, expect: ENTRY, detailsOmitted: true }, "A signed statement"],
    ["143b", "attest_revoke", { attId: ENTRY, slot: 1 }, "Check whether another"],
    ["143c", "attest_accept", { attId: ENTRY, show: 1, slot: 1, replace: ENTRY }, "Changing visibility does"],
    ["143d", "catalogue_set", { workId: ENTRY, status: 1, noteHash: ENTRY }, "Check the current"],
    ["143e", "individuate", { workId: ENTRY, classIndex: 1 }, "Check the edition"],
    ["144b", "recipe_run", { workId: ENTRY, recipeIndex: 1, detailsOmitted: true }, "Check the resulting"],
    ["144c", "compose_declare", { workId: ENTRY, deriveBps: 1, detailsOmitted: true }, "Check the work"],
    ["144d", "recipe_declare", { workId: ENTRY, startMs: "1", endMs: "1", maxRuns: "1", detailsOmitted: true }, "Declaring a recipe"],
    ["144e", "cite", { workId: ENTRY, detailsOmitted: true }, "A reference does"],
    ["1412", "class_close", { workId: ENTRY, classIndex: 1 }, "Closing an edition"],
    ["1414", "receipt_refuse", { receiptIds: [ENTRY] }, "Receipts named"],
    ["1416", "control_offer", { objectKind: 1, objectId: ENTRY, newController: BOB }, "Proposed controller"],
    ["1417", "control_accept", { objectKind: 1, objectId: ENTRY }, "who controls it"],
    ["1434", "blob_put", { kind: 1, size: 3000, merkleRoot: ENTRY, index: 0, detailsOmitted: true }, "File size"],
    ["1440", "right_grant", { ...unit, ...grant, granteeKind: 2 }, "Permission for"],
    ["1441", "right_end", { ...unit, holder: zero, entry: { ...grant, fromMs: "1", epoch: 0 } }, "Permission for"],
    ["1442", "lock", { ...unit, quantity: "1", lockerKind: 2, locker: word, untilMs: time, votes: 0, ref: zero }, "Restricted quantity"],
    ["1443", "unlock", { holdId: ENTRY }, "remaining restrictions"],
    ["0906", "spend_allowance_set", { assetId, spender: BOB, amount, ops: [0x0908], expiresAt: time }, "Original limit"],
    ["0907", "spend_allowance_revoke", { assetId, spender: BOB }, "does not undo"],
    ["0908", "allowance_transfer", { assetId, owner: BOB, amount }, "Amount used"],
    ["0b06", "hashlock_create", { assetId, recipient: word, amount, hash: HASH, timeoutMs: time }, "Claim deadline"],
    ["0b07", "hashlock_claim", { lockId: ENTRY, preimage: HASH }, "Delivery"],
    ["0b08", "hashlock_refund", { lockId: ENTRY }, "Delivery"],
    ["0b10", "standing_open", opened, "10 full days"],
    ["0b11", "standing_topup", { standingId: ENTRY, amount }, "base units"],
    ["0b12", "standing_stop", { standingId: ENTRY }, "stop date"],
    ["0b13", "standing_join", { standingId: ENTRY, act: 4, seat: 1, subject: zero, serves: 0, serveDoc: zero, proof: "0x", evidence: "0x" }, "A check can remove"],
    ["0b14", "store_prove", { items: HASH }, "submitted a storage proof"],
    ["0b16", "standing_leave", { standingIds: [ENTRY, BOB] }, "at least one"],
    ["0b17", "store_create", { ...store, auditDays: 2, openToAll: 0, follows: zero, leafHash: zero, wakeSeq: "0" }, "Check every"],
    ["0b18", "store_move", { storeId: ENTRY, ...store }, "New size"],
    ["0b18", "store_move", { storeId: ENTRY, cid: "0x", storeRoot: zero, storeBytes: "0" }, "Storage removal"],
    ["1006", "provider_bond_add", { amount }, "added to a provider bond"],
    ["1007", "provider_exit", {}, "provider status"],
    ["1008", "provider_bond_withdraw", { amount }, "withdrew from a provider bond"],
    ["1011", "channel_topup", { channelId: ENTRY, amount, newExpiresAt: "0", newExpiresAtSeconds: "0" }, "Top-up"],
    ["1016", "pay_keys_update", { objectKind: 1, objectId: ENTRY, addKeys: [key], removeKeys: [] }, "Keys added"],
    ["1018", "deposit_fund", { depositId: zero, assetId, funds: amount, reserve: amount, keys: [key], providerScope: [] }, "2.50 $fake6529"],
    ["1019", "deposit_unlock", { depositId: ENTRY }, "waiting period"],
    ["101a", "deposit_withdraw", { depositId: ENTRY }, "receiving wallet"],
    ["1404", "asset_configure", { assetId: ENTRY, newController: BOB, newCap: "1" }, "Supply limit"],
  ];
  const read = (t) => textOf(page(t).v.main).replace(/\s+/gu, " ");
  for (const [id, type, body, detail] of list) {
    const t = txv("0x" + id, WALLET, { type, ...body });
    const view = read(t);
    assert.ok(view.includes(detail), id + " " + view);
    assert.ok(!view.includes(HASH));
    for (const bad of [null, { ...t.op, type: "other" }, { ...t.op, extra: HASH }]) {
      assert.equal(R.txRecord({ ...t, op: bad }).type, "unknown", id);
    }
    assert.equal(R.txRecord({ ...t, op_version: 2 }).type, "unknown");
    for (const delta of [{ block: null }, { result: null }, { state: "waiting_for_block" },
      { state: "failed", result: { ok: false, code: "0x1001" } }, { result: { ok: true, code: "0x1111" } }]) {
      const row = { ...t, ...delta };
      assert.equal(R.txRecord(row).state.done, false);
      assert.ok(!read(row).includes(HASH));
    }
  }
  const t = txv("0x0b10", WALLET, { ...opened, type: "standing_open" });
  assert.ok(read(t).includes("5.00 $fake6529"));
  for (const delta of [{ seats: 0 }, { seats: 65 }, { rate: "1e3" }, { deposit: 1 }, { deposit: "42" }, { watchers: [null] }])
    assert.equal(R.txRecord({ ...t, op: { ...t.op, ...delta } }).type, "unknown");
  assert.equal(R.txRecord(txv("0x0b08", ID, { type: "hashlock_refund", lockId: ENTRY, destination: word })).type, "unknown");
  assert.ok(!read({ ...t, state: "waiting_for_block" }).includes("Daily budget"));
  assert.ok(!read({ ...t, block: null }).includes("Daily budget"));
});

test("a failed block can change, a different transaction cannot replace it", () => {
  const t = txv("0x0b12", ID, { type: "standing_stop", standingId: ENTRY },
    { state: "failed", result: { ok: false, code: "0x2B14" } });
  const S = { path: E.txHref(t.id) };
  let delay;
  function answer(row) {
    E.explorerReads(S, (name, url, ms, ok, bad) => {
      if (name === "exTx:" + t.id) {
        delay = ms;
        if (row) ok(row);
        else bad({ status: 503 });
      }
    });
    return S.ex.tx[t.id];
  }
  const first = { ...t, block: { ...t.block, final: false } };
  answer(first);
  assert.equal(answer(t), t);
  assert.equal(delay, 5000);
  assert.equal(answer({ ...t, id: ENTRY }), null);
  assert.equal(delay, 300000);
  answer(first);
  assert.equal(answer(null), null);
  assert.equal(answer(t), t);
});

test("the budget calculator needs a known currency and the matching operation", async () => {
  const { standingUnit, paymentBudget } = await import("../assets/transactions.js");
  const row = { opType: 0x0b10, opVersion: 1, name: "STANDING_OPEN", primaryType: "StandingOpen", principalZero: false };
  const listing = { currencyAsset: CHAIN.currency.asset_id, ops: [row] };
  assert.equal(standingUnit(CHAIN, listing), "$fake6529");
  for (const bad of [null, {}, { ...listing, currencyAsset: ENTRY }, { ...listing, ops: [row, row] },
    { ...listing, ops: [{ ...row, opVersion: 2 }] }, { ...listing, ops: [{ ...row, opType: 1 }] }])
    assert.equal(standingUnit(CHAIN, bad), null);
  assert.deepEqual(paymentBudget("0.000000000000000001", "4", "7"), { daily: 4n, total: 28n });
  for (const args of [["1e4", "1", "7"], ["1", "65", "7"], ["1", "1", "6"], ["0.0000000000000000001", "1", "7"]])
    assert.ok(paymentBudget(...args).problem);
});

test("a past fee keeps the currency of its block even after a change", () => {
  const t = txv("0x0b11", WALLET, { type: "standing_topup", standingId: ENTRY, amount: "1" },
    { fee: "123456789012345678", max_fee: "1000000000000000001" });
  const current = { unit: "$6529" };
  for (const fee_asset of [undefined, null, ENTRY]) {
    const fee = R.txRecord({ ...t, fee_asset }, current).fee;
    assert.match(fee.words, /currency unknown/);
    assert.ok(!fee.words.includes("$6529"));
  }
  const fee = R.txRecord({ ...t, fee_asset: CHAIN.currency.asset_id }, current).fee;
  assert.ok(fee.words.includes("$fake6529"));
  assert.ok(fee.most.includes("1.000000000000000001 $fake6529"));
  assert.equal(fee.exact, "0.123456789012345678");
});

test("custody reports need two reads of the same request and fee", () => {
  const signer = "0x" + "22".repeat(20);
  const t = txv("0x1464", BOB, null);
  const row = { id: t.id, opType: 0x1464, opVersion: 1, name: "ATTESTOR_SET_CREATE", kind: t.kind,
    op: { threshold: "2" }, block: { ...t.block }, state: t.state, nonce: "1", from: BOB, principal: BOB,
    signer: { address: signer, keyId: "0x" + "00".repeat(12) + signer.slice(2), keyType: 1 },
    result: t.result, maxFee: t.max_fee, fee: t.fee };
  const d = { txId: t.id, row, opType: row.opType, block: t.block.root, height: t.block.height, position: 0,
    status: "final", final: true, result: { ...t.result, feePaid: t.fee, ruUsed: 100 } };
  const check = (a, b) => E.custodyFieldsOf(a, b, t.id);
  assert.equal(check(t, d).signer, signer);
  for (const bad of [null, { ...d, final: false }, { ...d, position: 1 }, { ...d, block: BOB },
    { ...d, result: null }, { ...d, row: { ...row, opVersion: 2 } }, { ...d, row: { ...row, op: { threshold: "17" } } },
    { ...d, row: { ...row, op: { threshold: "2", proof: "unexpected" } } }])
    assert.equal(check(t, bad), null);
  for (const invalid of [{ state: "waiting_for_block" }, { result: null }, { id: ENTRY }, { nonce: 2 },
    { computation: 101 }, { fee: "1" }, { block: null }]) assert.equal(check({ ...t, ...invalid }, d), null);
});

test("champion key steps show the round but never key material or an orphaned step", () => {
  const o = { type: "champion_list", champion: BOB, term: 2, attempt: 1, step: 1, turn: 3,
    seat_table: ENTRY, signature: "private proof" };
  const t = txv("0x1136", ID, o);
  const details = (row) => textOf(sectionNamed(page(row).v, "Details"));
  assert.match(details(t), /One step alone/);
  assert.doesNotMatch(details(t), /private proof/);
  assert.doesNotMatch(details({ ...t, state: "waiting_for_block" }), /One step alone/);
  assert.doesNotMatch(details({ ...t, op: { ...o, step: -1 } }), /One step alone/);
  assert.match(details(txv("0x1137", ID, { type: "champion_release", champion: BOB })), /Release/);
});

test("a nested outbound proposal describes the request without a new signing form", async () => {
  const C = await import("../assets/chain.js");
  const action = {
    type: "outboundAuthorize", opVersion: 1, destination_chain_id: "9007199254740993", receiver: WALLET,
    action_type: KEY, payload_hash: HASH, valid_from_ms: "1900000000001", valid_until_ms: "1900086400003",
  };
  const text = rowsText(txv("0x0108", ID, { type: "proposal_create", action })).join(" ");
  assert.match(text, /Authorize an action on another chain/);
  assert.match(text, /Destination chain ID: 9007199254740993/);
  for (const [label, id] of [["Receiving contract", WALLET], ["Action identifier", KEY], ["Payload fingerprint", HASH]]) {
    assert.ok(text.includes(label + ": " + short(id, 6, 4)), text);
  }
  assert.match(text, /Valid from: .*\.001 UTC/);
  assert.match(text, /Valid before: .*\.003 UTC/);
  for (const wrong of [
    txv("0x0108", ID, { type: "proposal_create", action: { ...action, opVersion: 2 } }),
    txv("0x0109", ID, { type: "proposal_approve", action }),
  ]) assert.doesNotMatch(rowsText(wrong).join(" "), /another chain|Receiving contract/);
  assert.equal(C.txTypeOf(0x0108, 2, 1, { opType: 0x0D20, opVersion: 1 }), null);
  assert.equal(C.txTypeOf(0x0D20, 1), null);
});

test("planning from a payment needs its final block and the same currency and network", () => {
  const chain = { ...CHAIN, rule_version: 19 };
  const asset = chain.currency.asset_id;
  const open = txv("0x0b10", BOB, { type: "standing_open", assetId: asset, rate: "10", seats: 4, mode: 1,
    deposit: "281", storeId: ENTRY, newStore: "0x", flags: 0, condition: [{ op: 33, inputs: [], arg: "0x01" }], watchers: [], note: ENTRY },
  { fee_asset: asset });
  const ops = [["OPEN", "Open"], ["TOPUP", "Topup"], ["STOP", "Stop"], ["CLAIM", "Claim"]].map(([key, suffix], i) => ({
    opType: [0x0b10, 0x0b11, 0x0b12, 0x0b15][i], opVersion: 1, name: "STANDING_" + key,
    primaryType: "Standing" + suffix, principalZero: false,
  }));
  const data = { ops, ruleVersion: 19, currencyAsset: asset };
  const listing = { read: { network: chain.network_id }, data };
  assert.deepEqual(E.paymentPlanAt(chain, listing, open), { unit: chain.currency.symbol, daily: 40n, claim: true, stop: true });
  // Rule version 19 and every later one, when the listing is the chain's.
  const at = (v) => E.paymentPlanAt({ ...chain, rule_version: v }, { ...listing, data: { ...data, ruleVersion: v } }, open);
  for (const v of [19, 20, 21, 22]) assert.equal(at(v).daily, 40n, `rule version ${v}`);
  assert.equal(at(18), null);
  const hidden = { ...data, ops: ops.slice(0, 2) };
  assert.equal(E.paymentPlanAt(chain, { ...listing, data: hidden }, open).claim, false);
  for (const wrong of [null, { ...data, ruleVersion: 20 }, { ...data, currencyAsset: BOB },
    { ...data, ops: [...ops, ops[1]] }, { ...data, ops: [ops[0], { ...ops[1], opVersion: 2 }] }])
    assert.equal(E.paymentPlanAt(chain, { ...listing, data: wrong }, open), null);
  for (const wrong of [{ state: "failed" }, { state: "in_block" }, { fee_asset: null }, { op: null }, { result: null }])
    assert.equal(E.paymentPlanAt(chain, listing, { ...open, ...wrong }), null);
  assert.equal(E.paymentPlanAt({ ...chain, network_id: BOB }, listing, open), null);
  assert.deepEqual(E.paymentDays(40n, "0.000000000000000081"), { days: 2n, remainder: 1n, amount: 81n });
  for (const bad of ["", "0", "20e2", "21000000001", "0.0000000000000000001"]) assert.ok(E.paymentDays(40n, bad).problem);
});

test("proposal wallets, post ordering and market receipts drop the charge after a rollback", () => {
  const rows = [
    txv("0x0126", WALLET, { type: "wallet_delegate_set", delegate: W2 }),
    txv("0x0127", W2, { type: "wallet_delegate_renounce", wallet: WALLET }),
    txv("0x0509", ID, { type: "curation_post_set", curation: KEY, curation_version: 2, post: ENTRY, act: "set", version: 0, order_key: HASH }),
    txv("0x1420", WALLET, null), txv("0x1421", BOB, null),
  ];
  for (const tx of rows) {
    const row = { ...tx, fee_asset: CHAIN.currency.asset_id };
    const ctx = { unit: "$6529" };
    assert.match(R.txRecord(row, ctx).fee.words, /\$fake6529/);
    assert.match(R.txRecord(tx, ctx).fee.words, /currency unknown/);
    const changed = { ...row, state: "waiting_for_block", block: { ...row.block, final: false, safe: false } };
    const rec = R.txRecord(changed, ctx);
    assert.equal(rec.fee.paid, false);
    assert.equal(rec.state.done, false);
    assert.equal(rec.state.key, "lost");
    assert.equal(R.txRecord({ ...row, result: null }, ctx).fee.paid, false);
    assert.equal(R.txRecord({ ...row, fee: "00" }, ctx).fee.paid, false);
    assert.match(textOf(page(changed).v.main), /block off the chain|Not on the chain/);
    if (tx.kind.startsWith("0x14")) {
      assert.match(textOf(page(changed).v.main), /No sale or release is confirmed/);
      assert.match(textOf(page(tx).v.main), /Cancellation details unavailable|No matching sale result/);
    }
  }
});

test("Back and Forward wait for new answers, even if the old block returns", () => {
  const t = txv("0x1466", BOB, null);
  t.block = { ...t.block, final: false, safe: false };
  t.state = "in_block";
  const S = { path: E.txHref(t.id) };
  const last = {};
  function read() {
    const jobs = {};
    E.explorerReads(S, (name, url, ms, ok, bad) => {
      if (!/^ex(Tx|Pool|Custody):/.test(name)) return;
      last[name] = 1;
      jobs[name.split(":")[0]] = { ok, bad };
    });
    return jobs;
  }
  read().exTx.ok(t);
  const old = read();
  old.exCustody.ok({ data: { block: t.block.root } });
  assert.equal(Object.keys(S.ex.custody).length, 1);
  const late = read();
  E.leaveTransaction(S, last);
  assert.deepEqual(last, {});
  assert.equal(S.ex.tx[t.id], undefined);
  const orphan = { ...t, state: "waiting_for_block", block: null, result: null, fee: null };
  read().exTx.ok(orphan);
  late.exTx.ok(t);
  late.exCustody.ok({ data: { block: t.block.root } });
  assert.equal(S.ex.tx[t.id], orphan);
  assert.deepEqual(S.ex.custody, {});
  read().exTx.ok(t);
  const first = read();
  first.exTx.ok({ ...t, block: { ...t.block, root: ENTRY } });
  first.exCustody.ok({ data: { block: t.block.root } });
  read().exTx.ok(t);
  assert.deepEqual(S.ex.custody, {});
  read().exTx.bad({ status: 404 });
  const pool = read();
  E.leaveTransaction(S, last);
  read().exTx.ok(t);
  pool.exPool.ok({ data: { status: "pending" } });
  pool.exTx.bad({ status: 503 });
  assert.equal(S.ex.pool[t.id], undefined);
  assert.equal(S.ex.tx[t.id], t);
});

test("a paid refusal stays a refusal as its block becomes final", () => {
  const t = txv("0x1466", BOB, null, { state: "failed", result: { ok: false, code: "0x34BF", detail: 196608 } });
  const signer = "0x" + "22".repeat(20);
  function pair(final) {
    const block = { ...t.block, final, safe: final };
    const row = { id: t.id, opType: 0x1466, opVersion: 1, name: "SEAL_OPEN", kind: t.kind,
      op: { workId: ENTRY, classIndex: "1" }, block, state: t.state, nonce: "1", from: BOB, principal: BOB,
      signer: { address: signer, keyId: "0x" + "00".repeat(12) + signer.slice(2), keyType: 1 },
      result: t.result, maxFee: t.max_fee, fee: t.fee };
    return [{ ...t, block }, { txId: t.id, row, opType: row.opType, block: block.root, height: block.height,
      position: 0, status: t.state, final, result: { code: "0x34bf", detail: 196608, feePaid: t.fee, ruUsed: 100 } }];
  }
  const [first, before] = pair(false), [settled, after] = pair(true);
  const check = (a, b) => E.custodyFieldsOf(a, b, t.id);
  assert.equal(check(first, before).ok, false);
  assert.equal(check(first, after), null);
  assert.equal(check(settled, before), null);
  assert.equal(check(settled, after).ok, false);
  assert.equal(check({ ...settled, state: "final" }, after), null);
  assert.equal(check(settled, { ...after, result: { ...after.result, code: "0x0000" } }), null);
});

test("standing claims show requested places and UTC days without implying that every item paid", () => {
  const req = (standingId, day) => ({ standingId, day });
  const op = { type: "standing_claim", items: [req(ENTRY, 0), req(ENTRY, 20807)], detailsOmitted: true };
  const t = txv("0x0b15", BOB, op, { fee_paid_by: null });
  const read = (row) => textOf(page(row).v.main);
  const label = /What was requested/;
  const text = read(t);
  assert.match(text, label);
  assert.match(text, /For a place/);
  assert.match(text, /20 Dec 2026 UTC/);
  assert.match(text, /Some requests can be skipped/);
  assert.ok(text.includes(ENTRY));
  assert.doesNotMatch(text, /1970/);
  const pending = { ...t, state: "in_block", block: { ...t.block, final: false } };
  assert.match(read(pending), /Wait for this block to be final/);
  const fail = { ...t, state: "failed", result: { ok: false, code: "0x2B14", detail: 0 } };
  assert.match(read(fail), /Check the refusal before making another claim/);
  assert.doesNotMatch(read(fail), /fee came from the claim/);
  for (const items of [
    [req(ENTRY, 0), req(ENTRY, 0)], [req(ENTRY, 12), req(ENTRY, 2)],
    [req("0x" + "ff".repeat(32), 5), req(ENTRY, 6)],
    [req("0x" + "00".repeat(32), 1)], [req(ENTRY, "01")], [req(ENTRY, 4294967296)],
    [req(ENTRY, -1)], Array.from({ length: 17 }, (_, n) => req(ENTRY, n)),
  ]) {
    const wrong = { ...t, op: { ...op, items } };
    assert.equal(R.txRecord(wrong).type, "unknown");
    assert.doesNotMatch(read(wrong), label);
  }
  const max = Array.from({ length: 16 }, (_, day) => req(ENTRY, String(day + 1)));
  assert.match(read({ ...t, op: { ...op, items: max } }), /Request 16/);
  for (const delta of [{ result: null }, { state: "waiting_for_block" }, { state: "in_block" },
    { block: null }, { state: "failed" }, { op: { ...op, evidence: "0x1234" } }]) {
    assert.doesNotMatch(read({ ...t, ...delta }), label);
  }
});

test("a payment links to its own confirmed opening only in this tab and on this network", async () => {
  const { objectId } = await import("../assets/chain.js");
  const chain = { ...CHAIN, rule_version: 19 }, asset = chain.currency.asset_id;
  const open = txv("0x0b10", BOB, { type: "standing_open", assetId: asset, rate: "10", seats: 4, mode: 1,
    deposit: "281", storeId: ENTRY, newStore: "0x", flags: 0, condition: [{ op: 33, inputs: [], arg: "0x01" }], watchers: [], note: ENTRY },
  { fee_asset: asset });
  const standingId = objectId(open.id, 0, 0x0b10);
  const ops = [["OPEN", "Open"], ["TOPUP", "Topup"]].map(([key, suffix], i) => ({
    opType: 0x0b10 + i, opVersion: 1, name: "STANDING_" + key, primaryType: "Standing" + suffix, principalZero: false,
  }));
  const listing = { read: { network: chain.network_id }, data: { ruleVersion: 19, currencyAsset: asset, ops } };
  function visit(row = open, fundingOps = listing) {
    const S = { chain, path: E.txHref(open.id), ex: { tx: { [open.id]: row }, pool: {}, fundingOps } };
    E.leaveTransaction(S, {});
    return S.ex.opening;
  }
  const ref = visit();
  assert.deepEqual(ref, { network: chain.network_id, payment: standingId, tx: open.id });
  for (const delta of [{ result: null }, { state: "waiting_for_block" }, { state: "in_block" }, { id: ENTRY },
    { fee_asset: null }, { state: "failed" }, { block: { ...open.block, final: false } }]) {
    assert.equal(visit({ ...open, ...delta }), null);
  }
  assert.equal(visit(open, { ...listing, read: { network: BOB } }), null);
  const name = /View the opening payment/;
  function read(row, opening) {
    const S = { path: E.txHref(row.id), chain, awards: STORY.awards, chainMe: STORY.me };
    E.explorerReads(S, () => {});
    S.ex.opening = opening;
    S.ex.tx[row.id] = row;
    return textOf(E.explorerPage(S, actions()).main);
  }
  for (const [kind, op] of [
    ["0x0b11", { type: "standing_topup", standingId, amount: "12000000000000000000" }],
    ["0x0b12", { type: "standing_stop", standingId }],
    ["0x0b13", { type: "standing_join", standingId, act: 1, seat: 0, subject: BOB, serves: 0, serveDoc: ENTRY, detailsOmitted: true }],
    ["0x0b15", { type: "standing_claim", items: [{ standingId, day: 0 }], detailsOmitted: true }],
    ["0x0b16", { type: "standing_leave", standingIds: [standingId] }],
  ]) {
    const t = txv(kind, BOB, op, { fee_asset: asset });
    assert.match(read(t, ref), name);
    if (kind === "0x0b16") {
      const list = read(t, null);
      assert.match(list, /Payments named in this request/);
      assert.ok(list.includes(standingId));
      assert.doesNotMatch(read({ ...t, block: null }, null), /Payments named in this request/);
    }
    assert.doesNotMatch(read(t, null), name);
    assert.doesNotMatch(read(t, { ...ref, network: BOB }), name);
    assert.doesNotMatch(read(t, { ...ref, payment: ENTRY }), name);
    assert.doesNotMatch(read({ ...t, state: "waiting_for_block" }, ref), name);
    if (kind === "0x0b11") {
      assert.match(read(t, ref), /The transaction fee is separate/);
      assert.match(read({ ...t, fee_asset: null }, ref), /Check the asset on the opening record/);
    }
  }
});
