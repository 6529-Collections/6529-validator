// The family hooks (txfamilies.js): one list of family modules that the
// Transactions page, the records and Waiting for you read, so a family
// adds its entries, its record sentences and its waiting items without
// editing transactions.js, records.js or identity.js. Every module in
// FAMILIES exports only the three hook names, each of the right shape;
// every entry names an operation the chain's registry has and hides when
// GET ops doesn't list it; no record code is defined twice; and the page
// draws the same entries as before the hooks for the families on the line.
//
//   node --test crates/node-ui/tools/txfamilies312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const L = await import("../assets/lib.js");
const F = await import("../assets/txfamilies.js");
const T = await import("../assets/transactions.js");
const R = await import("../assets/records.js");
const W = await import("../assets/waiting.js");
const I = await import("../assets/identity.js");
const WV = await import("../assets/settle.js");
const { ICONS } = await import("../assets/icons.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
// The chain's operations by code and name (chain-tx schema.rs's registry):
// the names GET ops can list.
const SCHEMA = src("../../chain-tx/src/schema.rs");
const REGISTRY = [...SCHEMA.matchAll(/\(\s*(0x[0-9A-Fa-f]{4}),\s*"([A-Z][A-Z0-9_]*)"/g)].map((m) => ({ code: m[1].toLowerCase(), name: m[2] }));
const NAMES = REGISTRY.map((r) => r.name);
const CODES = new Set(REGISTRY.map((r) => r.code));
// The addresses the server serves the page at (routes.rs PAGES and the
// signing-rules pages' fixed list).
const ROUTES_RS = src("../src/routes.rs");
const listAt = (from) => { const i = ROUTES_RS.indexOf(from); return [...ROUTES_RS.slice(i, ROUTES_RS.indexOf("];", i)).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]); };
const SERVED = new Set([...listAt("pub const PAGES"), ...listAt("const FIXED: &[&str]")]);
// ... and a due result's own address on Waves (is_page: /waves/0x and its
// 32-byte id, then /settle)
const RESULT_AT = /^\/waves\/0x[0-9a-f]{64}\/settle$/;
const servedAt = (r) => SERVED.has(r) || (RESULT_AT.test(String(r)) && ROUTES_RS.includes('path.strip_prefix("/waves/").and_then(|r| r.strip_suffix("/settle"))'));

const OPS = (names) => ({ ops: names.map((name) => ({ name })) });
// Rule version 10's operations (chain-tx versions.rs row10's families):
// the line's families' screens open with them.
const ROW10 = ["PTDH_GRANT", "PTDH_REVOKE", "PTDH_END_SET", "PTDH_RATE", "PROPOSAL_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE", "IDENTITY_MERGE", "IDENTITY_MERGE_STEP", "PROFILE_STATEMENT_SET", "PROFILE_STATEMENT_REMOVE", "HANDLE_RELEASE", "IDENTITY_EXIT", "DELEGATION_MANAGER_SET", "DELEGATION_MANAGER_REVOKE", "DELEGATION_RENOUNCE", "PROVIDER_REGISTER", "PROVIDER_UPDATE", "SERVING_GRANT"];
// Row 9's: signing rules, shared wallets, 6529 wallets.
const ROW9 = ["POLICY_SET", "RECOVERY_START", "SHARED_CREATE", "POLICY_CANCEL", "WALLET_LOCK"];
// Rule version 12's model list (6529 AI's part A): its screens open with
// its two.
const ROW12 = ["MODEL_REGISTER", "MODEL_WITHDRAW"];
// Rule version 12's and later rows' operations: created assets'
// (assets.js), the 6529 NFT's (nft.js) and its market's (market.js). The
// line's families' sets leave them out.
const LATER = ["ASSET_CREATE", "ASSET_MINT", "ASSET_BURN", "COLLECTION_CREATE", "WORK_CREATE", "CLASS_ADD", "CREATOR_ACCEPT", "NFT_MINT", "NFT_TRANSFER", "NFT_BURN", "RECEIPT_ACCEPT", "ORDER_CREATE", "ORDER_FILL", "ORDER_CANCEL"];
const SETS = {
  full: OPS(NAMES),
  line: OPS(NAMES.filter((n) => !LATER.includes(n))),
  rv9: OPS(NAMES.filter((n) => !ROW10.includes(n) && !ROW12.includes(n) && !LATER.includes(n))),
  rv8: OPS(NAMES.filter((n) => !ROW10.includes(n) && !ROW9.includes(n) && !ROW12.includes(n) && !LATER.includes(n))),
  unread: undefined,
  none: null,
};
const ME = "0x7a3f00000000000000000000000000000000c91e";
const P = "0x" + "1d".repeat(32);
const CHAIN = { state: "live", currency: { symbol: "$fake6529" }, network_id: "0x" + "4e".repeat(32) };
const IDS = { with: { hold: { for: ME, principal: P } }, without: { hold: { for: ME, principal: null } }, unknown: {} };
// One result due, as the waves family's read gives it (settle.js
// "waves.due"; a made-up decision), so its entry and its waiting item are
// checked with every family's. `reads` {} for a page with nothing read.
const D1 = "0x" + "d1".repeat(32);
const DUE_READS = () => ({ "waves.due": { read: {}, data: { at: 0, count: 1, decisions: [{ decisionId: D1, due: true, occurrence: 3, resultTime: 0, activeEntries: 0, count: null, maxEntriesPerRequest: 27 }] } } });
const state = (ops, id = "with", reads = DUE_READS()) => ({ path: "/transactions", session: { admin: true }, chain: CHAIN, chainMe: { wallet: ME }, ...IDS[id], idv: { ops, tx: {} }, pv: { ops }, txReads: reads });
const every = () => true;
// The page as [group, [[name, href], ...]].
const drawn = (v) => all(v.main, "section.txp-group").map((g) => [textOf(all(g, "h2")[0]), all(g, ".txp-row").map((r) => [textOf(all(r, "b")[0]), r.getAttribute("href")])]);
const lines = (v) => Object.fromEntries(all(v.main, ".txp-row").map((r) => [textOf(all(r, "b")[0]), textOf(all(r, ".sub")[0])]));

// ---------------------------------------------------------------- the one gate
test("opsOpen: an operation runs only while GET ops lists it by name, every name asked; nothing while unread or with no route", () => {
  const ops = OPS(["PTDH_GRANT", "PROVIDER_REGISTER", "PROVIDER_UPDATE"]);
  assert.equal(L.opListed(ops, "PTDH_GRANT"), true);
  assert.equal(L.opListed(ops, "PROVIDER_REGISTER", "PROVIDER_UPDATE"), true);
  assert.equal(L.opListed(ops, "PROVIDER_REGISTER", "PROVIDER_UPDATE", "SERVING_GRANT"), false, "every name, never some");
  assert.equal(L.opListed(ops, "HANDLE_RELEASE"), false);
  for (const x of [undefined, null, {}, { ops: null }, { ops: [null, { op: "PTDH_GRANT" }] }]) assert.equal(L.opListed(x, "PTDH_GRANT"), false, JSON.stringify(x));
  // the same over the read app.js, identity.js and rules.js make
  assert.equal(L.opsOpen({ idv: { ops } }, "PTDH_GRANT"), true);
  assert.equal(L.opsOpen({ idv: { ops } }, "HANDLE_RELEASE"), false);
  for (const S of [{}, { idv: {} }, { idv: { ops: null } }, null, undefined]) assert.equal(L.opsOpen(S, "PTDH_GRANT"), false);
  // no asset reads a rule version number to list an entry
  for (const f of ["transactions.js", "txfamilies.js", "waiting.js"]) assert.doesNotMatch(src(`../assets/${f}`), /rule_?[vV]ersion|ruleVersion|rulesV\d/, f);
});

// ---------------------------------------------------------------- the list and its shapes
const HOOKS = ["txEntries", "txRecords", "txWaiting", "txReads"];
const NEAR = /^tx_?(entr|record|wait|read)/i;
const ENTRY_KEYS = new Set(["route", "glyph", "name", "line", "op", "start"]);
const RECORD_KEYS = new Set(["label", "did", "ask", "subject", "refused", "link"]);
const WAIT_KEYS = new Set(["key", "count", "words", "route"]);
// Every state a family's hooks are called in here.
const STATES = () => Object.keys(SETS).flatMap((k) => Object.keys(IDS).map((id) => state(SETS[k], id)));
// What transactions.js hands a family: this wallet's identity (P, null for
// none, undefined while unknown), identity.js's screens, the currency,
// identity.js's flow reset and the family's own reads.
const ownReads = (S, mod) => T.familyReadsOf(S, mod, T.readPlan(S));
const FO = (S, has = I.hasScreen, mod = null) => ({ identity: S.hold ? S.hold.principal : undefined, has, cur: "$fake6529", startIdentity: I.resetIdentityFlow, reads: mod ? ownReads(S, mod) : {} });

// The problems of one family module against the hooks' shapes, [] for none.
function shapeProblems(mod) {
  const out = [];
  const names = Object.keys(mod);
  for (const n of names.filter((x) => NEAR.test(x) && !HOOKS.includes(x))) out.push(`${n}: not a hook name (txEntries, txRecords, txWaiting, txReads)`);
  if (!HOOKS.some((n) => n in mod)) out.push("exports no hook");
  if ("txEntries" in mod) {
    if (typeof mod.txEntries !== "function") out.push("txEntries: not a function");
    else {
      for (const S of STATES()) {
        for (const has of [I.hasScreen, every]) {
          let g;
          try { g = mod.txEntries(S, FO(S, has, mod)); } catch (e) { out.push(`txEntries threw: ${e.message}`); continue; }
          if (g === null) continue;
          if (!g || typeof g.key !== "string" || !/^[a-z]+$/.test(g.key)) out.push(`txEntries: key ${g && g.key}`);
          if (!g || typeof g.label !== "string" || !g.label) out.push("txEntries: no label");
          if (!g || !Array.isArray(g.entries)) { out.push("txEntries: entries not a list"); continue; }
          for (const e of g.entries) {
            const extra = Object.keys(e || {}).filter((k) => !ENTRY_KEYS.has(k));
            if (extra.length) out.push(`${e.name}: ${extra.join(", ")}`);
            if (!servedAt(e.route)) out.push(`${e.name}: ${e.route} isn't served`);
            if (!(e.glyph in ICONS)) out.push(`${e.name}: glyph ${e.glyph}`);
            if (typeof e.name !== "string" || !e.name) out.push("an entry with no name");
            // one line of words, a sentence or two
            if (typeof e.line !== "string" || !/^[A-Z].*\.$/.test(e.line)) out.push(`${e.name}: line "${e.line}"`);
            if (!NAMES.includes(e.op)) out.push(`${e.name}: op ${e.op} isn't one GET ops can list`);
            if (e.start !== undefined && typeof e.start !== "function") out.push(`${e.name}: start`);
          }
        }
      }
    }
  }
  if ("txRecords" in mod) {
    const r = mod.txRecords;
    if (!r || typeof r !== "object") out.push("txRecords: not an object");
    else for (const [code, T] of Object.entries(r)) {
      if (!/^0x[0-9a-f]{4}$/.test(code) || !CODES.has(code)) out.push(`txRecords: ${code} isn't an operation's code`);
      const extra = Object.keys(T || {}).filter((k) => !RECORD_KEYS.has(k));
      if (extra.length) out.push(`${code}: ${extra.join(", ")}`);
      if (!T || typeof T.label !== "string" || !T.label) out.push(`${code}: no label`);
      for (const k of ["did", "ask"]) if (!T || typeof T[k] !== "function") out.push(`${code}: ${k}`);
      for (const k of ["subject", "refused", "link"]) if (T && T[k] !== undefined && typeof T[k] !== "function") out.push(`${code}: ${k}`);
    }
  }
  if ("txWaiting" in mod) {
    if (typeof mod.txWaiting !== "function") out.push("txWaiting: not a function");
    else for (const S of STATES()) {
      let xs;
      try { xs = mod.txWaiting(S, ownReads(S, mod)); } catch (e) { out.push(`txWaiting threw: ${e.message}`); continue; }
      if (!Array.isArray(xs)) { out.push("txWaiting: not a list"); continue; }
      for (const x of xs) {
        const extra = Object.keys(x || {}).filter((k) => !WAIT_KEYS.has(k));
        if (extra.length) out.push(`waiting ${x.key}: ${extra.join(", ")}`);
        if (typeof x.key !== "string" || !x.key) out.push("a waiting item with no key");
        if (!Number.isInteger(x.count) || x.count < 0) out.push(`waiting ${x.key}: count ${x.count}`);
        if (typeof x.words !== "string" || !x.words) out.push(`waiting ${x.key}: no words`);
        if (!servedAt(x.route)) out.push(`waiting ${x.key}: ${x.route} isn't served`);
      }
    }
  }
  if ("txReads" in mod) {
    if (typeof mod.txReads !== "function") out.push("txReads: not a function");
    else for (const S of STATES()) {
      let xs;
      try { xs = mod.txReads(S); } catch (e) { out.push(`txReads threw: ${e.message}`); continue; }
      if (!Array.isArray(xs)) { out.push("txReads: not a list"); continue; }
      for (const x of xs) {
        const extra = Object.keys(x || {}).filter((k) => !["key", "url", "every"].includes(k));
        if (extra.length) out.push(`read ${x.key}: ${extra.join(", ")}`);
        if (typeof x.key !== "string" || !/^[a-z][a-z0-9]*(\.[A-Za-z0-9_-]+)+$/.test(x.key)) out.push(`read key ${x.key}`);
        if (typeof x.url !== "string" || !x.url.startsWith("/api/v1/")) out.push(`read ${x.key}: ${x.url} isn't this validator's`);
        if (x.every !== undefined && !(Number.isInteger(x.every) && x.every >= 60000)) out.push(`read ${x.key}: every ${x.every}`);
      }
    }
  }
  return out;
}

test("every module in FAMILIES exports only the three hook names, each of the right shape", () => {
  for (const mod of F.FAMILIES) assert.deepEqual(shapeProblems(mod), [], Object.keys(mod).slice(0, 4).join(","));
  assert.equal(new Set(F.FAMILIES).size, F.FAMILIES.length, "each module once");
  // the check itself finds a near miss and a bad shape
  assert.deepEqual(shapeProblems({ txEntry: () => null }), ["txEntry: not a hook name (txEntries, txRecords, txWaiting, txReads)", "exports no hook"]);
  assert.deepEqual(shapeProblems({ txRead: async () => ({}), txReads: {} }), ["txRead: not a hook name (txEntries, txRecords, txWaiting, txReads)", "txReads: not a function"]);
  const reads = shapeProblems({ txReads: () => [{ key: "Bad", url: "/api/v1/x" }, { key: "ok.one", url: "https://elsewhere.example/" }, { key: "ok.two", url: "/api/v1/y", every: 5 }, { key: "ok.three", url: "/api/v1/z", path: "/api/v1/z" }] });
  for (const p of ["read key Bad", "read ok.one: https://elsewhere.example/ isn't this validator's", "read ok.two: every 5", "read ok.three: path"]) assert.ok(reads.includes(p), p);
  assert.ok(shapeProblems({ txRecords: { "0x0901": { label: "Y", did: () => [], ask: () => [], link: { href: "/x" } } } }).includes("0x0901: link"));
  const bad = shapeProblems({
    txEntries: () => ({ key: "money", label: "Money", entries: [{ route: "/nowhere", glyph: "nope", name: "X", line: "does it", op: "NOT_AN_OP", open: true }] }),
    txRecords: { "0x0901x": { label: "Y", did: () => [] }, "0xffff": { label: "Z", did: () => [], ask: () => [] } },
    txWaiting: () => [{ key: "k", count: 1.5, words: "", route: "/transactions/waiting" }],
  });
  for (const p of ["X: open", "X: /nowhere isn't served", "X: glyph nope", 'X: line "does it"', "X: op NOT_AN_OP isn't one GET ops can list", "txRecords: 0x0901x isn't an operation's code", "0x0901x: ask", "txRecords: 0xffff isn't an operation's code", "waiting k: count 1.5", "waiting k: no words"]) assert.ok(bad.includes(p), p);
});

test("only the readers import the list; records.js takes the families' records from it, and no family imports it", () => {
  const dir = new URL("../assets/", import.meta.url);
  const importers = readdirSync(dir).filter((f) => f.endsWith(".js") && /from "\.\/txfamilies\.js"/.test(src(`../assets/${f}`))).sort();
  assert.deepEqual(importers, ["transactions.js", "waiting.js"]);
  assert.doesNotMatch(src("../assets/records.js"), /from "\.\/txfamilies\.js"/);
  assert.match(src("../assets/txfamilies.js"), /^useFamilyRecords\(FAMILIES\);$/m);
  // the app loads the list through Transactions, so every record is merged
  assert.match(src("../assets/app.js"), /import \{ transactionsPage, familyReads, SEND_PATH \} from "\.\/transactions\.js";/);
});

// ---------------------------------------------------------------- entries
test("every entry's op is one GET ops can list, and the entry hides when GET ops doesn't list it", () => {
  for (const mod of F.FAMILIES.filter((m) => typeof m.txEntries === "function")) {
    const g = mod.txEntries(state(SETS.full), FO(state(SETS.full), every, mod));
    for (const e of (g && g.entries) || []) {
      assert.ok(NAMES.includes(e.op), `${e.name}: ${e.op}`);
      const name = (v) => all(v.main, ".txp-row").some((r) => textOf(all(r, "b")[0]) === e.name && r.getAttribute("href") === e.route);
      assert.ok(name(T.transactionsPage(state(SETS.full), null, every)), `${e.name} shows while ${e.op} is listed`);
      assert.ok(!name(T.transactionsPage(state(OPS(NAMES.filter((n) => n !== e.op))), null, every)), `${e.name} hides without ${e.op}`);
    }
  }
});

// A family of the test's own, beside the real ones.
const PROBE = {
  txEntries: (S, o) => ({ key: o.identity === null ? "identity" : "probe", label: "Probe group", entries: [
    { route: "/shared", glyph: "person", name: "Probe one", line: "Opens it. Your wallet signs.", op: "SHARED_CREATE", start: (s) => { s.started = (s.started || 0) + 1; } },
    { route: "/shared/create", glyph: "plus", name: "Probe two", line: "Makes one. Your wallet signs.", op: "PTDH_GRANT" },
  ] }),
};

test("a family's group joins the page after its own groups, or adds its entries to a group of the same key; each entry only while its op runs", () => {
  const fams = [...F.FAMILIES, PROBE];
  const v = T.transactionsPage(state(SETS.full), null, every, fams);
  const groups = drawn(v);
  assert.deepEqual(groups[groups.length - 1], ["Probe group", [["Probe one", "/shared"], ["Probe two", "/shared/create"]]]);
  // the probe's own group, after every group before it
  assert.deepEqual(groups.slice(0, -1), drawn(T.transactionsPage(state(SETS.full), null, every)));
  // without an identity it adds to Identity, after the entries already there
  const none = drawn(T.transactionsPage(state(SETS.full, "without"), null, every, fams));
  const id = none.find(([g]) => g === "Identity")[1];
  assert.deepEqual(id.slice(-2), [["Probe one", "/shared"], ["Probe two", "/shared/create"]]);
  assert.ok(!none.some(([g]) => g === "Probe group"));
  // one op not listed: that entry alone hides; neither: the group with it
  const rv9 = drawn(T.transactionsPage(state(SETS.rv9), null, every, fams));
  assert.deepEqual(rv9[rv9.length - 1], ["Probe group", [["Probe one", "/shared"]]]);
  const rv8 = drawn(T.transactionsPage(state(SETS.rv8), null, every, fams));
  assert.ok(!rv8.some(([g]) => g === "Probe group"), "no empty group");
  for (const ops of [undefined, null]) assert.ok(!drawn(T.transactionsPage(state(ops), null, every, fams)).some(([g]) => g === "Probe group"), "nothing while GET ops is unread or has no route");
  // an entry's start runs as it is opened
  const S = state(SETS.full);
  const a = all(T.transactionsPage(S, null, every, fams).main, "a.txp-row").find((x) => textOf(all(x, "b")[0]) === "Probe one");
  a.click();
  assert.equal(S.started, 1);
  // groups keep GROUP_ORDER, wherever their entries come from: a family's
  // group of a key there sits in its place, one of a new key after them
  assert.deepEqual(T.GROUP_ORDER, ["money", "identity", "tdh", "rules", "wallet", "assets", "market", "ethereum", "ai", "waves"]);
  const early = { txEntries: () => ({ key: "money", label: "Not used", entries: [{ route: "/shared", glyph: "out", name: "Probe money", line: "Pays it. Your wallet signs.", op: "BALANCE_TRANSFER" }] }) };
  const ordered = drawn(T.transactionsPage(state(SETS.full), null, every, [PROBE, early, ...F.FAMILIES]));
  // (the waves family's group, of GROUP_ORDER's last key, sits in its
  // place; the probe's, of a new key, after it)
  const base = drawn(T.transactionsPage(state(SETS.full), null, every)).map(([g]) => g);
  assert.equal(base.at(-1), "Waves and decisions");
  assert.deepEqual(ordered.map(([g]) => g), [...base, "Probe group"]);
  assert.deepEqual(ordered[0], ["Money", [["Send $fake6529", "/transactions/send"], ["Probe money", "/shared"], ["Cancel waiting transactions", "/transactions/cancel"]]]);
  // a family whose hook fails adds nothing and takes nothing else away
  const broken = { txEntries: () => { throw new Error("broken"); } };
  assert.deepEqual(drawn(T.transactionsPage(state(SETS.full), null, every, [...F.FAMILIES, broken])), drawn(T.transactionsPage(state(SETS.full), null, every)));
});

// ---------------------------------------------------------------- the same entries as before
// The page as a319a78b4 drew it (the line before the hooks), in states
// where every family on the line shows, or none: the same groups, entries
// and addresses in the same order, and the same words; the model list's
// two entries join the 6529 AI group (key "ai") after the providers', in
// FAMILIES order, where the state lists its two operations.
const BEFORE = {
  "full/with/every": [
    ["Money", [["Send $fake6529", "/awards/send"]]],
    ["Identity", [["Claim or change a handle", "/identity/handle"], ["Add a wallet", "/identity/wallets/add"], ["Leave the identity", "/identity"], ["Add a delegation", "/identity/delegations/add"], ["Revoke a delegation", "/identity"], ["Add $fake6529 to the identity", "/identity/fund"], ["Give REP or NIC", "/identity/rate"], ["Edit identity", "/identity/profile"], ["Add or change a detail", "/identity/statement"], ["Remove a detail", "/identity"], ["Merge two identities", "/identity/merge"], ["Finish a merge", "/identity"], ["Release the handle", "/identity/handle/release"], ["Appoint a delegation manager", "/identity/managers/add"], ["Set a delegation as a manager", "/identity/managed/add"], ["Remove a delegation as a manager", "/identity/managed/remove"], ["Refuse a delegation", "/identity/delegations/refuse"]]],
    ["AI providers", [["Become an AI provider", "/providers/register"], ["Change your provider listing", "/providers/listing"], ["Publish serving keys", "/providers/keys"], ["Post a signed key list", "/providers/keys/post"], ["List a model", "/models/list"], ["Withdraw a listing", "/models/withdraw"]]],
    ["Proxy TDH", [["Grant proxy TDH", "/identity/tdh/proxy"], ["End a proxy", "/identity/tdh/take-back"], ["Change when a proxy ends", "/identity/tdh/end"], ["Rate with proxy TDH", "/identity/tdh/rate"]]],
    ["Shared wallets and signing rules", [["Sign a request", "/transactions/sign"], ["Shared wallets", "/shared"], ["Create a shared wallet", "/shared/create"], ["Signing rules", "/identity/rules"]]],
  ],
  "full/with/real": [
    ["Money", [["Send $fake6529", "/awards/send"]]],
    ["Identity", [["Claim or change a handle", "/identity/handle"], ["Add a wallet", "/identity/wallets/add"], ["Leave the identity", "/identity"], ["Add a delegation", "/identity/delegations/add"], ["Revoke a delegation", "/identity"], ["Add $fake6529 to the identity", "/identity/fund"], ["Give REP or NIC", "/identity/rate"], ["Add or change a detail", "/identity/statement"], ["Remove a detail", "/identity"], ["Merge two identities", "/identity/merge"], ["Finish a merge", "/identity"], ["Release the handle", "/identity/handle/release"], ["Appoint a delegation manager", "/identity/managers/add"], ["Set a delegation as a manager", "/identity/managed/add"], ["Remove a delegation as a manager", "/identity/managed/remove"], ["Refuse a delegation", "/identity/delegations/refuse"]]],
    ["AI providers", [["Become an AI provider", "/providers/register"], ["Change your provider listing", "/providers/listing"], ["Publish serving keys", "/providers/keys"], ["Post a signed key list", "/providers/keys/post"], ["List a model", "/models/list"], ["Withdraw a listing", "/models/withdraw"]]],
    ["Proxy TDH", [["Grant proxy TDH", "/identity/tdh/proxy"], ["End a proxy", "/identity/tdh/take-back"], ["Change when a proxy ends", "/identity/tdh/end"], ["Rate with proxy TDH", "/identity/tdh/rate"]]],
    ["Shared wallets and signing rules", [["Sign a request", "/transactions/sign"], ["Shared wallets", "/shared"], ["Create a shared wallet", "/shared/create"], ["Signing rules", "/identity/rules"]]],
  ],
  "full/without/real": [
    ["Money", [["Send $fake6529", "/awards/send"]]],
    ["Identity", [["Create an identity", "/identity/create"], ["Join an identity", "/identity/wallets/add"]]],
    ["AI providers", [["Become an AI provider", "/providers/register"], ["Change your provider listing", "/providers/listing"], ["Publish serving keys", "/providers/keys"], ["Post a signed key list", "/providers/keys/post"], ["List a model", "/models/list"], ["Withdraw a listing", "/models/withdraw"]]],
    ["Shared wallets and signing rules", [["Sign a request", "/transactions/sign"], ["Shared wallets", "/shared"], ["Create a shared wallet", "/shared/create"]]],
  ],
  "full/unknown/real": [
    ["Money", [["Send $fake6529", "/awards/send"]]],
    ["Identity", [["Claim or change a handle", "/identity/handle"], ["Add a wallet", "/identity/wallets/add"], ["Leave the identity", "/identity"], ["Add a delegation", "/identity/delegations/add"], ["Revoke a delegation", "/identity"], ["Add $fake6529 to the identity", "/identity/fund"], ["Give REP or NIC", "/identity/rate"], ["Add or change a detail", "/identity/statement"], ["Remove a detail", "/identity"], ["Merge two identities", "/identity/merge"], ["Finish a merge", "/identity"], ["Release the handle", "/identity/handle/release"], ["Appoint a delegation manager", "/identity/managers/add"], ["Set a delegation as a manager", "/identity/managed/add"], ["Remove a delegation as a manager", "/identity/managed/remove"], ["Refuse a delegation", "/identity/delegations/refuse"]]],
    ["AI providers", [["Become an AI provider", "/providers/register"], ["Change your provider listing", "/providers/listing"], ["Publish serving keys", "/providers/keys"], ["Post a signed key list", "/providers/keys/post"], ["List a model", "/models/list"], ["Withdraw a listing", "/models/withdraw"]]],
    ["Proxy TDH", [["Grant proxy TDH", "/identity/tdh/proxy"], ["End a proxy", "/identity/tdh/take-back"], ["Change when a proxy ends", "/identity/tdh/end"], ["Rate with proxy TDH", "/identity/tdh/rate"]]],
    ["Shared wallets and signing rules", [["Sign a request", "/transactions/sign"], ["Shared wallets", "/shared"], ["Create a shared wallet", "/shared/create"], ["Signing rules", "/identity/rules"]]],
  ],
  "rv9/without/real": [
    ["Money", [["Send $fake6529", "/awards/send"]]],
    ["Identity", [["Create an identity", "/identity/create"], ["Join an identity", "/identity/wallets/add"]]],
    ["Shared wallets and signing rules", [["Sign a request", "/transactions/sign"], ["Shared wallets", "/shared"], ["Create a shared wallet", "/shared/create"]]],
  ],
  "rv8/without/real": [
    ["Money", [["Send $fake6529", "/awards/send"]]],
    ["Identity", [["Create an identity", "/identity/create"], ["Join an identity", "/identity/wallets/add"]]],
  ],
};
// Each entry's line as a319a78b4 drew it.
const LINES = {
  "Send $fake6529": "To another address. Your wallet signs, and it can't be undone.",
  "Claim or change a handle": "Names the identity. A wallet in the identity signs.",
  "Add a wallet": "Two wallets sign: one already in the identity, and the new one.",
  "Leave the identity": "A wallet leaves its identity. Only that wallet signs. Choose the wallet on Identity.",
  "Add a delegation": "Lets another address act for your wallets, such as minting. A wallet in the identity signs.",
  "Revoke a delegation": "Ends a delegation. A wallet in the identity signs. Choose the delegation on Identity.",
  "Add $fake6529 to the identity": "From a wallet to the identity's balance, which pays its fees. That wallet signs.",
  "Give REP or NIC": "Rates another identity. A wallet in yours signs.",
  "Edit identity": "Changes your identity. A wallet in the identity signs.",
  "Add or change a detail": "A link, an account or a few words on your identity. A wallet in the identity signs.",
  "Remove a detail": "Takes a detail off your identity. A wallet in the identity signs. Choose the detail on Identity.",
  "Merge two identities": "One identity takes in another. Every wallet of both signs, and it can't be undone.",
  "Finish a merge": "Runs more of a merge that has started. Any wallet signs it and pays the fee. On Identity while one runs.",
  "Release the handle": "Gives up your identity's handle. Only your identity can take it back, for 30 days. A wallet in the identity signs.",
  "Appoint a delegation manager": "One wallet that sets delegations such as minting for you, until a date you choose. A wallet in the identity signs.",
  "Set a delegation as a manager": "For someone who made a wallet of yours their manager. That wallet signs.",
  "Remove a delegation as a manager": "For someone who made a wallet of yours their manager. That wallet signs.",
  "Refuse a delegation": "Ends a delegation that names a wallet of yours. That wallet signs.",
  "Become an AI provider": "Lists a wallet as a 6529 AI provider. That wallet signs and pays the fee.",
  "Change your provider listing": "What you offer, where you're reached, or a pause. The provider's wallet signs and pays the fee.",
  "Publish serving keys": "The keys your AI computers sign with. The provider's wallet signs.",
  "Post a signed key list": "One a provider's wallet signed and gave you. Your wallet pays the fee.",
  "List a model": "Adds an AI model or an agent image to the chain's list. Your wallet signs and pays the fee.",
  "Withdraw a listing": "Takes a model you listed off the list for new payments. The wallet that listed it signs.",
  "Grant proxy TDH": "Someone votes or rates for you with part of your TDH until a date you choose. A wallet in your identity signs.",
  "End a proxy": "Ends proxy TDH you granted, or proxy TDH you hold, at once. A wallet in your identity signs.",
  "Change when a proxy ends": "Earlier, or later by the identity that granted it, within a year. A wallet in your identity signs.",
  "Rate with proxy TDH": "Rates as the identity that granted the proxy TDH you hold. A wallet in your identity signs, or the proxy.",
  "Sign a request": "Paste a code another member sent you. Your validator reads it before your wallet signs.",
  "Shared wallets": "Send from one, add to it, or change its rules. Enough of its members sign.",
  "Create a shared wallet": "One wallet that several people control together. A wallet in an identity creates it.",
  "Signing rules": "How many of your identity's wallets must sign its money and wallet changes.",
  "Create an identity": "This validator's wallet signs and becomes the identity's first wallet.",
  "Join an identity": "Two wallets sign: this validator's and one already in the identity.",
};

// a319a78b4's groups as the page orders and names them now (plan 1.1):
// Money, Identity, Proxy TDH beside it, shared wallets, then 6529 AI; its
// Send at its address under Transactions; and since 4 Dec Money ends with
// Cancel waiting transactions (txcancel.js), which every state here lists
// (NONCE_SKIP runs from rule version 6)
const PLACE = ["Money", "Identity", "Proxy TDH", "Shared wallets and signing rules", "AI providers"];
const NAMED = { "AI providers": "6529 AI" };
const ADDED = { Money: [["Cancel waiting transactions", "/transactions/cancel"]] };
LINES["Cancel waiting transactions"] = "Stops transactions this validator sent that no block has taken yet. The wallet that sent them signs.";
const now = (before) => [...before].sort((a, b) => PLACE.indexOf(a[0]) - PLACE.indexOf(b[0]))
  .map(([g, es]) => [NAMED[g] || g, [...es.map(([n, r]) => [n, r === "/awards/send" ? "/transactions/send" : r]), ...(ADDED[g] || [])]]);

test("the Transactions page draws the same entries as before for the families on the line", () => {
  for (const [k, want] of Object.entries(BEFORE)) {
    const [ops, id, has] = k.split("/");
    // "full": every operation of the families on the line (SETS.line)
    const set = ops === "full" ? SETS.line : SETS[ops];
    const v = T.transactionsPage(state(set, id, {}), null, has === "every" ? every : I.hasScreen);
    assert.deepEqual(drawn(v), now(want), k);
    for (const [name, line] of Object.entries(lines(v))) assert.equal(line, LINES[name], `${k}: ${name}`);
    // with a result due, the same, then the waves family's group
    const due = T.transactionsPage(state(set, id), null, has === "every" ? every : I.hasScreen);
    assert.deepEqual(drawn(due), [...now(want), ["Waves and decisions", [["Settle a result", "/waves"]]]], `${k}, a result due`);
    assert.equal(lines(due)["Settle a result"], "A result is ready. Anyone in the wave can settle one; your wallet signs and pays the fee.");
  }
  // each opens its screen as before: Add a delegation and the identity
  // extras' screens empty on Identity's flow, the providers' on theirs
  const S = state(SETS.full);
  S.idf = { phase: "idle", msg: "old", form: { useCase: "1" }, target: "0x1", ask: {} };
  S.pvf = { phase: "idle", msg: "old", form: { offers: 3 }, pre: 1, draft: 1, handover: 1, ask: {}, seen: {} };
  const rows = all(T.transactionsPage(S, null, every).main, "a.txp-row");
  const open = (route) => rows.find((a) => a.getAttribute("href") === route).click();
  for (const route of ["/identity/delegations/add", "/identity/handle/release", "/identity/managers/add", "/identity/managed/add", "/identity/managed/remove", "/identity/delegations/refuse"]) {
    S.idf.form = { useCase: "1" };
    open(route);
    assert.deepEqual(S.idf.form, {}, route);
  }
  for (const route of ["/providers/register", "/providers/listing", "/providers/keys", "/providers/keys/post"]) {
    S.pvf.form = { offers: 3 };
    open(route);
    assert.deepEqual(S.pvf.form, {}, route);
  }
  // the others keep what was typed
  S.idf.form = { handle: "kept" };
  open("/identity/handle");
  open("/identity/tdh/proxy");
  assert.deepEqual(S.idf.form, { handle: "kept" });
});

test("rule version 10's details and merges: hidden at rule version 9's GET ops, each on its own op, shown once the list has them", () => {
  const TEN = [["Add or change a detail", "PROFILE_STATEMENT_SET"], ["Remove a detail", "PROFILE_STATEMENT_REMOVE"], ["Merge two identities", "IDENTITY_MERGE"], ["Finish a merge", "IDENTITY_MERGE_STEP"]];
  const identity = (S) => (drawn(T.transactionsPage(S, null, every)).find(([g]) => g === "Identity") || [null, []])[1].map(([n]) => n);
  const ten = (S) => identity(S).filter((n) => TEN.some(([x]) => x === n));
  // rule version 9's list: none of the four
  const S = state(SETS.rv9);
  assert.deepEqual(ten(S), []);
  // the same page once GET ops answers with rule version 10's list: all
  // four, in their place, with no reload
  S.idv.ops = SETS.full;
  assert.deepEqual(ten(S), TEN.map(([n]) => n));
  assert.deepEqual(identity(S).slice(-9, -5), TEN.map(([n]) => n), "after Identity's own entries, before the extras");
  // each on its own operation
  for (const [n, op] of TEN) assert.deepEqual(ten(state(OPS(NAMES.filter((x) => x !== op)))), TEN.map(([m]) => m).filter((m) => m !== n), `without ${op}`);
  // GET ops not read yet, or no such route: none of them, and nothing on
  // the page says anything went wrong
  for (const ops of [undefined, null]) {
    assert.deepEqual(ten(state(ops)), []);
    assert.doesNotMatch(textOf(T.transactionsPage(state(ops), null, every).main), /error|couldn't|failed|answer/i);
  }
  // app.js asks GET ops every minute on Transactions and draws the page
  // again when the list changes; a read that fails keeps the list it had
  assert.ok(src("../assets/app.js").includes([
    "  if (node && txPage) {",
    "    const was = opsKey(S.idv && S.idv.ops);",
    '    get("id:ops", `${ID_API}/ops`, 60000, (v) => { (S.idv || (S.idv = { tx: {} })).ops = v.data; if (opsKey(v.data) !== was) lastKey = ""; }, () => {});',
  ].join("\n")));
});

test("Your 6529 wallet: its five, only while this computer holds a 6529 wallet whose sign-up is done and signs for it with its passkey", () => {
  const WA = "0x" + "6a".repeat(20);
  const PK = { keyType: 6, keyAddress: "0x" + "6b".repeat(20), credentialId: "c1" };
  const held = (o = {}) => { const S = state(SETS.full); S.wl = { mem: { wallets: [{ address: WA, signers: [PK] }], ...o.mem }, reads: {}, flow: {}, req: 0, msg: null }; return S; };
  const group = (S) => drawn(T.transactionsPage(S, null, every)).find(([g]) => g === "Your 6529 wallet");
  const S = held();
  const v = T.transactionsPage(S, null, every);
  const groups = drawn(v);
  const at = groups.findIndex(([g]) => g === "Your 6529 wallet");
  assert.deepEqual(groups[at], ["Your 6529 wallet", [["Pay", "/wallet/pay"], ["Lock", "/wallet/lock"], ["Daily limit", "/wallet/limit"], ["Recovery contacts", "/wallet/contact"], ["Devices", "/wallet/devices"]]]);
  assert.equal(groups[at - 1][0], "Shared wallets and signing rules", "after the shared wallets");
  // then GROUP_ORDER's later groups, in its order, the waves family's last
  // of them; after those only the groups of keys GROUP_ORDER hasn't, in
  // FAMILIES' order
  assert.deepEqual(groups.slice(at + 1).map(([g]) => g), ["Assets and NFTs", "Market and pools", "6529 AI", "Waves and decisions"], "then GROUP_ORDER's later groups, the waves family's last");
  const keys = all(v.main, "section.txp-group").map((g) => g.getAttribute("aria-labelledby").slice(4));
  assert.equal(keys.indexOf("wallet"), at);
  const added = F.FAMILIES.map((m) => (typeof m.txEntries === "function" ? m.txEntries(S, FO(S, every, m)) : null))
    .filter((g) => g && !T.GROUP_ORDER.includes(g.key)).map((g) => g.key);
  const later = T.GROUP_ORDER.slice(T.GROUP_ORDER.indexOf("wallet") + 1).filter((k) => keys.includes(k));
  assert.deepEqual(keys.slice(at + 1), [...later, ...new Set(added)]);
  assert.deepEqual(lines(v), { ...lines(T.transactionsPage(state(SETS.full), null, every)),
    "Pay": "From your 6529 wallet to another address. This computer signs up to your daily limit; more needs your recovery code too.",
    "Lock": "Stops this computer paying or changing anything alone for a while, if it's lost. This computer or your recovery code can lock.",
    "Daily limit": "What this computer pays alone each day. This computer and your recovery code sign.",
    "Recovery contacts": "Someone who helps you get your wallet back. This computer and your recovery code sign.",
    "Devices": "The computers and phones that sign for your wallet. This computer and your recovery code sign." });
  // no wallet here, its sign-up not done, or a MetaMask wallet it protects: none
  const bare = state(SETS.full);
  assert.equal(group(bare), undefined);
  assert.equal(bare.wl, undefined, "Transactions makes none of the wallet pages' state");
  // a wallet this browser keeps (wallet-api.js's storage) counts too, read
  // without making the wallet pages' state
  const kept = state(SETS.full);
  L.store("6529.wallets.v1", JSON.stringify({ wallets: [{ address: WA, signers: [PK] }] }));
  try {
    assert.deepEqual(group(kept)[1].map(([n]) => n), ["Pay", "Lock", "Daily limit", "Recovery contacts", "Devices"]);
    assert.equal(kept.wl, undefined);
  } finally { L.store("6529.wallets.v1", null); }
  assert.equal(group(held({ mem: { pending: { address: WA.toUpperCase().replace("0X", "0x") } } })), undefined);
  const mm = held();
  mm.wl.mem.wallets[0].signers = [{ keyType: 1, keyAddress: WA }];
  assert.equal(group(mm), undefined);
  // each on its own operation: before the chain runs the wallets' rules, Pay alone
  assert.deepEqual(group({ ...held(), idv: { ops: SETS.rv8, tx: {} } }), ["Your 6529 wallet", [["Pay", "/wallet/pay"]]]);
  // added at the end of wallet.js, its last function
  const WSRC = src("../assets/wallet.js");
  assert.ok(WSRC.trimEnd().endsWith("] };\n}") && WSRC.lastIndexOf("export function txEntries(S) {") > WSRC.lastIndexOf("function sendHeld("));
});

// ---------------------------------------------------------------- the families' reads
// A get as app.js's: one read per name at a time, each at most once per
// its time, answered here from `answers` (a value, an error or "slow").
function fakeGet(answers) {
  const last = {}, pending = {}, asked = [];
  let clock = 0;
  const get = (name, path, ms, apply, onErr) => {
    if (pending[name]) return;
    if (last[name] !== undefined && clock - last[name] < ms) return;
    last[name] = clock;
    asked.push(path);
    const a = answers[path];
    if (a === "slow") { pending[name] = true; return; }
    if (a instanceof Error) { if (onErr) onErr(a); return; }
    apply(a);
  };
  return { get, asked, at: (t) => { clock = t; }, answer: (name, apply, v) => { delete pending[name]; apply(v); } };
}

test("each family's own reads: named by key, asked through app.js's get at most once a minute, apart from the others; a 404 is null, a failure keeps the last answer", () => {
  const W1 = "0x7a3f00000000000000000000000000000000c91e";
  const probe = {
    txReads: (S) => [{ key: `probe.locked.${W1}`, url: `/api/v1/chain/probe/locked/${W1}` }],
    txEntries: (S, o) => { const r = o.reads[`probe.locked.${W1}`]; return r && r.locked ? { key: "probe", label: "Probe group", entries: [{ route: "/shared", glyph: "out", name: "Probe locked", line: "Sends it. Your wallet signs.", op: "SHARED_CREATE" }] } : null; },
    txWaiting: (S, reads) => { const r = reads[`probe.locked.${W1}`]; return r && r.locked ? [{ key: "locked", count: r.locked, words: "Locked lines", route: "/transactions/waiting" }] : []; },
  };
  const seen = [];
  const gone = { txReads: () => [{ key: "gone.list", url: "/api/v1/chain/gone" }], txEntries: (S, o) => { seen.push(o.reads); return null; } };
  const failing = { txReads: () => [{ key: "failing.list", url: "/api/v1/chain/failing" }] };
  const slow = { txReads: () => [{ key: "slow.list", url: "/api/v1/chain/slow" }] };
  const throwing = { txReads: () => { throw new Error("at once"); } };
  // every family but the waves family (settle.js, whose reads
  // settlefamily313 holds), beside the probes
  const fams = [...F.FAMILIES.filter((f) => f !== WV), probe, gone, failing, throwing, slow];
  const answers = { [`/api/v1/chain/probe/locked/${W1}`]: { locked: 1 }, "/api/v1/chain/gone": Object.assign(new Error("404"), { status: 404 }), "/api/v1/chain/failing": Object.assign(new Error("503"), { status: 503 }), "/api/v1/chain/slow": "slow" };
  const G = fakeGet(answers);
  // a page with nothing read yet, on the line's families' set: the 6529
  // NFT's claim read waits for a later row's RECEIPT_ACCEPT
  const S = state(SETS.line, "with", {});
  const shows = () => drawn(T.transactionsPage(S, null, every, fams)).some(([g]) => g === "Probe group");
  let draws = 0;
  const changed = () => { draws++; };
  // nothing read yet: the family adds nothing, and nothing is said
  assert.equal(shows(), false);
  assert.deepEqual(W.waitingItems(S, fams), []);
  // the page opens: each read asked once; an answer, or a 404 as null,
  // draws the page again, and so does a first failure, which is noted (no
  // answer kept); a slow one changes nothing
  T.familyReads(S, G.get, changed, fams);
  assert.deepEqual(G.asked, [`/api/v1/chain/probe/locked/${W1}`, "/api/v1/chain/gone", "/api/v1/chain/failing", "/api/v1/chain/slow"]);
  assert.equal(draws, 3);
  assert.deepEqual(S.txReadsFailed, { "failing.list": true });
  assert.deepEqual(T.readsState(S, fams), { asked: 4, pending: 1, failed: 1 });
  assert.deepEqual(S.txReads, { [`probe.locked.${W1}`]: { locked: 1 }, "gone.list": null });
  assert.equal(shows(), true);
  assert.deepEqual(W.waitingItems(S, fams), [{ key: "locked", count: 1, words: "Locked lines", route: "/transactions/waiting" }]);
  assert.deepEqual(seen.at(-1), { "gone.list": null }, "a family gets its own keys only, null for a route the node hasn't");
  // within the minute: none asked again, and the slow one never twice at once
  G.at(30000);
  T.familyReads(S, G.get, changed, fams);
  assert.equal(G.asked.length, 4);
  // a minute on: asked again, the slow one still out; the same answers draw nothing new
  G.at(60000);
  T.familyReads(S, G.get, changed, fams);
  assert.equal(G.asked.length, 7);
  assert.ok(!G.asked.slice(4).includes("/api/v1/chain/slow"));
  assert.equal(draws, 3, "the same failure again draws nothing new");
  // a new answer is drawn: nothing locked now, so the entry and the item go
  answers[`/api/v1/chain/probe/locked/${W1}`] = { locked: 0 };
  G.at(120000);
  T.familyReads(S, G.get, changed, fams);
  assert.equal(draws, 4);
  assert.equal(shows(), false);
  assert.deepEqual(W.waitingItems(S, fams), []);
  // a later failure keeps the last answer; a 404 after an answer makes it null
  answers[`/api/v1/chain/probe/locked/${W1}`] = { locked: 2 };
  G.at(180000);
  T.familyReads(S, G.get, changed, fams);
  answers[`/api/v1/chain/probe/locked/${W1}`] = Object.assign(new Error("busy"), { status: 503 });
  G.at(240000);
  T.familyReads(S, G.get, changed, fams);
  assert.deepEqual(S.txReads[`probe.locked.${W1}`], { locked: 2 });
  assert.equal(shows(), true);
  // a failed read that answers again is no longer counted as failed; one
  // that fails with an answer kept counts as answered
  answers["/api/v1/chain/failing"] = { ok: 1 };
  G.at(300000);
  T.familyReads(S, G.get, changed, fams);
  assert.deepEqual(S.txReadsFailed, { [`probe.locked.${W1}`]: true });
  assert.deepEqual(T.readsState(S, fams), { asked: 4, pending: 1, failed: 0 });
  // two keys naming one url share one read, as often as the more frequent
  // asks, and never more than once a minute
  const twoA = { txReads: () => [{ key: "twoa.held", url: "/api/v1/chain/held/x", every: 300000 }] };
  const twoB = { txReads: () => [{ key: "twob.held", url: "/api/v1/chain/held/x", every: 5000 }] };
  const G2 = fakeGet({ "/api/v1/chain/held/x": { held: 3 } });
  const S2 = state(SETS.full, "with", {});
  const times = [];
  T.familyReads(S2, (name, path, ms, apply, onErr) => { times.push([name, ms]); G2.get(name, path, ms, apply, onErr); }, () => {}, [twoA, twoB]);
  assert.deepEqual(times, [["tx:/api/v1/chain/held/x", 60000]]);
  assert.deepEqual(G2.asked, ["/api/v1/chain/held/x"]);
  assert.deepEqual(S2.txReads, { "twoa.held": { held: 3 }, "twob.held": { held: 3 } });
  // only Transactions asks them: app.js, beside GET ops, through its own get
  const APP = src("../assets/app.js");
  const at = APP.indexOf('get("id:ops", `${ID_API}/ops`, 60000');
  assert.ok(at > 0 && APP.indexOf('familyReads(S, get, () => { lastKey = ""; });', at) > at);
  assert.equal(APP.split("familyReads(").length - 1, 1, "called in one place");
});

test("two families can't share a read's key: the later one is left out and listed; no family read repeats one the page already makes", async () => {
  const a = { txReads: () => [{ key: "same.list", url: "/api/v1/chain/a" }, { key: "a.own", url: "/api/v1/chain/a2", every: 300000 }] };
  const b = { txReads: () => [{ key: "same.list", url: "/api/v1/chain/b" }, { key: "bad key", url: "/api/v1/chain/b2" }, { key: "b.away", url: "https://elsewhere.example/x" }] };
  const plan = T.readPlan({}, [a, b]);
  assert.deepEqual(plan.reads.map((r) => [r.key, r.url, r.every]), [["same.list", "/api/v1/chain/a", 60000], ["a.own", "/api/v1/chain/a2", 300000]]);
  assert.deepEqual(plan.clashes, ["same.list"]);
  assert.deepEqual(plan.mine.get(b), [], "nothing of b's: its one key was taken, the others aren't reads of this validator");
  // the line's families: no clash; and none reads what the page reads on
  // Transactions already (the chain, GET ops, the wallet's identity, the
  // shared wallets)
  const H = await import("../assets/holdings.js");
  const RU = await import("../assets/rules.js");
  for (const S of STATES()) {
    const p = T.readPlan(S);
    assert.deepEqual(p.clashes, []);
    const page = new Set(["/api/v1/chain", "/api/v1/chain/id/ops"]);
    const rec = (name, path) => { page.add(path); };
    H.holdingsReads(S, rec, () => {}, async () => null);
    RU.rulesReads(S, rec, () => {});
    for (const r of p.reads) assert.ok(!page.has(r.url), `${r.key} repeats ${r.url}`);
  }
});

test("a family's record may link the page it made: only once it went through, and only a page of this app", () => {
  const link = (t) => ({ label: "Escrow", href: `/escrow/${t.id}`, words: "Open this escrow" });
  const fam = { txRecords: { "0x0c01": { label: "Probe", did: () => ["probed"], ask: () => ["probe"], link } } };
  const t = (o = {}) => ({ id: "0xab12", kind: "0x0c01", from: ME, state: "final", block: { height: 9 }, result: { ok: true }, ...o });
  try {
    R.useFamilyRecords([fam]);
    assert.deepEqual(R.txRecord(t()).link, { label: "Escrow", href: "/escrow/0xab12", words: "Open this escrow" });
    // asked, tried or not yet in a block: nothing made, no link
    assert.equal(R.txRecord(t({ result: { ok: false }, state: "failed" })).link, null);
    assert.equal(R.txRecord(t({ state: "waiting_for_block", block: null, result: null })).link, null);
    // a base type has none
    assert.equal(R.txRecord(t({ kind: "0x0130" })).link, null);
    // never another site's address, a scheme, a query or words missing
    for (const bad of ["//elsewhere.example/x", "https://elsewhere.example/", "javascript:void(0)", "/escrow/1?x=2", "escrow/1", "/a b", ""]) assert.equal(R.pageLink({ label: "Escrow", href: bad, words: "Open" }), null, bad);
    assert.equal(R.pageLink({ label: "", href: "/escrow/1", words: "Open" }), null);
    assert.equal(R.pageLink({ label: "Escrow", href: "/escrow/1" }), null);
    assert.equal(R.pageLink(null), null);
  } finally { R.useFamilyRecords(F.FAMILIES); }
  // the record page draws it as a row of its details, a link within the app
  assert.ok(src("../assets/explorer.js").includes('rec.link ? [rec.link.label, h("a", { href: rec.link.href, "data-nav": "" }, rec.link.words)] : null,'));
});

// ---------------------------------------------------------------- records
test("records: a family's codes join the base's; a code defined twice is a failure, never a silent override", () => {
  // the line's families define no code twice
  assert.deepEqual(R.recordClashes(), []);
  assert.deepEqual(R.mergeRecords(F.FAMILIES).clashes, []);
  // a code the base has, or an earlier family, is kept out and listed
  const mine = { label: "Probe", did: (t, ctx) => [`probed ${ctx.unit}`], ask: () => ["probe"] };
  const m = R.mergeRecords([{ txRecords: { "0x0C01": mine, "0x0130": mine } }, { txRecords: { "0x0c01": mine } }]);
  assert.deepEqual(Object.keys(m.types), ["0x0c01"]);
  assert.deepEqual(m.clashes, ["0x0130", "0x0c01"]);
  // a record of a family's code uses its words, with the record's ctx
  const t = { kind: "0x0C01", from: ME, state: "final", block: { height: 9 }, result: { ok: true } };
  assert.equal(R.sentence(R.txRecord(t, { unit: "$fake6529" })), R.UNKNOWN, "unknown until a family adds it");
  try {
    R.useFamilyRecords([{ txRecords: { "0x0c01": mine, "0x0130": { label: "Override", did: () => ["overrode"], ask: () => ["override"] } } }]);
    assert.deepEqual(R.recordClashes(), ["0x0130"]);
    const rec = R.txRecord(t, { unit: "$fake6529" });
    assert.equal(rec.label, "Probe");
    assert.equal(R.sentence(rec), "0x7a3f…c91e probed $fake6529.");
    // the base keeps its own sentence for a code a family defined again
    assert.equal(R.txRecord({ ...t, kind: "0x0130" }).label, "Handle");
    // and a family's code has its own record (hasRecord), as a base one
    assert.equal(R.hasRecord("0x0C01"), true);
    assert.equal(R.hasRecord("0x0130"), true);
  } finally { R.useFamilyRecords(F.FAMILIES); }
  assert.deepEqual(R.recordClashes(), []);
  assert.equal(R.hasRecord("0x0c01"), false, "not once the family is gone");
});

// ---------------------------------------------------------------- waiting
test("Waiting for you collects each family's items in the list's order, only those with something waiting", () => {
  assert.equal(W.WAITING_PATH, "/transactions/waiting");
  const a = { txWaiting: () => [{ key: "claims", count: 2, words: "Payments to claim", route: "/transactions/waiting" }, { key: "none", count: 0, words: "Nothing", route: "/transactions/waiting" }] };
  const b = { txWaiting: (S) => (S.ready ? [{ key: "requests", count: 1, words: "Requests to sign", route: "/transactions/sign" }] : []) };
  const broken = { txWaiting: () => { throw new Error("broken"); } };
  assert.deepEqual(W.waitingItems({ ready: true }, [a, broken, { txEntries: () => null }, b]).map((x) => x.key), ["claims", "requests"]);
  assert.deepEqual(W.waitingItems({}, [a, b]).map((x) => x.key), ["claims"]);
  // of the families here, the waves family alone has an item: the one
  // result due, while the chain runs SETTLEMENT_REQUEST; with nothing
  // read, none
  for (const S of STATES()) {
    const want = L.opsOpen(S, "SETTLEMENT_REQUEST") ? [{ key: `settle.${D1}`, count: 1, words: "A wave's result is ready to settle.", route: `/waves/${D1}/settle` }] : [];
    assert.deepEqual(W.waitingItems(S), want);
    assert.deepEqual(W.waitingItems({ ...S, txReads: {} }), []);
  }
});
