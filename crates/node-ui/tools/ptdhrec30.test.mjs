// Proxy TDH's records (P65, the pTDH row): each of the four types in plain
// words from the fields the node read of it (GET /api/v1/chain/tx/{id}'s
// `op`, chain-api tx_ops.rs): who gave to whom, how much, for what and until
// when; how many proxies ended; the new end date; the rating given. Either
// side of a proxy can end it or bring its end nearer, so those records say
// nothing a side didn't do. Without the fields, each keeps its one plain
// sentence. The explorer's transaction page reads the handles the record
// names. Made-up accounts and handles only.
//
//   node --test crates/node-ui/tools/ptdhrec30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { actions } from "./fixtures.mjs";

installDom();
const R = await import("../assets/records.js");
const E = await import("../assets/explorer.js");
const L = await import("../assets/lib.js");

const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const STORY = FAKE.stories.awards, X = STORY.explorer, YOU = STORY.awards.account;
const clone = (x) => JSON.parse(JSON.stringify(x));
const short = (x) => L.short(x);

// ---------------------------------------------------------------- fixtures
const ID = "0x" + "ab".repeat(30) + "cd01";
const TO = "0x" + "b7e2".repeat(16), TO2 = "0x" + "c3d5".repeat(16), TO3 = "0x" + "d9f1".repeat(16);
const WALLET = "0x6daa00000000000000000000000000000000dad1";
const WAVE = "0x" + "0a1b".repeat(16), DEC = "0x" + "0d2e".repeat(16), CAT = "0x" + "7c7c".repeat(16), GRANT = "0x" + "8181".repeat(16);
const END = 20817; // Wed 30 Dec 2026
const NAMES = { [ID]: { handle: null, kind: "identity" }, [TO]: { handle: "sample_other", kind: "identity" }, [TO2]: { handle: "sample_third", kind: "identity" }, [TO3]: { handle: null, kind: "identity" } };
const ctx = (names = NAMES) => ({ unit: "$fake6529", mine: (a, own) => own === true || (own == null && a === YOU), name: (a) => names[a] || null });
const said = (t, names) => R.sentence(R.txRecord(t, ctx(names)), ctx(names));
const IDW = `Identity ${short(ID)}`;
// the made-up handles in their at-sign form, built here (no handle is written with its at sign)
const at = (x) => "@" + x;
const O = at("sample_other"), T3 = at("sample_third");

// A TxView of `kind`, final with its result recorded, and its op's fields.
function txv(kind, op, from = ID, o = {}) {
  const t = clone(X.tx.done);
  return { ...t, id: "0x" + kind.slice(2).padStart(64, "9"), kind, from, to: null, amount: null, asset: null, own: null, op, signers: [{ role: "signer", wallet: WALLET }],
    result: { ok: true, code: "0x0000", detail: 0, words: "It went through." }, ...o };
}
const scope = (o = {}) => ({ flags: 0, flag_names: [], categories: [], rep_waves: [], waves: [], decisions: [], ...o });
const grantee = (acct, i = 0) => ({ kind: acct.length === 42 ? "address" : "identity", grantee: acct, grant: "0x" + String(i + 1).padStart(64, "e") });
const grant = (o = {}) => ({ type: "ptdh_grant", scope: scope({ waves: [WAVE] }), end_day: END, grantees: [grantee(TO)], amounts: ["5000"], ...o });
const failed = (t) => ({ ...t, state: "failed", result: { ok: false, code: "0x2801", detail: 0 } });
const waiting = (t) => ({ ...t, state: "waiting_for_block", block: null, result: null, fee: null });
const HEX = /0x[0-9a-f]{6,}/i;

// ---------------------------------------------------------------- Give proxy TDH
test("Grant proxy TDH's record: who granted to whom, how much, for what and until when", () => {
  assert.equal(said(txv("0x0801", grant())), `${IDW} granted 5,000 proxy TDH to ${O} for votes in one wave's decisions, until Wed 30 Dec 2026.`);
  assert.equal(said(txv("0x0801", grant(), ID, { own: "out" })), `You granted 5,000 proxy TDH to ${O} for votes in one wave's decisions, until Wed 30 Dec 2026.`);
  // to this computer's wallet, and to a wallet as itself
  assert.equal(said(txv("0x0801", grant({ grantees: [grantee(YOU)], scope: scope({ flags: 2 }) }))), `${IDW} granted 5,000 proxy TDH to you for NIC, until Wed 30 Dec 2026.`);
  assert.equal(said(txv("0x0801", grant({ grantees: [grantee(WALLET)], scope: scope({ flags: 4 }) }))), `${IDW} granted 5,000 proxy TDH to ${short(WALLET)} for REP in any category, until Wed 30 Dec 2026.`);
  // an identity the node named without a handle, by its ID's ends
  assert.equal(said(txv("0x0801", grant({ grantees: [grantee(TO3)] }))), `${IDW} granted 5,000 proxy TDH to identity ${short(TO3)} for votes in one wave's decisions, until Wed 30 Dec 2026.`);
});

test("Grant proxy TDH to several: one amount each, one each, and many named by the first two", () => {
  const nic = scope({ flags: 2 });
  assert.equal(said(txv("0x0801", grant({ scope: nic, grantees: [grantee(TO), grantee(TO2, 1)], amounts: ["1000"] }))), `${IDW} granted 1,000 proxy TDH each to ${O} and ${T3} for NIC, until Wed 30 Dec 2026.`);
  assert.equal(said(txv("0x0801", grant({ scope: nic, grantees: [grantee(TO), grantee(TO2, 1), grantee(WALLET, 2)], amounts: ["1000", "2000", "30"] }))),
    `${IDW} granted 1,000 proxy TDH to ${O}, 2,000 proxy TDH to ${T3} and 30 proxy TDH to ${short(WALLET)} for NIC, until Wed 30 Dec 2026.`);
  const twenty = Array.from({ length: 20 }, (_, i) => grantee(i === 0 ? TO : i === 1 ? TO2 : "0x" + String(i).padStart(4, "0").repeat(16), i));
  assert.equal(said(txv("0x0801", grant({ scope: nic, grantees: twenty, amounts: ["100"] }))), `${IDW} granted 100 proxy TDH each to ${O}, ${T3} and 18 others for NIC, until Wed 30 Dec 2026.`);
  assert.equal(said(txv("0x0801", grant({ scope: nic, grantees: twenty.slice(0, 4), amounts: ["100", "200", "300", "400"] }))), `${IDW} granted 1,000 proxy TDH in all to ${O}, ${T3} and 2 others for NIC, until Wed 30 Dec 2026.`);
});

test("what a proxy covers, counted: never a wave's, decision's or category's ID", () => {
  const words = (sc) => said(txv("0x0801", grant({ scope: scope(sc) }))).replace(`${IDW} granted 5,000 proxy TDH to ${O} for `, "").replace(", until Wed 30 Dec 2026.", "");
  assert.equal(words({ flags: 1 }), "all votes and ratings");
  assert.equal(words({ flags: 8 }), "votes in every wave decision");
  assert.equal(words({ waves: [WAVE, "0x" + "0b2c".repeat(16)] }), "votes in the decisions of 2 waves");
  assert.equal(words({ decisions: [DEC] }), "votes in one decision");
  assert.equal(words({ decisions: [DEC, WAVE, CAT] }), "votes in 3 decisions");
  assert.equal(words({ categories: [CAT] }), "REP in one category");
  assert.equal(words({ flags: 4 | 2 }), "REP in any category, and NIC");
  assert.equal(words({ flags: 16 }), "wave REP in any wave");
  assert.equal(words({ rep_waves: [WAVE, DEC] }), "wave REP in 2 waves");
  assert.equal(words({ flags: 2, categories: [CAT], waves: [WAVE] }), "votes in one wave's decisions, REP in one category, and NIC");
  for (const sc of [{ waves: [WAVE] }, { decisions: [DEC] }, { categories: [CAT] }, { rep_waves: [WAVE] }]) assert.doesNotMatch(words(sc), HEX);
});

test("Grant proxy TDH tried or only asked says what was asked, never that it granted; a refusal says why by its code", async () => {
  assert.equal(said(failed(txv("0x0801", grant()))), `${IDW} tried to grant 5,000 proxy TDH to ${O} for votes in one wave's decisions, until Wed 30 Dec 2026.`);
  assert.equal(said(waiting(txv("0x0801", grant()))), `${IDW} asked to grant 5,000 proxy TDH to ${O} for votes in one wave's decisions, until Wed 30 Dec 2026.`);
  // a proxy with no end date, which the chain refuses from the pTDH row (rule R2)
  assert.equal(said(failed(txv("0x0801", grant({ end_day: 0 })))), `${IDW} tried to grant 5,000 proxy TDH to ${O} for votes in one wave's decisions, with no end date.`);
  // why, from the result's code (ptdh.js PTDH_REFUSED), as anyone reads it
  const rec = R.txRecord(failed(txv("0x0801", grant())), ctx());
  assert.equal(rec.refusal, "The chain refused it in its block. It asked for more TDH than the identity granting it has left for those votes. Its fee was charged and nothing changed.");
  const refusedAs = (kind, op, code) => R.txRecord({ ...failed(txv(kind, op)), result: { ok: false, code, detail: 0 } }, ctx()).refusal;
  assert.equal(refusedAs("0x0803", { type: "ptdh_end_set", grant: GRANT, end_day: END }, "0x2808"), "The chain refused it in its block. Only the proxy or the identity that granted the proxy TDH can change it, and only the identity that granted it can make it last longer. Its fee was charged and nothing changed.");
  assert.equal(refusedAs("0x0804", null, "0x2806"), "The chain refused it in its block. It asked for more than was left of the proxy TDH. Its fee was charged and nothing changed.");
  assert.equal(refusedAs("0x0801", grant(), "0x280C"), "The chain refused it in its block. Its end date was outside what the chain allows. Its fee was charged and nothing changed.");
  // a code that isn't the row's own: the plain line
  assert.equal(refusedAs("0x0802", { type: "ptdh_revoke", grants: [GRANT] }, "0x010d"), "The chain refused it in its block. Its fee was charged and nothing changed.");
  // another type's record never takes proxy TDH's words
  assert.equal(R.txRecord({ ...failed(txv("0x0701", null)), result: { ok: false, code: "0x2801", detail: 0 } }, ctx()).refusal, "The chain refused it in its block. Its fee was charged and nothing changed.");
  // every code of the row has its words, plain
  const P2 = await import("../assets/ptdh.js");
  assert.equal(Object.keys(P2.PTDH_REFUSED).length, 20);
  for (const [c, w] of Object.entries(P2.PTDH_REFUSED)) {
    assert.match(c, /^0x28[0-9a-f]{2}$/);
    assert.match(w, /^[A-Z].*\.$/, c);
    assert.doesNotMatch(w, /\b(you|your)\b|!/i, c);
  }
});

// ---------------------------------------------------------------- End a proxy
test("an ended proxy reads right for either side: the giver, the identity it was given to, a wallet it was given to", () => {
  const one = { type: "ptdh_revoke", grants: [GRANT] };
  const three = { type: "ptdh_revoke", grants: [GRANT, "0x" + "8282".repeat(16), "0x" + "8383".repeat(16)] };
  assert.equal(said(txv("0x0802", one)), `${IDW} ended proxy TDH.`);
  assert.equal(said(txv("0x0802", one, ID, { own: "out" })), "You ended proxy TDH.");
  assert.equal(said(txv("0x0802", three, TO)), `${O} ended proxy TDH granted 3 times.`);
  assert.equal(said(txv("0x0802", one, WALLET)), `${short(WALLET)} ended proxy TDH.`);
  assert.equal(said(failed(txv("0x0802", three))), `${IDW} tried to end proxy TDH granted 3 times.`);
  assert.equal(said(waiting(txv("0x0802", one))), `${IDW} asked to end proxy TDH.`);
  for (const t of [txv("0x0802", one), txv("0x0802", three, TO), txv("0x0802", one, WALLET)]) {
    assert.doesNotMatch(said(t), /took back|gave back|lent to|it lent|you lent/);
    assert.doesNotMatch(said(t), HEX);
  }
});

test("a new end date reads right for either side: the date, never who it favours", () => {
  const set = { type: "ptdh_end_set", grant: GRANT, end_day: END };
  assert.equal(said(txv("0x0803", set)), `${IDW} set proxy TDH to end on Wed 30 Dec 2026.`);
  assert.equal(said(txv("0x0803", set, WALLET, { own: "out" })), "You set proxy TDH to end on Wed 30 Dec 2026.");
  assert.equal(said(failed(txv("0x0803", set, TO))), `${O} tried to set proxy TDH to end on Wed 30 Dec 2026.`);
  // no end (refused from the pTDH row) and no fields: the plain words
  assert.equal(said(failed(txv("0x0803", { ...set, end_day: 0 }))), `${IDW} tried to change when proxy TDH ends.`);
  assert.equal(said(txv("0x0803", null)), `${IDW} changed when proxy TDH ends.`);
});

// ---------------------------------------------------------------- Rate with proxy TDH
const rate = (o = {}) => ({ type: "ptdh_rate", matter: "rep", target_kind: "identity", target: TO2, category: CAT, category_name: "Art", value: "7", prior_version: "2", grant: GRANT, ...o });
test("Rate with proxy TDH: the rating given, to whom, with proxy TDH the signer held", () => {
  assert.equal(said(txv("0x0804", rate(), TO)), `${O} rated ${T3} 7 REP for Art with proxy TDH it held.`);
  assert.equal(said(txv("0x0804", rate(), TO, { own: "out" })), `You rated ${T3} 7 REP for Art with proxy TDH you held.`);
  assert.equal(said(txv("0x0804", rate({ matter: "nic", category: null, category_name: null, value: "-20" }), WALLET)), `${short(WALLET)} rated ${T3} −20 NIC with proxy TDH it held.`);
  assert.equal(said(txv("0x0804", rate({ value: "1500000" }), TO)), `${O} rated ${T3} 1,500,000 REP for Art with proxy TDH it held.`);
  assert.equal(said(txv("0x0804", rate({ value: "0" }), TO)), `${O} took back the REP for Art given to ${T3} with proxy TDH it held.`);
  assert.equal(said(txv("0x0804", rate({ value: "0" }), TO, { own: "out" })), `You took back the REP for Art given to ${T3} with proxy TDH you held.`);
  assert.equal(said(txv("0x0804", rate({ target_kind: "wave", target: WAVE }), TO)), `${O} rated a wave 7 REP for Art with proxy TDH it held.`);
  assert.equal(said(txv("0x0804", rate({ target_kind: "wave", target: WAVE }), TO, { own: "out" })), "You rated a wave 7 REP for Art with proxy TDH you held.");
});

test("Rate with proxy TDH done, without its fields: the plain words, with proxy TDH the signer held", () => {
  assert.equal(said(txv("0x0804", null)), `${IDW} gave a rating with proxy TDH it held.`);
  assert.equal(said(txv("0x0804", null, ID, { own: "out" })), "You gave a rating with proxy TDH you held.");
});

// A record that isn't done says only what was asked, never what the
// signer holds: tried, refused before a block, waiting, expired, replaced,
// or in a block with no result recorded here. The proxy may have ended
// meanwhile, and a refusal can say the signer didn't hold that proxy TDH.
test("Rate with proxy TDH tried: what was asked, and its refusal, that the signer didn't hold that proxy TDH", () => {
  const t = { ...failed(txv("0x0804", rate(), TO)), result: { ok: false, code: "0x2803", detail: 0 } };
  assert.equal(said(t), `${O} tried to rate ${T3} 7 REP for Art with proxy TDH.`);
  assert.equal(R.txRecord(t, ctx()).refusal, "The chain refused it in its block. The one who signed didn't hold that proxy TDH. Its fee was charged and nothing changed.");
});

test("Rate with proxy TDH tried by this computer's account: what you asked", () => {
  assert.equal(said(failed(txv("0x0804", rate(), TO, { own: "out" }))), `You tried to rate ${T3} 7 REP for Art with proxy TDH.`);
  assert.equal(said({ ...failed(txv("0x0804", rate(), TO, { own: "out" })), result: { ok: false, code: "0x2803", detail: 0 } }), `You tried to rate ${T3} 7 REP for Art with proxy TDH.`);
});

test("Rate with proxy TDH tried, without its fields: the plain words, as asked", () => {
  assert.equal(said(failed(txv("0x0804", null))), `${IDW} tried to give a rating with proxy TDH.`);
  assert.equal(said(failed(txv("0x0804", null, ID, { own: "out" }))), "You tried to give a rating with proxy TDH.");
});

// A rating's record in a state `as` makes of it, in the it and you forms,
// with its fields and without: what was asked, and nothing more.
function asksOnly(as) {
  assert.equal(said(as(txv("0x0804", rate(), TO))), `${O} asked to rate ${T3} 7 REP for Art with proxy TDH.`);
  assert.equal(said(as(txv("0x0804", rate(), TO, { own: "out" }))), `You asked to rate ${T3} 7 REP for Art with proxy TDH.`);
  assert.equal(said(as(txv("0x0804", null))), `${IDW} asked to give a rating with proxy TDH.`);
  assert.equal(said(as(txv("0x0804", null, ID, { own: "out" }))), "You asked to give a rating with proxy TDH.");
}

test("Rate with proxy TDH refused before a block: what was asked", () => {
  asksOnly((t) => ({ ...waiting(t), state: "refused" }));
});

test("Rate with proxy TDH waiting for a block, or back to waiting off a block not kept: what was asked", () => {
  asksOnly(waiting);
  asksOnly((t) => ({ ...t, state: "waiting_for_block", result: null, fee: null }));
});

test("Rate with proxy TDH expired: what was asked", () => {
  asksOnly((t) => ({ ...waiting(t), state: "expired" }));
});

test("Rate with proxy TDH replaced: what was asked", () => {
  asksOnly((t) => ({ ...waiting(t), state: "replaced" }));
});

test("Rate with proxy TDH in a block, its result not recorded here: what was asked", () => {
  asksOnly((t) => ({ ...t, result: null }));
  asksOnly((t) => ({ ...t, state: "in_block", result: null }));
  assert.equal(R.txRecord({ ...txv("0x0804", rate(), TO), result: null }, ctx()).note, "This validator didn't record its result.");
});

// A list of kinds of transaction says what the signer holds, whatever
// state its record is in: a permission to rate with proxy TDH covers
// proxy TDH the signer holds.
test("a permission to rate with proxy TDH keeps what the signer holds, done or not", () => {
  const permit = txv("0x0301", { type: "capability_grant", grant: GRANT, grantee_kind: "key", grantee: CAT, ops: ["ptdh_rate"], expires_at: 0 });
  assert.equal(said(permit), `${IDW} gave an app or device permission to give a rating with proxy TDH it holds on its behalf.`);
  assert.equal(said({ ...permit, own: "out" }), "You gave an app or device permission to give a rating with proxy TDH you hold on your behalf.");
  assert.equal(said(waiting(permit)), `${IDW} asked to give an app or device permission to give a rating with proxy TDH it holds on its behalf.`);
  assert.equal(said(failed({ ...permit, own: "out" })), "You tried to give an app or device permission to give a rating with proxy TDH you hold on your behalf.");
});

// ---------------------------------------------------------------- without fields
test("without the node's fields, or with fields of another type, each keeps its one plain sentence", () => {
  const PLAIN = {
    "0x0801": `${IDW} granted proxy TDH for others to rate and vote with.`,
    "0x0802": `${IDW} ended proxy TDH.`,
    "0x0803": `${IDW} changed when proxy TDH ends.`,
    "0x0804": `${IDW} gave a rating with proxy TDH it held.`,
  };
  for (const [kind, words] of Object.entries(PLAIN)) {
    assert.equal(said(txv(kind, null)), words, `${kind}: no op`);
    assert.equal(said(txv(kind, clone(X.tx.done.op))), words, `${kind}: a transfer's op`);
  }
  // fields that don't add up: the plain sentence, never a half one
  assert.equal(said(txv("0x0801", grant({ amounts: ["1", "2"] }))), PLAIN["0x0801"]);
  assert.equal(said(txv("0x0801", grant({ grantees: [] }))), PLAIN["0x0801"]);
  assert.equal(said(txv("0x0801", grant({ amounts: ["0x10"] }))), PLAIN["0x0801"]);
  assert.equal(said(txv("0x0804", { type: "ptdh_rate", matter: "rep", target_kind: "identity", target: TO2, value: "seven" })), PLAIN["0x0804"]);
});

test("the words: no op code, no field name, no banned word, no exclamation", () => {
  const ts = [txv("0x0801", grant()), txv("0x0802", { type: "ptdh_revoke", grants: [GRANT, GRANT] }), txv("0x0803", { type: "ptdh_end_set", grant: GRANT, end_day: END }), txv("0x0804", { type: "ptdh_rate", matter: "nic", target_kind: "identity", target: TO, value: "3", grant: GRANT })];
  for (const t of ts) {
    const w = said(t);
    // "grant" is the record's verb (granted); the fields stay off it
    assert.doesNotMatch(w, /0x08|ptdh|\bgrants\b|grantee|grantor|grant_|end_day|scope|flags/i, w);
    for (const [g] of w.matchAll(/\bgrant\w*/gi)) assert.match(g, /^grant(ed|ing)?$/i, w);
    assert.doesNotMatch(w, /\b(seamless(ly)?|effortless(ly)?|robust|leverage|unlock|empower|elevate|journey|simply|just|easily)\b|!/i, w);
    assert.equal(R.txRecord(t, ctx()).label, t.kind === "0x0804" ? "Rating" : "Proxy TDH");
  }
});

// ---------------------------------------------------------------- the explorer
test("the explorer's transaction page: the record's names read from the node, the record as its headline", () => {
  const t = txv("0x0801", grant({ grantees: [grantee(TO), grantee(TO2, 1)], amounts: ["1000"], scope: scope({ flags: 2 }) }));
  assert.deepEqual(R.recordAccounts(t), [TO, TO2]);
  assert.deepEqual(R.recordAccounts(txv("0x0804", { type: "ptdh_rate", matter: "rep", target_kind: "identity", target: TO2, value: "1" })), [TO2]);
  assert.deepEqual(R.recordAccounts(txv("0x0802", { type: "ptdh_revoke", grants: [GRANT] })), []);
  assert.deepEqual(R.recordAccounts(txv("0x0801", null)), []);
  const S = { path: `/chain/tx/${t.id}`, search: "" };
  const asked = [];
  const answer = (url) => {
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/tx/${t.id}`) return [200, clone(t)];
    const m = /^\/api\/v1\/chain\/id\/identities\/(0x[0-9a-f]{64})$/.exec(p);
    if (m && NAMES[m[1]]) return [200, { data: { principalId: m[1], kind: "person", handle: NAMES[m[1]].handle } }];
    if (p === "/api/v1/chain") return [200, clone(STORY.chain)];
    return [404, {}];
  };
  const get = (name, url, ms, ok, bad) => { asked.push(url); const [code, body] = answer(url); if (code === 200) ok(body); else if (bad) bad({ status: code }); };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  for (const a of [ID, TO, TO2]) assert.ok(asked.includes(E.nameUrl(a)), `reads ${a}'s handle`);
  const v = E.explorerPage(S, actions());
  const h1 = textOf(all(v.main, "h1")[0]);
  assert.equal(h1, `${IDW} granted 1,000 proxy TDH each to ${O} and ${T3} for NIC, until Wed 30 Dec 2026.`);
  // each named identity links to its page
  const links = all(all(v.main, "h1")[0], "a").map((a) => a.getAttribute("href"));
  assert.ok(links.some((h) => h && h.endsWith(TO)) && links.some((h) => h && h.endsWith(TO2)), links.join(" "));
});
