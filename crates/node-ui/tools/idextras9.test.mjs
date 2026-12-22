// Rule version 9's identity extras (assets/idextras.js, P61 "Identity
// extras"): what the five screens sign, checked against P61's type
// hashes; the term every delegation set with the identity extras must keep
// (A2) and a manager's limits (A4); a released handle taken back (E7);
// and the words. Every identity, wallet and figure is made up.
//
//   node --test crates/node-ui/tools/idextras9.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

installDom();
const E = await import("../assets/idextras.js");
const C = await import("../assets/chain.js");
const R = await import("../assets/records.js");
const { opsOpen } = await import("../assets/lib.js");

const SRC = readFileSync(new URL("../assets/idextras.js", import.meta.url), "utf8");
const DAY = 86_400;
// Mon 30 Nov 2026, 14:00 UTC
const NOW_S = 20787 * DAY + 14 * 3600;
const NOW = NOW_S * 1000;
const P = "0x" + "a1c4".repeat(16);
const W1 = "0x7a3f00000000000000000000000000000000c91e";
const M1 = "0x5eed00000000000000000000000000000000a1b2";
const ALL = "0x" + "88".repeat(20);
const MEMES = "0x33fd426905f149f8376e227d0c9d3340aad17af1";

test("each change signs P61's own EIP-712 types: the five primary type hashes", () => {
  const utf8 = (s) => [...new TextEncoder().encode(s)];
  const header = `TxHeader(${C.TX_HEADER.map(([n, t]) => `${t} ${n}`).join(",")})`;
  const want = {
    HANDLE_RELEASE: "0xcb737236a2b770ee1807210344197495b420e66a3075e7a4ea6f45a7eca3c9df",
    IDENTITY_EXIT: "0x72c1b6016ecc3e6b80b346774cc6c5f2227b83392c687988a4713aa07834f044",
    DELEGATION_MANAGER_SET: "0x9cee20f214a61e6ccfc45186a5ff3703163ec9d7163b322d6520d7d4921ae1ed",
    DELEGATION_MANAGER_REVOKE: "0x67fe5ad9bad6d1352e87a01b1e2e555723b3da08931a2654781b754b1bd23184",
    DELEGATION_RENOUNCE: "0xd170c63235545f5216c3d65aa45f5a1ac151645e48cc8b1b4f5713f0c327a57c",
  };
  assert.deepEqual(Object.keys(E.EXTRAS_OPS).sort(), Object.keys(want).sort());
  for (const [op, hash] of Object.entries(want)) {
    const s = E.EXTRAS_OPS[op];
    const type = `${s.primary}(TxHeader header,${s.primary}Body body)${s.primary}Body(${s.body.map(([n, t]) => `${t} ${n}`).join(",")})${header}`;
    assert.equal("0x" + C.keccak256(utf8(type)), hash, op);
  }
});

test("the term (A2): an end date from tomorrow to within 366 days, an hour kept back; never none", () => {
  const r = E.termRange(NOW);
  assert.equal(r.least, 20788 * DAY);
  // 366 days on is Wed 1 Dec 2027 at 14:00; its 00:00 is the last whole day
  assert.equal(r.most, (20787 + 366) * DAY);
  assert.deepEqual(E.termOf({ days: 30 }, NOW), { expiry: (20787 + 30) * DAY });
  assert.deepEqual(E.termOf({ days: 365 }, NOW), { expiry: (20787 + 365) * DAY });
  assert.deepEqual(E.termOf({ date: "2027-12-01" }, NOW), { expiry: (20787 + 366) * DAY });
  assert.equal(E.termOf({ date: "2027-12-02" }, NOW).problem, "Pick Wed 1 Dec 2027 or earlier. A delegation lasts at most a year.");
  assert.equal(E.termOf({ date: "2026-11-30" }, NOW).problem, "Pick Tue 1 Dec 2026 or later.");
  assert.equal(E.termOf({ date: "" }, NOW), null);
  assert.equal(E.termOf(null, NOW), null);
  // a minute before midnight 366 days on is still past the hour kept back
  const late = (20787 * DAY + 23 * 3600 + 59 * 60) * 1000;
  assert.equal(E.termRange(late).most, (20787 + 366) * DAY);
  const early = (20787 * DAY + 30 * 60) * 1000;
  assert.equal(E.termRange(early).most, (20787 + 365) * DAY);
  // a manager's appointment caps what it writes
  const cap = (20787 + 40) * DAY + 3600;
  assert.deepEqual(E.termRange(NOW, cap), { least: 20788 * DAY, most: (20787 + 40) * DAY });
  assert.equal(E.termOf({ days: 90 }, NOW, cap).problem, "Pick Sat 9 Jan 2027 or earlier, before the manager's own end.");
  assert.equal(E.termOf({ days: 30 }, NOW, 20787 * DAY + 3600).problem, "Your appointment ends too soon to pick a date.");
  // the chain's own test of a record's end
  assert.equal(E.inTerm(String(NOW_S + 1), NOW), true);
  assert.equal(E.inTerm(String(NOW_S + E.MAX_TERM_S), NOW), true);
  assert.equal(E.inTerm(String(NOW_S + E.MAX_TERM_S + 1), NOW), false);
  assert.equal(E.inTerm("0", NOW), false);
  assert.equal(E.inTerm(String(NOW_S), NOW), false);
  assert.equal(E.MAX_TERM_S, 366 * DAY);
});

const rec = (o) => ({ scope: "identity", holder: P, collection: ALL, delegate: M1, useCase: 998, allTokens: true, tokenId: "0x" + "0".repeat(64), expiry: String(NOW_S + 30 * DAY), expired: false, source: "set", setHeight: 100, setBy: W1, ...o });

test("managers (A4): a 998 record for all tokens with an end within the term; what a manager writes and removes", () => {
  assert.equal(E.appointmentCounts(rec({}), NOW), true);
  // imported with no end, or past the term: appoints nobody until set again
  assert.equal(E.appointmentCounts(rec({ expiry: "64060588800", source: "imported" }), NOW), false);
  assert.equal(E.appointmentCounts(rec({ expiry: "0" }), NOW), false);
  assert.equal(E.appointmentCounts(rec({ allTokens: false }), NOW), false, "one token makes no manager");
  assert.equal(E.appointmentCounts(rec({ useCase: 2 }), NOW), false);
  const rows = [rec({ delegate: W1, expiry: "0", setHeight: 300 }), rec({ setHeight: 200 }), rec({ useCase: 2 })];
  assert.deepEqual(E.managersOf(rows, NOW).map((r) => [r.delegate, r.counts]), [[M1, true], [W1, false]]);
  // the holders one wallet manages, once each
  assert.equal(E.managedBy([rec({}), rec({}), rec({ collection: MEMES })], NOW).length, 2);
  // the chain's manager test: the collection's appointment, else the one for every collection
  const aps = [rec({ collection: MEMES, expiry: String(NOW_S + 5 * DAY) }), rec({})];
  assert.equal(E.appointmentFor(aps, M1, MEMES, ALL).collection, MEMES);
  assert.equal(E.appointmentFor(aps, M1, "0x" + "4d".repeat(20), ALL).collection, ALL);
  assert.equal(E.appointmentFor(aps, W1, MEMES, ALL), null);
  for (const [u, set, remove] of [[1, false, true], [2, true, true], [16, true, true], [17, false, true], [996, false, true], [997, false, false], [998, false, false]]) {
    assert.equal(E.managerWrites(u), set, `writes ${u}`);
    assert.equal(E.managerRemoves(u), remove, `removes ${u}`);
  }
  const all = (x) => x.collection;
  assert.deepEqual(E.removable([rec({ useCase: 2, collection: MEMES }), rec({ useCase: 997 }), rec({ useCase: 1, collection: ALL })], rec({ collection: MEMES }), ALL).map(all), [MEMES]);
});

test("a record's key as the delegation bodies name it: an identity's ID, or a wallet's address word", () => {
  assert.deepEqual(E.recordKey(rec({ useCase: 4, allTokens: false, tokenId: "0x" + "0".repeat(62) + "2a" })), { scope: 1, holder: P, collection: ALL, delegate: M1, useCase: 4, allTokens: 0, tokenId: "0x" + "0".repeat(62) + "2a" });
  assert.deepEqual(E.recordKey(rec({ scope: "wallet", holder: W1 })), { scope: 2, holder: C.addressWord(W1), collection: ALL, delegate: M1, useCase: 998, allTokens: 1, tokenId: "0x" + "0".repeat(64) });
  assert.deepEqual(E.managerSetBody({ scope: "identity", holder: P }, { collection: MEMES, delegate: W1, useCase: 2, token: null, tokenWord: "0x" + "0".repeat(64), expiry: NOW_S + DAY }), { scope: 1, holder: P, collection: MEMES, delegate: W1, useCase: 2, allTokens: 1, tokenId: "0x" + "0".repeat(64), expiry: String(NOW_S + DAY) });
  assert.equal(E.holderWords(rec({}), () => "sample_holder"), "sample_holder");
  assert.equal(E.holderWords(rec({}), () => null), "identity 0xa1c4…a1c4");
  assert.equal(E.holderWords(rec({ scope: "wallet", holder: W1 })), "wallet 0x7a3f…c91e");
});

test("a handle to take back (E7, E14, E15): the one the node names while it lasts, and what giving up a name then means", () => {
  const until = NOW + 29 * DAY * 1000;
  const id = (o) => ({ principalId: P, handle: null, takeBack: { handle: "sample_name", reservedUntil: until }, ...o });
  assert.deepEqual(E.takeBackOf(id({}), NOW), { handle: "sample_name", until });
  // after a rename too: the old name, while the identity has a new one
  assert.deepEqual(E.takeBackOf(id({ handle: "new_name" }), NOW), { handle: "sample_name", until });
  // none: no right, one past its end, or the name it has now
  assert.equal(E.takeBackOf(id({ takeBack: undefined }), NOW), null);
  assert.equal(E.takeBackOf(id({ takeBack: { handle: "sample_name", reservedUntil: NOW } }), NOW), null);
  assert.equal(E.takeBackOf(id({ handle: "sample_name" }), NOW), null);
  assert.equal(E.takeBackOf(null, NOW), null);
  assert.equal(E.HANDLE_COOLDOWN_MS, 30 * DAY * 1000);
  assert.equal(E.cooldownMs({ idv: { ops: { handleCooldownMs: 1000 } } }), 1000);
  assert.equal(E.cooldownMs({ idv: { ops: {} } }), 30 * DAY * 1000);
  // giving up a name: the identity's to take back, unless it can still take back another (E14)
  const when = (s) => `at ${s}`;
  assert.equal(E.giveUpWords("now_name", { principalId: P, handle: "now_name" }, NOW, 30 * DAY * 1000, when), `Only your identity can take now_name back, until at ${NOW / 1000 + 30 * DAY}. After that anyone can claim it.`);
  assert.equal(E.giveUpWords("now_name", id({ handle: "now_name" }), NOW, 30 * DAY * 1000, when), "You can still take back sample_name, so now_name can't be taken back: anyone can claim it after 30 days.");
});

test("Transactions: the identity extras' screens in the Identity group, while the chain runs them", () => {
  const all = () => true;
  const S = (...names) => ({ idv: { ops: { ops: names.map((name) => ({ name })) } } });
  const EXTRAS = ["HANDLE_RELEASE", "DELEGATION_SET", "DELEGATION_MANAGER_SET", "DELEGATION_MANAGER_REVOKE", "DELEGATION_RENOUNCE"];
  // the five, in Identity's group (txfamilies.js txEntries), each naming the
  // operation it sends; the page lists each while GET ops lists it
  const g = E.txEntries(S(...EXTRAS), { identity: P, has: all });
  assert.equal(g.key, "identity");
  assert.deepEqual(g.entries.map((e) => [e.name, e.op]), [["Release the handle", "HANDLE_RELEASE"], ["Appoint a delegation manager", "DELEGATION_SET"], ["Set a delegation as a manager", "DELEGATION_MANAGER_SET"], ["Remove a delegation as a manager", "DELEGATION_MANAGER_REVOKE"], ["Refuse a delegation", "DELEGATION_RENOUNCE"]]);
  // a manager is a delegation for use case 998, which the chain takes only
  // with the extras: listed only then, though DELEGATION_SET runs before
  assert.ok(!E.txEntries(S("DELEGATION_SET"), { identity: P, has: all }).entries.some((e) => e.name === "Appoint a delegation manager"));
  // no identity: none; a screen this release lacks: not that one
  assert.equal(E.txEntries(S(...EXTRAS), { identity: null, has: all }), null);
  assert.deepEqual(E.txEntries(S(...EXTRAS), { identity: P, has: (p) => p !== E.REFUSE_PATH }).entries.length, 4);
  // each opens empty, on Identity's own flow
  const start = () => {};
  assert.ok(E.txEntries(S(...EXTRAS), { identity: P, has: all, startIdentity: start }).entries.every((e) => e.start === start));
  // the chain runs the extras while GET ops lists HANDLE_RELEASE (lib.js opsOpen)
  assert.equal(E.EXTRAS_OP, "HANDLE_RELEASE");
  assert.equal(opsOpen(S("HANDLE_RELEASE"), E.EXTRAS_OP), true);
  assert.equal(opsOpen(S("PTDH_GRANT"), E.EXTRAS_OP), false);
  assert.deepEqual(E.EXTRAS_PATHS, ["/identity/handle/release", "/identity/handle/back", "/identity/wallets/exit", "/identity/managers/add", "/identity/managed/add", "/identity/managed/remove", "/identity/delegations/refuse"]);
});

test("the records name what the node decoded: the handle, the identity left, the holder of a delegation", () => {
  const ID = "0x" + "a1c4".repeat(16);
  const ctx = { unit: "$fake6529", mine: (a, own) => own === true, name: (a) => (a === ID ? { handle: "sample_holder", kind: "identity" } : null) };
  const said = (kind, op, o = {}) => R.sentence(R.txRecord({ kind, from: o.from || W1, op: op ? { type: "x", ...op } : undefined, state: "final", block: { height: 9 }, result: { ok: true }, own: o.own || null }, ctx), ctx);
  assert.equal(said("0x0130", { handle: "sample_name" }, { from: ID }), "@sample_holder released its handle, sample_name.");
  assert.equal(said("0x0112", { identity: ID }), "0x7a3f…c91e left identity @sample_holder.");
  const rec = { scope: "identity", holder: ID, collection: MEMES, all_collections: false, delegate: M1, use_case: 2, all_tokens: true, token_id: null };
  assert.equal(said("0x0122", rec), "0x7a3f…c91e set a delegation for identity @sample_holder as its delegation manager.");
  assert.equal(said("0x0123", { ...rec, scope: "wallet", holder: W1.replace("7a3f", "6b2e") }), "0x7a3f…c91e removed a delegation of 0x6b2e…c91e as its delegation manager.");
  assert.equal(said("0x0124", rec, { own: "out" }), "You refused a delegation from identity @sample_holder that named you.");
  // without the fields: what kind of change it was
  assert.equal(said("0x0130", null, { from: ID }), "@sample_holder released its handle.");
  assert.equal(said("0x0124", null), "0x7a3f…c91e refused a delegation that named it.");
});

test("each change's page, the refusals, and plain words", () => {
  const X = { collectionName: (c) => (c === ALL ? "Any collection" : "The Memes"), useCaseName: (u) => ({ 2: "Minting / Allowlist" })[u] || `Use ${u}` };
  assert.deepEqual(E.extrasDescribe({ op: "HANDLE_RELEASE", body: { expectedCurrent: "sample_name" } }, X), { op: "HANDLE_RELEASE", what: "sample_name" });
  assert.deepEqual(E.extrasDescribe({ op: "IDENTITY_EXIT", signer: W1, body: { from: P } }, X), { op: "IDENTITY_EXIT", what: W1, payer: "wallet" });
  assert.deepEqual(E.extrasDescribe({ op: "DELEGATION_SET", body: { delegate: M1, collection: ALL, useCase: 998, expiry: String((20787 + 30) * DAY) } }, X), { op: "MANAGER_SET", what: "0x5eed…a1b2, Any collection, until Wed 30 Dec 2026" });
  assert.equal(E.extrasDescribe({ op: "DELEGATION_SET", body: { useCase: 2 } }, X), null);
  assert.deepEqual(E.extrasDescribe({ op: "DELEGATION_RENOUNCE", body: { delegate: W1, useCase: 2 } }, X), { op: "DELEGATION_RENOUNCE", what: "Minting / Allowlist to 0x7a3f…c91e" });
  for (const k of Object.keys(E.EXTRAS_DONE)) assert.ok(E.EXTRAS_LABEL[k], k);
  assert.deepEqual(Object.keys(E.EXTRAS_WORDS).sort(), ["NOT_MANAGER", "POLICY_ON_MEMBER", "PRIMARY_NOT_BOUND"]);
  assert.equal(E.EXTRAS_WORDS.NOT_MANAGER, "That wallet isn't their manager, or signing rules protect them, so a manager can't act for them.");
  // the handle's cooldown in words, from the chain's figure
  assert.deepEqual([30 * 86_400_000, 86_400_000, 2 * 86_400_000, 3_600_000, 5 * 3_600_000, 60_000].map(E.coolWords), ["30 days", "1 day", "2 days", "1 hour", "5 hours", "1 hour"]);
  assert.deepEqual(E.holderStop({ scope: "wallet" }, "identity"), ["bad", "This wallet's identity has signing rules, so a manager can't act for it."]);
  // a holder's signing rules, as a read says them; an imported appointment never counts
  assert.deepEqual([undefined, "?", null, {}, { policy: null, pending: null }, { policy: {} }, { policy: null, pending: {} }].map(E.rulesState), ["reading", "failed", "none", "none", "none", "ruled", "ruled"]);
  assert.equal(E.holderAddress({ holder: "0x" + "0".repeat(24) + "5eed00000000000000000000000000000000a1b2" }), "0x5eed00000000000000000000000000000000a1b2");
  assert.equal(E.holderStop({ scope: "identity" }, "none"), null);
  assert.deepEqual(E.holderStop({ scope: "wallet" }, "ruled"), ["bad", "This wallet's signing rules stop managers from acting for it."]);
  const term = { useCase: 998, allTokens: true, expiry: String(20787 * DAY + 30 * DAY), expired: false };
  assert.equal(E.appointmentCounts({ ...term, source: "set" }, 20787 * DAY * 1000), true);
  assert.equal(E.appointmentCounts({ ...term, source: "imported" }, 20787 * DAY * 1000), false);
  const strings = [...SRC.matchAll(/"([^"\n]*)"|`([^`\n]*)`/g)].map((m) => m[1] || m[2]).filter((s) => s && /^[A-Z][a-z]+ [a-z]/.test(s));
  assert.ok(strings.length > 40, `${strings.length} sentences`);
  for (const s of strings) {
    assert.doesNotMatch(s, /!(?!=)/, s);
    assert.doesNotMatch(s, /\b(seamless|robust|leverage|unlock|empower|journey|simply|just)\b/i, s);
  }
});
