// Proxy TDH (assets/ptdh.js, P65 proxy TDH, the pTDH row): what the four
// screens sign, checked against the chain's own EIP-712 types; the scopes,
// end dates and amounts each screen builds, against the chain's rules
// (P65 2, 4 and 10, rule R2); and the words each says before Sign.
// Every identity, wallet, wave and figure is made up.
//
//   node --test crates/node-ui/tools/ptdh30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

installDom();
const T = await import("../assets/ptdh.js");
const C = await import("../assets/chain.js");
const { opsOpen } = await import("../assets/lib.js");

const SRC = readFileSync(new URL("../assets/ptdh.js", import.meta.url), "utf8");
const N = 20787; // Mon 30 Nov 2026
const id = (b) => "0x" + b.repeat(32);
const P_ME = id("a1"), P_OTHER = id("b7"), P_THIRD = id("c3");
const WAVE_A = id("0a"), WAVE_B = id("0b"), DEC_1 = id("d1"), DEC_2 = id("d2");
const WALLET = "0x5eed00000000000000000000000000000000a1b2";

// ---------------------------------------------------------------- what the wallet signs
test("each change signs the chain's own EIP-712 types (P65 10, chain-tx ptdh.rs's type hashes)", () => {
  const utf8 = (s) => [...new TextEncoder().encode(s)];
  // a type's encodeType: the body, then the struct types it names, sorted
  const encode = (op) => {
    const spec = T.PTDH_OPS[op];
    const types = { [`${spec.primary}Body`]: spec.body, ...(spec.types || {}) };
    const one = (name) => `${name}(${types[name].map(([n, t]) => `${t} ${n}`).join(",")})`;
    const deps = Object.keys(spec.types || {}).sort();
    return one(`${spec.primary}Body`) + deps.map(one).join("");
  };
  const want = {
    PTDH_GRANT: ["PtdhGrantBody(GrantScope scope,uint32 endDay,PtdhGrantee[] grantees,uint64[] amounts)GrantScope(uint8 flags,bytes32[] categories,bytes32[] repWaves,bytes32[] waves,bytes32[] decisions)PtdhGrantee(uint8 kind,bytes32 id)", "0xea89168682e9fe491ff7a89b4a3a1fbc95dda51c6ecd553c0a40d5cdf6190981"],
    PTDH_REVOKE: ["PtdhRevokeBody(bytes32[] grantIds)", "0xbb475cb77fe95517a8bf194463001976313821e3511ea986c1348088c3ae9912"],
    PTDH_END_SET: ["PtdhEndSetBody(bytes32 grantId,uint32 endDay)", "0x4e6493c8c1738dea631c0ffaa67377c16f06dfdf222ab82a7d01bbcf242497cd"],
    PTDH_RATE: ["PtdhRateBody(uint8 matter,uint8 targetKind,bytes32 target,bytes32 category,string categoryName,int64 value,uint64 priorVersion,bytes32 grantId)", "0xac756ebaa9fe8fb18b9930fbad338e1cf37137a8da6202e03a6d97100a366027"],
  };
  assert.deepEqual(Object.keys(T.PTDH_OPS).sort(), Object.keys(want).sort());
  for (const [op, [type, hash]] of Object.entries(want)) {
    assert.equal(encode(op), type, op);
    assert.equal("0x" + C.keccak256(utf8(type)), hash, op);
  }
});

test("a proxy's typed data hashes through chain.js's EIP-712: nested structs and lists", () => {
  const spec = T.PTDH_OPS.PTDH_GRANT;
  const types = {
    EIP712Domain: [{ name: "name", type: "string" }],
    [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })),
    ...Object.fromEntries(Object.entries(spec.types).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])),
  };
  const body = { scope: T.scopeBody({ kind: "wave", id: WAVE_A }), endDay: N + 30, grantees: [{ kind: 1, id: P_OTHER }, { kind: 2, id: C.addressWord(WALLET) }], amounts: ["5000"] };
  const digest = C.eip712Digest({ domain: { name: "6529 Network" }, primaryType: `${spec.primary}Body`, types, message: body });
  assert.match(digest, /^0x[0-9a-f]{64}$/);
  // a grantee changed changes the digest; a list left out has none
  assert.notEqual(C.eip712Digest({ domain: { name: "6529 Network" }, primaryType: `${spec.primary}Body`, types, message: { ...body, grantees: [{ kind: 1, id: P_THIRD }] } }), digest);
  assert.equal(C.eip712Digest({ domain: { name: "6529 Network" }, primaryType: `${spec.primary}Body`, types, message: { ...body, scope: { flags: 0 } } }), null);
});

// ---------------------------------------------------------------- scopes
test("each choice builds the scope the chain takes: one flag or one list, lists ascending (P65 2)", () => {
  const empty = { flags: 0, categories: [], repWaves: [], waves: [], decisions: [] };
  assert.deepEqual(T.scopeBody({ kind: "wave", id: WAVE_B.toUpperCase().replace("0X", "0x") }), { ...empty, waves: [WAVE_B] });
  assert.deepEqual(T.scopeBody({ kind: "decision", id: DEC_1 }), { ...empty, decisions: [DEC_1] });
  assert.deepEqual(T.scopeBody({ kind: "rep" }), { ...empty, flags: T.FLAG.REP });
  assert.deepEqual(T.scopeBody({ kind: "rep", categories: [id("f2"), id("e1"), id("f2")] }), { ...empty, categories: [id("e1"), id("f2")] });
  assert.deepEqual(T.scopeBody({ kind: "nic" }), { ...empty, flags: T.FLAG.NIC });
  assert.deepEqual(T.scopeBody({ kind: "votes" }), { ...empty, flags: T.FLAG.DECISIONS });
  assert.deepEqual(T.scopeBody({ kind: "waverep" }), { ...empty, flags: T.FLAG.WAVE_REP });
  assert.deepEqual(T.scopeBody({ kind: "waverep", id: WAVE_A }), { ...empty, repWaves: [WAVE_A] });
  // everything is UNLIMITED alone
  assert.deepEqual(T.scopeBody({ kind: "everything" }), { ...empty, flags: 1 });
  assert.equal(T.scopeBody({ kind: "anything" }), null);
  assert.equal(T.scopeBody(null), null);
});

test("a scope's families, and its words, the same for one being chosen and one the chain holds", () => {
  const fam = (c) => T.familiesOf(T.scopeBody(c));
  assert.deepEqual(fam({ kind: "wave", id: WAVE_A }), { rep: false, nic: false, waveRep: false, decisions: true });
  assert.deepEqual(fam({ kind: "rep", categories: [id("e1")] }), { rep: true, nic: false, waveRep: false, decisions: false });
  assert.deepEqual(fam({ kind: "everything" }), { rep: true, nic: true, waveRep: true, decisions: true });
  const names = { [WAVE_A]: { number: 12 }, [DEC_1]: { number: 40 } };
  const words = (c, cats = {}) => T.scopeWords(T.scopeView(T.scopeBody(c), cats), names);
  assert.equal(words({ kind: "wave", id: WAVE_A }), "votes in wave 12's decisions");
  assert.equal(words({ kind: "decision", id: DEC_1 }), "votes in decision 40");
  assert.equal(words({ kind: "decision", id: DEC_2 }), "votes in decision 0xd2d2…d2d2");
  assert.equal(words({ kind: "rep" }), "REP in any category");
  assert.equal(words({ kind: "rep", categories: [id("e1")] }, { [id("e1")]: "Art" }), "REP in Art");
  assert.equal(words({ kind: "nic" }), "NIC");
  assert.equal(words({ kind: "votes" }), "votes in every wave decision");
  assert.equal(words({ kind: "waverep", id: WAVE_A }), "wave REP in wave 12");
  assert.equal(words({ kind: "everything" }), "all votes and ratings");
  // as the node's route gives a scope (api_mode/ptdh.rs scope_json)
  const held = { unlimited: false, nic: true, repAnyCategory: false, repCategories: [{ id: id("e1"), name: "Art" }, { id: id("e2"), name: "Music" }], waveRepAnyWave: false, waveRepWaves: [], allDecisions: false, waves: [WAVE_A, WAVE_B], decisions: [], families: { rep: true, nic: true, waveRep: false, decisions: true } };
  assert.equal(T.scopeWords(held, names), "votes in the decisions of waves 12 and 0x0b0b…0b0b, REP in Art and Music, and NIC");
  // two or more groups join with ", and"; a group of two or more says its kind once, a group of one as before
  const named = { ...names, [WAVE_B]: { number: 14 } };
  const only = (o) => T.scopeWords({ ...held, nic: false, repCategories: [], waves: [], ...o }, named);
  assert.equal(T.scopeWords(held, named), "votes in the decisions of waves 12 and 14, REP in Art and Music, and NIC");
  assert.equal(T.scopeWords({ ...held, repCategories: [] }, named), "votes in the decisions of waves 12 and 14, and NIC");
  assert.equal(T.scopeWords({ ...held, repCategories: [], waves: [WAVE_A] }, named), "votes in wave 12's decisions, and NIC");
  assert.equal(only({ repCategories: held.repCategories }), "REP in Art and Music");
  assert.equal(only({ waves: [id("0c"), id("0d")] }), "votes in the decisions of waves 0x0c0c…0c0c and 0x0d0d…0d0d");
  assert.equal(only({ decisions: [DEC_1, DEC_2] }), "votes in decisions 40 and 0xd2d2…d2d2");
  assert.equal(only({ waveRepWaves: [WAVE_A, WAVE_B] }), "wave REP in waves 12 and 14");
  // categories with no name here are counted after the named ones
  assert.equal(words({ kind: "rep", categories: [id("e1"), id("e3")] }, { [id("e1")]: "Art" }), "REP in Art and one more category");
  assert.equal(words({ kind: "rep", categories: [id("e3"), id("e4")] }), "REP in 2 categories");
  // a group of three beside another: no comma before a group's own "and", one before the "and" between groups
  assert.equal(only({ waves: [WAVE_A, WAVE_B, id("0c")], repCategories: [...held.repCategories, { id: id("e3"), name: null }, { id: id("e4"), name: null }] }), "votes in the decisions of waves 12, 14 and 0x0c0c…0c0c, and REP in Art, Music and 2 more categories");
  assert.equal(T.verbsOf(held.families), "vote and give REP and NIC");
  assert.equal(T.flagsMeaning({ flags: 0 }), "only what the lists below name");
  assert.equal(T.flagsMeaning({ flags: T.FLAG.NIC | T.FLAG.REP }), "REP in any category, and NIC");
  assert.equal(T.flagsMeaning({ flags: T.FLAG.DECISIONS | T.FLAG.REP | T.FLAG.NIC | T.FLAG.WAVE_REP }), "votes in every wave decision, REP in any category, NIC, and wave REP in any wave");
  assert.equal(T.flagsMeaning({ flags: 1 }), "everything");
});

// ---------------------------------------------------------------- end dates
test("an end date is required and at most a year ahead (rule R2), with a day's margin at the near end", () => {
  // the chain: a new proxy from N + 2, a new end from N + 1, both to N + 366;
  // the page asks one day more at the near end, never more at the far end
  assert.deepEqual(T.endRange(N, true), { least: N + 3, most: N + 366 });
  assert.deepEqual(T.endRange(N, false), { least: N + 2, most: N + 366 });
  // a proxy that ends on N + 30: its holder only shortens it
  assert.deepEqual(T.endRange(N, false, N + 30), { least: N + 2, most: N + 29 });
  const r = T.endRange(N, true);
  assert.deepEqual(T.endOf({ days: 30 }, N, r), { day: N + 30 });
  assert.deepEqual(T.endOf({ date: "2026-12-30" }, N, r), { day: N + 30 });
  assert.deepEqual(T.endOf({ date: "2027-12-01" }, N, r), { day: N + 366 });
  assert.equal(T.endOf({ date: "2027-12-02" }, N, r).problem, "Pick Wed 1 Dec 2027 or earlier.");
  assert.equal(T.endOf({ date: "2026-12-02" }, N, r).problem, "Pick Thu 3 Dec 2026 or later.");
  assert.equal(T.endOf({ date: "" }, N, r), null);
  assert.equal(T.endOf({ date: "30/12/2026" }, N, r).problem, "Pick a date.");
  assert.match(T.endOf({ days: 30 }, null, null).problem, /didn't say the chain's TDH day/);
  // a quick choice past what's allowed (a short proxy's own end, for the other side)
  assert.equal(T.endOf({ days: 30 }, N, T.endRange(N, false, N + 10)).problem, "At most Wed 9 Dec 2026.");
  assert.equal(T.DEFAULT_DAYS, 30);
  assert.equal(T.MAX_END_DAYS, 366);
  assert.equal(T.dateOfDay(N + 30), "2026-12-30");
  assert.equal(T.dayOfDate("2026-12-30"), N + 30);
});

// ---------------------------------------------------------------- amounts
test("an amount is a whole number of TDH, at least 1 and at most a uint64", () => {
  assert.deepEqual(T.parseTdh("5,000"), { value: 5000n });
  assert.deepEqual(T.parseTdh(" 5000 "), { value: 5000n });
  assert.equal(T.parseTdh("").problem, "Enter an amount.");
  assert.equal(T.parseTdh("0").problem, "At least 1 TDH.");
  assert.equal(T.parseTdh("1.5").problem, "A whole number of TDH, such as 5,000.");
  assert.equal(T.parseTdh("-3").problem, "A whole number of TDH, such as 5,000.");
  assert.equal(T.parseTdh("50,00").problem, "A whole number of TDH, such as 5,000.");
  assert.equal(T.parseTdh((1n << 64n).toString()).problem, "That's more than any identity's TDH.");
  assert.deepEqual(T.parseTdh(((1n << 64n) - 1n).toString()), { value: (1n << 64n) - 1n });
  assert.equal(T.tdhText(350000n), "350,000");
  assert.equal(T.tdhText("1234567"), "1,234,567");
});

// ---------------------------------------------------------------- caps (P65 4)
const loan = (o) => ({ grantId: id("99"), grantor: P_ME, grantee: { kind: "identity", principalId: P_OTHER, wallet: null }, status: "active", amount: "0", held: "0", used: { rep: "0", nic: "0", waveRep: "0" }, endDay: N + 30, settleDay: N, votesEnded: false, scope: { unlimited: false, nic: false, repAnyCategory: false, repCategories: [], waveRepAnyWave: false, waveRepWaves: [], allDecisions: false, waves: [], decisions: [], families: { rep: false, nic: false, waveRep: false, decisions: true } }, ...o });
const scope = (o) => ({ ...loan({}).scope, ...o });
const holder = (gave = {}) => ({ gave: { grants: 0, unlimited: "0", unlimitedHeld: "0", allDecisions: "0", allDecisionsHeld: "0", decisionPeak: "0", rep: "0", nic: "0", waveRep: "0", used: { rep: "0", nic: "0", waveRep: "0" }, narrowKeys: 0, ...gave } });

test("REP and NIC: your TDH less what you give yourself and what you give as proxy TDH there (P65 4)", () => {
  const b = T.scopeBody({ kind: "rep" });
  // TDH 350,000; gives 12,400 REP, 2,000 of it through a proxy; gives 5,000 as proxy TDH for REP
  const r = T.lendRoom(b, { cap: "350000", holder: holder({ rep: "5000", used: { rep: "2000", nic: "0", waveRep: "0" } }), spent: { rep: 12400n }, lent: [] });
  assert.equal(r.most, 350000n - (12400n - 2000n) - 5000n);
  assert.deepEqual(Object.keys(r.by), ["rep"]);
  // NIC is its own pool: REP's figures don't touch it
  assert.equal(T.lendRoom(T.scopeBody({ kind: "nic" }), { cap: "350000", holder: holder({ rep: "5000" }), spent: { nic: 0n }, lent: [] }).most, 350000n);
  // a figure the page couldn't read leaves the room unknown, never guessed
  assert.equal(T.lendRoom(b, { cap: "350000", holder: holder(), spent: { rep: null }, lent: [] }).most, null);
  assert.equal(T.lendRoom(b, { cap: null, holder: holder(), spent: { rep: 0n }, lent: [] }).most, null);
  // over: never below 0
  assert.equal(T.lendRoom(b, { cap: "100", holder: holder({ rep: "500" }), spent: { rep: 0n }, lent: [] }).most, 0n);
});

test("votes: each contest is capped on its own, so a proxy for one wave leaves another's room whole (the photographers example)", () => {
  const lent = [loan({ amount: "300000", scope: scope({ waves: [WAVE_A] }) })];
  const h = holder({ decisionPeak: "300000" });
  // a second contest: the whole TDH again
  assert.equal(T.lendRoom(T.scopeBody({ kind: "wave", id: WAVE_B }), { cap: "350000", holder: h, spent: {}, lent }).most, 350000n);
  // the same contest: what is left of it
  assert.equal(T.lendRoom(T.scopeBody({ kind: "wave", id: WAVE_A }), { cap: "350000", holder: h, spent: {}, lent }).most, 50000n);
  // every decision: the largest contest counts
  assert.equal(T.lendRoom(T.scopeBody({ kind: "votes" }), { cap: "350000", holder: h, spent: {}, lent }).most, 50000n);
  // held weight (ended, before the daily TDH update) counts as the chain counts it
  const ended = [loan({ status: "ended", amount: "0", held: "120000", scope: scope({ waves: [WAVE_B] }) })];
  assert.equal(T.lendRoom(T.scopeBody({ kind: "wave", id: WAVE_B }), { cap: "350000", holder: holder({ decisionPeak: "0" }), spent: {}, lent: ended }).most, 230000n);
  // the wide keys count in every contest
  assert.equal(T.lendRoom(T.scopeBody({ kind: "decision", id: DEC_1 }), { cap: "350000", holder: holder({ allDecisions: "10000", unlimitedHeld: "5000" }), spent: {}, lent: [] }).most, 335000n);
  // a decision key with a wave key: any wave may be its wave, so the largest one counts
  const both = [loan({ amount: "40000", scope: scope({ waves: [WAVE_A] }) }), loan({ amount: "7000", scope: scope({ decisions: [DEC_1] }) })];
  assert.equal(T.lendRoom(T.scopeBody({ kind: "decision", id: DEC_1 }), { cap: "350000", holder: holder({ decisionPeak: "47000" }), spent: {}, lent: both }).most, 350000n - 47000n);
  assert.equal(T.lendRoom(T.scopeBody({ kind: "decision", id: DEC_2 }), { cap: "350000", holder: holder({ decisionPeak: "47000" }), spent: {}, lent: both }).most, 350000n - 40000n);
  // without the list, the chain's bound (decisionPeak) for the narrow total
  assert.equal(T.lendRoom(T.scopeBody({ kind: "wave", id: WAVE_B }), { cap: "350000", holder: h, spent: {}, lent: null }).most, 50000n);
});

test("everything counts in every family: the smallest room wins", () => {
  const r = T.lendRoom(T.scopeBody({ kind: "everything" }), { cap: "1000", holder: holder({ nic: "600" }), spent: { rep: 0n, nic: 0n, waveRep: 100n }, lent: [] });
  assert.deepEqual(r.by, { rep: 1000n, nic: 400n, waveRep: 900n, decisions: 1000n });
  assert.equal(r.most, 400n);
});

test("narrowOf: the wide proxies and ended votes don't count as a contest's own", () => {
  const lent = [
    loan({ amount: "500", scope: scope({ allDecisions: true }) }),
    loan({ amount: "700", votesEnded: true, scope: scope({ waves: [WAVE_A] }) }),
    loan({ amount: "200", scope: scope({ waves: [WAVE_A] }) }),
  ];
  assert.equal(T.narrowOf(T.scopeBody({ kind: "wave", id: WAVE_A }), lent, 0n), 200n);
  assert.equal(T.narrowOf(T.scopeBody({ kind: "nic" }), lent, 900n), 0n);
  // never above the chain's own bound for the wide scopes
  assert.equal(T.narrowOf(T.scopeBody({ kind: "votes" }), lent, 150n), 150n);
});

test("one proxy too many (0x280B): past 4,096 proxies, or past 64 waves and decisions named", () => {
  const P = (gave, lent = []) => ({ holder: holder(gave), lent });
  const wave = T.scopeBody({ kind: "wave", id: WAVE_A });
  assert.equal(T.tooMany(wave, P({ grants: 4090 }), 6), null);
  assert.equal(T.tooMany(wave, P({ grants: 4090 }), 7), "You have granted proxy TDH 4,090 times, and the chain allows 4,096. End some first.");
  // a wave already named takes no new key; a new one does
  const named = [loan({ amount: "10", scope: scope({ waves: [WAVE_A] }) })];
  assert.equal(T.tooMany(wave, P({ narrowKeys: 64 }, named), 1), null);
  assert.equal(T.tooMany(T.scopeBody({ kind: "wave", id: WAVE_B }), P({ narrowKeys: 64 }, named), 1), "The proxy TDH you granted names 64 waves and decisions, and the chain allows 64. End a proxy you granted for another one first.");
  // REP, NIC and the wide scopes name none
  assert.equal(T.tooMany(T.scopeBody({ kind: "votes" }), P({ narrowKeys: 64 }), 1), null);
  assert.equal(T.tooMany(wave, { holder: undefined }, 1), null);
});

test("your own ratings under the pTDH row: your TDH less what you give as proxy TDH there (P65 6's check 5)", () => {
  const h = holder({ rep: "100000", used: { rep: "2000", nic: "0", waveRep: "0" } });
  const row = (value, viaGrant = null) => ({ value: String(value), viaGrant, updatedHeight: "57000" });
  const room = (o) => T.ownRoom({ cap: 350000n, holder: h, matter: "rep", spent: 12400n, lent: [], maxAbs: 9007199254740991n, ...o });
  // own 10,400 (12,400 given, 2,000 of it through proxies), 100,000 given as proxy TDH for REP
  assert.equal(room({ row: null }).most, 350000n - 100000n - 10400n);
  // its own rating of 400 there: that 400 is free to move
  assert.equal(room({ row: row(400) }).most, 350000n - 100000n - 10400n + 400n);
  // giving past its TDH leaves no room; and all it gives, proxies' ratings
  // included, stays within its TDH (check 13's spent cap)
  assert.equal(room({ cap: 20000n, row: null }).most, 0n);
  assert.equal(room({ cap: 20000n, row: null, holder: holder({ rep: "0", used: { rep: "2000", nic: "0", waveRep: "0" } }) }).most, 20000n - 12400n);
  // over: only a fall of its own rating
  assert.equal(T.ownRoom({ cap: 1000n, holder: holder({ rep: "1000" }), matter: "rep", spent: 300n, row: row(-300), lent: [] }).most, 300n);
  // a rating given through a proxy still running: replacing it gives it back to the proxy; a trim keeps it the proxy's
  const lent = [loan({ grantId: id("77"), scope: scope({ repAnyCategory: true, families: { rep: true, nic: false, waveRep: false, decisions: false } }) })];
  const proxied = room({ row: row(500, id("77")), lent });
  assert.equal(proxied.proxied, true);
  assert.equal(proxied.most, 350000n - 100000n - 10400n);
  assert.equal(proxied.trims(300n), true);
  assert.equal(proxied.trims(0n), true);
  assert.equal(proxied.trims(-300n), false);
  assert.equal(proxied.trims(600n), false);
  // a proxy that ended: the rating is its own again
  assert.equal(room({ row: row(500, id("77")), lent: [{ ...lent[0], status: "ended" }] }).proxied, false);
  // unread: unknown, never guessed
  assert.equal(room({ holder: undefined }), null);
  assert.equal(room({ row: row(500, id("77")), lent: undefined }), null);
});

// ---------------------------------------------------------------- what each screen says
test("Grant proxy TDH: who can do what with how much, until when, and what it changes for you", () => {
  const sc = (c, cats) => T.scopeView(T.scopeBody(c), cats);
  const objects = { [WAVE_A]: { number: 12 } };
  assert.deepEqual(T.lendSentences({ names: ["sample_other"], amount: 5000n, scope: sc({ kind: "wave", id: WAVE_A }), end: N + 30, objects }), [
    "sample_other can use up to 5,000 of your TDH for votes in wave 12's decisions, until Wed 30 Dec 2026.",
    // P65 7: the giver's out is live at once
    "They can vote with it after the next daily TDH update. Your own votes there count 5,000 less from now. Votes you already cast above that are cut at that update.",
    "You can end it at any time. Ratings given with it stay, as yours.",
  ]);
  assert.deepEqual(T.lendSentences({ names: ["sample_other", "wallet 0x5eed…a1b2", "sample_third"], amount: 1000n, scope: sc({ kind: "rep", categories: [id("e1")] }, { [id("e1")]: "Art" }), end: N + 7 }), [
    "Each of these 3 can use up to 1,000 of your TDH for REP in Art, until Mon 7 Dec 2026.",
    "They can rate with it at once, and the REP you can give yourself drops by 3,000.",
    "You can end it at any time. Ratings given with it stay, as yours.",
  ]);
  const all = T.lendSentences({ names: ["sample_other"], amount: 10n, scope: sc({ kind: "everything" }), end: N + 90 });
  assert.equal(all[0], "sample_other can use up to 10 of your TDH for all votes and ratings, until Sun 28 Feb 2027.");
  assert.equal(all[2], "They can rate with it at once, and the REP, NIC and wave REP you can give yourself drop by 10.");
});

test("End a proxy, from either side: what ends at once and what waits for the daily TDH update (P65 7)", () => {
  const nameOf = (p) => ({ [P_OTHER]: "sample_other", [P_ME]: "sample_me", [P_THIRD]: "sample_third" })[p] || null;
  const active = loan({ grantId: id("01"), amount: "5000", scope: scope({ waves: [WAVE_A] }) });
  assert.deepEqual(T.takeBackSentences([active], "lent", nameOf, { [WAVE_A]: { number: 12 } }), [
    "You end the 5,000 proxy TDH you granted sample_other for votes in wave 12's decisions.",
    "Your votes there count again after the next daily TDH update.",
    "Ratings given with it stay, as yours.",
  ]);
  const pending = loan({ grantId: id("02"), status: "pending", amount: "10", grantee: { kind: "wallet", principalId: null, wallet: WALLET }, scope: scope({ waves: [WAVE_B] }) });
  const rep = loan({ grantId: id("03"), amount: "20", scope: scope({ repAnyCategory: true, families: { rep: true, nic: false, waveRep: false, decisions: false } }) });
  assert.deepEqual(T.takeBackSentences([pending, rep], "lent", nameOf), [
    "You end the proxy TDH you granted 2 proxies: wallet 0x5eed…a1b2 and sample_other.",
    "Those that hadn't started end at once.",
    "The REP you can give yourself goes back up at once.",
    "Ratings given with them stay, as yours.",
  ]);
  const held = loan({ grantor: P_OTHER, grantee: { kind: "identity", principalId: P_ME, wallet: null }, amount: "700", scope: scope({ nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) });
  assert.deepEqual(T.takeBackSentences([held], "held", nameOf), [
    "You end the 700 proxy TDH sample_other granted you for NIC.",
    "You can't rate with it after this. Ratings you gave with it stay and count as sample_other's.",
  ]);
  // from two givers: the sum, each giver once, and the ratings as theirs
  const held2 = loan({ grantId: id("04"), grantor: P_THIRD, grantee: { kind: "identity", principalId: P_ME, wallet: null }, amount: "300", scope: scope({ nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) });
  const held3 = loan({ grantId: id("05"), grantor: P_OTHER, grantee: { kind: "identity", principalId: P_ME, wallet: null }, amount: "50", scope: scope({ nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) });
  assert.deepEqual(T.takeBackSentences([held, held2, held3], "held", nameOf), [
    "You end the 1,050 proxy TDH sample_other and sample_third granted you.",
    "You can't rate with them after this. Ratings you gave with them stay and count as ratings by the identities that granted them.",
  ]);
  // kinds that differ draw on different parts of the giver's TDH: no total, the names counted
  const heldRep = loan({ grantId: id("06"), grantor: P_THIRD, grantee: { kind: "identity", principalId: P_ME, wallet: null }, amount: "400", scope: scope({ repAnyCategory: true, families: { rep: true, nic: false, waveRep: false, decisions: false } }) });
  assert.equal(T.takeBackSentences([held, heldRep], "held", nameOf)[0], "You end the proxy TDH that 2 identities granted you: sample_other and sample_third.");
  const heldRep2 = loan({ ...heldRep, grantId: id("07"), grantor: P_OTHER });
  assert.equal(T.takeBackSentences([held, heldRep2], "held", nameOf)[0], "You end the proxy TDH sample_other granted you.");
  const nic = (grantId, amount, grantee) => loan({ grantId, amount, ...(grantee ? { grantee } : {}), scope: scope({ nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) });
  const toWallet = { kind: "wallet", principalId: null, wallet: WALLET };
  assert.equal(T.takeBackSentences([nic(id("08"), "250", undefined), nic(id("09"), "50", toWallet)], "lent", nameOf)[0], "You end the 300 proxy TDH you granted sample_other and wallet 0x5eed…a1b2.");
  assert.equal(T.takeBackSentences([nic(id("08"), "250", undefined), rep], "lent", nameOf)[0], "You end the proxy TDH you granted sample_other.");
  // PTDH_REVOKE's ids: ascending, each once (0x010D)
  assert.deepEqual(T.revokeBody([id("03"), id("01").toUpperCase().replace("0X", "0x"), id("03")]), { grantIds: [id("01"), id("03")] });
});

test("a proxy's state, and what can still be done with it", () => {
  assert.equal(T.statusWords({ status: "pending" }), "Starts after the next daily TDH update");
  assert.equal(T.statusWords({ status: "active" }), "Active");
  assert.equal(T.statusWords(loan({ status: "ended" }), true), "Ended. Your votes count again after the next daily TDH update.");
  // a proxy for ratings only, or one whose votes already ended, gives no votes back
  assert.equal(T.statusWords(loan({ status: "ended", scope: scope({ nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) }), true), "Ended");
  assert.equal(T.statusWords(loan({ status: "ended", votesEnded: true }), true), "Ended");
  assert.equal(T.statusWords({ status: "ended" }, false), "Ended");
  assert.equal(T.liveLoan(loan({ status: "ended" })), false);
  // a proxy whose end day has come can't move (0x2805), even before the scan reaches it
  assert.equal(T.movable(loan({ endDay: N + 1 }), N), true);
  assert.equal(T.movable(loan({ endDay: N }), N), false);
  // rating: a REP or NIC proxy before its end day
  const repLoan = loan({ amount: "900", used: { rep: "250", nic: "0", waveRep: "0" }, scope: scope({ repAnyCategory: true, families: { rep: true, nic: false, waveRep: false, decisions: false } }) });
  assert.equal(T.ratesWith(repLoan, N), true);
  assert.equal(T.ratesWith(loan({}), N), false, "votes only");
  assert.equal(T.ratesWith({ ...repLoan, endDay: N }, N), false);
  // its last day, endDay - 1, is left out: a TDH day that turns while the
  // holder signs would make the chain refuse it and keep the fee
  assert.equal(T.ratesWith({ ...repLoan, endDay: N + 1 }, N), false);
  assert.equal(T.ratesWith({ ...repLoan, endDay: N + 2 }, N), true);
  // ending a proxy you hold, of votes alone, says vote; of both, vote or rate
  const votesBack = T.takeBackSentences([loan({ grantor: P_OTHER, grantee: { kind: "identity", principalId: P_ME, wallet: null }, amount: "5" })], "held", () => "sample_other");
  assert.equal(votesBack[1], "You can't vote with it after this.");
  const both = loan({ grantor: P_OTHER, grantee: { kind: "identity", principalId: P_ME, wallet: null }, amount: "5", scope: scope({ unlimited: true, families: { rep: true, nic: true, waveRep: true, decisions: true } }) });
  assert.match(T.takeBackSentences([both], "held", () => "sample_other")[1], /^You can't vote or rate with it after this\. Ratings you gave with it stay/);
  assert.equal(T.leftToRate(repLoan, "rep"), 650n);
  assert.equal(T.leftToRate({ ...repLoan, used: { rep: "1000" } }, "rep"), 0n);
  // the parties in words: a handle where the node names one
  assert.equal(T.partyWords({ kind: "identity", principalId: P_OTHER }, () => "sample_other"), "sample_other");
  assert.equal(T.partyWords({ kind: "identity", principalId: P_OTHER }), "identity 0xb7b7…b7b7");
  assert.equal(T.partyWords({ kind: "wallet", wallet: WALLET }), "wallet 0x5eed…a1b2");
});

test("a wave or a decision by its number, its link or its ID", () => {
  assert.deepEqual(T.objectRef("wave", "12"), { by: "number", key: "12" });
  assert.deepEqual(T.objectRef("wave", "Wave 012"), { by: "number", key: "12" });
  assert.deepEqual(T.objectRef("decision", "#40"), { by: "number", key: "40" });
  assert.deepEqual(T.objectRef("wave", "https://example.test/waves/ABCDEF12-3456-4789-8ABC-DEF012345678?drop=1"), { by: "legacy", key: "abcdef12-3456-4789-8abc-def012345678" });
  assert.deepEqual(T.objectRef("wave", WAVE_A.toUpperCase().replace("0X", "0x")), { by: "id", key: WAVE_A });
  assert.equal(T.objectRef("wave", ""), null);
  assert.equal(T.objectRef("decision", "the photo contest").problem, "A decision's number, its link, or its ID (0x and 64 hex digits).");
});

test("the screens' paths, the Transactions group, and each change's page", () => {
  assert.deepEqual(T.PTDH_PATHS, ["/identity/tdh/proxy", "/identity/tdh/take-back", "/identity/tdh/end", "/identity/tdh/rate"]);
  const all = () => true;
  const S = (...names) => ({ idv: { ops: { ops: names.map((name) => ({ name })) } } });
  const g = T.txEntries(S("PTDH_GRANT"), { identity: P_ME, has: all });
  // the type's name once, as P65 names it ("yes sure" to proxyTDH)
  assert.equal(g.key, "tdh");
  assert.equal(g.label, "Proxy TDH");
  // each naming the operation it sends: the page lists each while GET ops lists it
  assert.deepEqual(g.entries.map((e) => [e.name, e.op]), [["Grant proxy TDH", "PTDH_GRANT"], ["End a proxy", "PTDH_REVOKE"], ["Change when a proxy ends", "PTDH_END_SET"], ["Rate with proxy TDH", "PTDH_RATE"]]);
  // not without an identity, nor where a screen is missing
  assert.equal(T.txEntries(S("PTDH_GRANT"), { identity: null, has: all }), null);
  assert.deepEqual(T.txEntries(S("PTDH_GRANT"), { identity: P_ME, has: (p) => p !== T.RATE_LENT_PATH }).entries.length, 3);
  // the chain runs the row while GET ops lists PTDH_GRANT (lib.js opsOpen)
  assert.equal(T.PTDH_OP, "PTDH_GRANT");
  assert.equal(opsOpen(S("RATING_SET", "PTDH_GRANT"), T.PTDH_OP), true);
  assert.equal(opsOpen(S("RATING_SET"), T.PTDH_OP), false);
  assert.equal(opsOpen({ idv: { ops: null } }, T.PTDH_OP), false);
  assert.deepEqual(T.ptdhDescribe({ op: "PTDH_GRANT", body: { amounts: ["5000"], grantees: [{}, {}], endDay: N + 30 }, names: ["sample_other", "sample_third"] }), { op: "PTDH_GRANT", what: "5,000 TDH each to sample_other and sample_third, until Wed 30 Dec 2026" });
  assert.deepEqual(T.ptdhDescribe({ op: "PTDH_REVOKE", side: "held", body: {}, names: ["sample_other"] }), { op: "PTDH_GIVE_BACK", what: "From sample_other" });
  assert.deepEqual(T.ptdhDescribe({ op: "PTDH_END_SET", body: { endDay: N + 7 } }), { op: "PTDH_END_SET", what: "Mon 7 Dec 2026" });
  assert.deepEqual(T.ptdhDescribe({ op: "PTDH_RATE", body: { value: "-300", matter: 1, categoryName: "Art" }, name: "sample_third", lender: "sample_other" }), { op: "PTDH_RATE", what: "−300 REP for Art to sample_third, as sample_other's" });
  for (const k of Object.keys(T.PTDH_DONE)) assert.ok(T.PTDH_LABEL[k], k);
});

test("the lists come page by page, and a page that fails says so", async () => {
  const pagesOf = { "/x?after=1": { data: [{ n: 2 }, { n: 3 }], next: "3" }, "/x?after=3": { data: [{ n: 4 }], next: null } };
  const rows = await T.pages({ data: [{ n: 1 }], next: "1" }, (after) => `/x?after=${after}`, async (u) => pagesOf[u]);
  assert.deepEqual(rows.map((r) => r.n), [1, 2, 3, 4]);
  assert.equal(rows.more, false);
  // a list longer than the pages read says it goes on
  const long = await T.pages({ data: [{ n: 0 }], next: "0" }, (after) => `/y?after=${after}`, async (u) => ({ data: [{ n: Number(u.split("=")[1]) + 1 }], next: String(Number(u.split("=")[1]) + 1) }));
  assert.equal(long.length, 9);
  assert.equal(long.more, true);
  assert.equal(await T.pages({ data: [], next: "9" }, (after) => `/x?after=${after}`, async () => { throw new Error("gone"); }), "?");
  assert.deepEqual([...await T.pages({ data: [{ n: 1 }], next: null }, () => "", async () => null)], [{ n: 1 }]);
});

test("every refusal of the row has words, and the words are plain", () => {
  // P65 10's codes, chain-tx codes.rs
  const codes = ["PTDH_CAP", "PTDH_GRANT_ABSENT", "PTDH_NOT_GRANTEE", "PTDH_OUT_OF_SCOPE", "PTDH_LAPSED", "PTDH_GRANT_USED", "PTDH_NOT_LIVE", "PTDH_NOT_PARTY", "PTDH_SCOPE_TARGET", "PTDH_SCOPE_OVERLAP", "PTDH_TOO_MANY", "PTDH_END_DAY", "PTDH_SELF_GRANT", "PTDH_GRANTEE_KIND", "PTDH_REDUCTION_UNDER_WAY", "PTDH_RATING_NOT_OURS", "PTDH_VOTES_NOT_OPEN", "PTDH_CAP_REP", "PTDH_CAP_NIC", "PTDH_CAP_WAVE_REP"];
  assert.deepEqual(Object.keys(T.PTDH_WORDS).sort(), [...codes].sort());
  // the module's own words: no exclamation marks, no filler, no op codes or field names shown
  const strings = [...SRC.matchAll(/"([^"\n]*)"|`([^`\n]*)`/g)].map((m) => m[1] || m[2]).filter((s) => s && /^[A-Z][a-z]+ [a-z]/.test(s));
  assert.ok(strings.length > 60, `${strings.length} sentences`);
  for (const s of strings) {
    assert.doesNotMatch(s, /!(?!=)/, s);
    assert.doesNotMatch(s, /\b(seamless|robust|leverage|unlock|empower|journey|simply|just)\b/i, s);
  }
  // "grant" is the screen's verb (granted, granting); the fields stay off it
  for (const w of Object.values(T.PTDH_WORDS)) {
    assert.doesNotMatch(w, /PTDH_|0x28|\bgrants\b|grantee|grantor|grant_/i, w);
    for (const [g] of w.matchAll(/\bgrant\w*/gi)) assert.match(g, /^grant(ed|ing)?$/i, w);
  }
  // the signer doesn't hold the proxy TDH it rates with
  assert.equal(T.PTDH_WORDS.PTDH_NOT_GRANTEE, "Neither this identity nor this wallet holds that proxy TDH.");
});
