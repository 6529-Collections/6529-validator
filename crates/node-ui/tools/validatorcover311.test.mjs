// 0.31.1, what signing rules leave out (the safety auditor): the chain
// seats one validator per identity, the newest authorization of any of its
// wallets (chain-exec roster.rs cid_seats), and an identity's signing rules
// govern none of them. One plain note says so, word for word, wherever the
// identity's signing rules show (rules.js: Identity's section, with rules
// and without, and the screen that sets or changes them), on the
// validator's page (chainauth.js) in every state the fake node tells, and
// in How keys work's stolen-wallet answer (pages.js KEY_FAQ, the archived key guide).
// Where a wallet authorizes keys today (the daily grant, grant.js) one
// short line says the newest takes the validator's place. Without rules,
// Identity points to How keys work, since a wallet takes only itself out.
// From rule version 12 an identity's rules name the wallet whose validator
// stands for it (chain-exec validator_seat.rs, roster.rs cid_verdict): the
// validator's page, the grant page and How keys work say both cases,
// without rules and with them, word for word; the rules screen says the
// rules choose it from rule version 12, and the old note before.
// Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/validatorcover311.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.;])/g, "$1");
const { store, win } = installDom();
const C = await import("../assets/chain.js");
const R = await import("../assets/rules.js");
const Q = await import("../assets/chainauth.js");
const F = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));

// What the rules do for the validator, without them and with them, as the
// chain has it from rule version 12's named seat (chain-exec
// validator_seat.rs:6-14, roster.rs cid_verdict :775-830), said in each
// place word for word.
const WITHOUT = "Without signing rules, any wallet in your identity can start a validator and take your validator's place and awards from the next day.";
const WITH = "With signing rules, your rules choose which wallet's validator stands for your identity. Until you choose, the validator of an identity with one wallet counts, and with two or more wallets none counts.";
// a stolen wallet, the one ending of every note: with rules a member
// removes it on Identity: Remove a wallet, signed by the wallets they require
// (chain-exec handlers/membership.rs:44-49), and it counts for the identity
// until the next TDH day's list (chain-exec consensus/roster.rs:974-982,
// the test at :4657-4697). Without rules this page can't remove another
// wallet, so the note's last words are the link to How keys work's answer;
// in that answer itself, and in the archived key guide, the note stops before them.
const STOLEN_WITH = "With signing rules, remove a stolen wallet on Identity: Remove a wallet. It stops counting for your identity from the next TDH day.";
// How keys work and the archived key guide: only the timing, since their steps say
// how to remove it
const STOLEN_WHEN = "A wallet removed from your identity stops counting for it from the next TDH day.";
const GUIDE = "see what to do if someone gets a wallet in your identity";
const STOLEN = `${STOLEN_WITH} Without them, ${GUIDE}.`;
const COVER = `${WITHOUT} ${WITH} ${STOLEN}`;
const COVER_GUIDE = `${WITHOUT} ${WITH} ${STOLEN_WHEN}`;
// How keys work's first answer, in the same two cases: a wallet authorizes
// keys for its own account alone (chain-exec consensus/auth.rs:15-16,
// :631-646, :757-772), and under rules only the wallet they name counts,
// which a wallet the rules let act alone can name (roster.rs cid_verdict,
// chain-tx envelope.rs:391)
const THIEF_WITHOUT = "Without signing rules, a thief with one of your wallets can replace your validator's keys with their own.";
const THIEF_WITH = "With signing rules, a thief can do that only with the wallet whose validator stands for your identity, or with a wallet that can change your rules by itself: keys another wallet authorizes don't count for it.";
// The auditor's words of 0.31.1, before rule version 12, where the page
// knows the rule version (the screen that sets or changes the rules).
const BEFORE_SEAT = `Signing rules don't cover your validator. Any wallet in your identity can start a validator and take your validator's place and awards from the next day. ${STOLEN}`;

const NET = "0x" + "4e".repeat(32);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const OPS9 = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE", "IDENTITY_JOIN", "IDENTITY_REMOVE"].map((name) => ({ name })) };
const ID = { principalId: P, wallets: [A1, B1] };
const RULES = { version: 1, members: [A1, B1].map((address, index) => ({ index, address, bound: true })), recovery: false,
  rules: [{ class: "money", tree: R.thresholdTree(2, 2), alone: [] }, { class: "policy", tree: R.thresholdTree(2, 2), alone: [] }] };
const rulesState = (o = {}) => ({
  path: "/identity", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: A1 }, now: () => NOW / 1000, rulesPreMs: 0,
  idv: { ops: OPS9, mine: ID, tx: {} }, rv: { shared: {}, wallets: {}, id: { account: P, policy: o.policy === undefined ? RULES : o.policy, pending: null }, idFor: P }, ...o,
});
const actions = () => ({ rerender() {}, go() {}, flash() {} });
// the note's own block, so the words are where a reader sees them
const notes = (main) => all(main, "div.covernote").map((x) => textOf(x));

test("the words are the auditor's, word for word", () => {
  assert.equal(C.VALIDATOR_COVER, COVER);
  assert.equal(C.VALIDATOR_COVER_IN_GUIDE, COVER_GUIDE);
  assert.equal(C.COVER_BEFORE_SEAT, BEFORE_SEAT);
  assert.equal(C.SEAT_COVER, WITH);
});

test("a stolen wallet: one ending for every note, true with signing rules and without, with one time and the way to How keys work", async () => {
  const P = await import("../assets/pages.js");
  assert.equal(C.STOLEN_COVER, STOLEN);
  // the four notes, and the two the rules screens build from them, end with
  // it once; none tells an identity without rules to remove the wallet
  const notesAll = { VALIDATOR_COVER: C.VALIDATOR_COVER, COVER_BEFORE_SEAT: C.COVER_BEFORE_SEAT, RULES_COVER: R.RULES_COVER, RULES_COVER_SEAT: R.RULES_COVER_SEAT, RULES_COVER_UNSURE: R.RULES_COVER_UNSURE };
  for (const [name, t] of Object.entries(notesAll)) {
    assert.ok(t.endsWith(` ${STOLEN}`), name);
    assert.equal(t.split("remove a stolen wallet").length, 2, `${name}: one stolen-wallet ending`);
    assert.doesNotMatch(t, /If a wallet is stolen|its weight ends|from the next day\.$|take each wallet you keep/, name);
  }
  // drawn, its last words are the link to How keys work's answer: the
  // validator's page, the grant page, Identity's rules and the control tab
  const linked = (node, where) => {
    const a = all(node, "a").filter((x) => textOf(x) === GUIDE);
    assert.equal(a.length, 1, `${where}: the one link`);
    assert.equal(a[0].getAttribute("href"), "/keys/how", where);
  };
  const S = rulesState({ policy: null, chain: { ...CHAIN, rule_version: 16 } });
  linked(all(R.rulesSection(S, actions(), ID), "div.covernote")[0], "Identity's signing rules");
  linked(all(R.rulesSection(rulesState({ policy: null }), actions(), ID), "div.covernote")[0], "Identity's signing rules, rule version unread");
  linked(R.coverNote("", { chain: { ...CHAIN, rule_version: 11 } }), "the screen that sets the rules, before 12");
  // How keys work is the answer itself: the note there stops before the
  // link, and the steps follow
  const [, blocks] = P.KEY_FAQ.find(([q]) => q === "If someone gets a wallet in your identity");
  assert.equal(blocks[1], COVER_GUIDE);
  assert.match(blocks[3], /^With signing rules, remove it on Identity: Remove a wallet\. Without them, this page can't remove another wallet yet, so:$/);
});

test("Identity's signing rules say it, with rules and without, in plain words; without, where the guide is", () => {
  // a chain before rule version 11, where any one wallet signs each change
  const before = { ...CHAIN, rule_version: 10 };
  for (const policy of [RULES, null]) {
    const sec = R.rulesSection(rulesState({ policy, chain: before }), actions(), ID);
    assert.deepEqual(notes(sec), [R.RULES_COVER], policy ? "with rules" : "without");
    assert.equal(R.RULES_COVER, BEFORE_SEAT);
    // without rules a wallet takes only itself out, so "remove it" goes
    // by How keys work's answer (0.31.1)
    const way = all(sec, "p.coverway");
    if (!policy) {
      assert.equal(way.length, 1);
      assert.equal(textOf(way[0]), "A wallet can remove only itself, and money at its own address stays its to spend. Every wallet signs the first rules, so set them while you hold every wallet.");
      // the way to How keys work is the note's last words, the one link
      const note = all(sec, "div.covernote")[0];
      assert.equal(all(way[0], "a").length, 0);
      assert.equal(all(note, "a")[0].getAttribute("href"), "/keys/how");
      assert.equal(textOf(all(note, "a")[0]), GUIDE);
      // two lines open, the rest behind How signing rules work
      const fold = all(sec, "details.how")[0];
      assert.equal(textOf(all(fold, "summary")[0]), "How signing rules work");
      assert.ok(all(fold, "p.coverway").length === 1 && all(fold, "div.covernote").length === 1);
      const t = textOf(sec);
      assert.ok(t.indexOf("None. Any one wallet of this identity signs each change.") < t.indexOf("With signing rules, one stolen wallet can add or remove other wallets only if your rules let it sign those changes alone.") && t.indexOf("With signing rules") < t.indexOf("How signing rules work"), "the two open lines, then the fold");
      // the chain's rule version not read: what holds either way
      const unsure = R.rulesSection(rulesState({ policy }), actions(), ID);
      assert.equal(textOf(all(unsure, "p.coverway")[0]), "A wallet can take itself out on its own, and money at its own address stays its to spend.");
      assert.match(textOf(unsure), /Signing rules ?Set signing rules ?None\. With signing rules, one stolen wallet can add or remove other wallets only if your rules let it sign those changes alone\./);
      assert.doesNotMatch(textOf(unsure), /Any one wallet|remove only itself|Every wallet signs|long-standing/);
    } else assert.equal(way.length, 0, "with rules a member removes a wallet: no pointer");
  }
});

test("the screen that sets or changes the rules says it first in its body, before a wallet connects and opened without the link", () => {
  globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
  for (const policy of [RULES, null]) {
    for (const admin of [true, false]) {
      const S = rulesState({ path: "/identity/rules", policy, session: { admin, mode: "node", network: "devnet" } });
      const main = R.rulesPage(S, actions()).main;
      assert.match(textOf(all(main, "h1")[0]), policy ? /^Change the signing rules$/ : /^Set signing rules$/);
      // GET /chain's rule version not read: what holds either way
      assert.deepEqual(notes(main), [R.RULES_COVER_UNSURE], `${policy ? "change" : "set"}, ${admin ? "signed in" : "not signed in"}`);
      // in the body, first, never in the page's head
      assert.equal(all(all(main, "div.sghead")[0], "div.covernote").length, 0);
      assert.ok(all(main, "div.sgbody")[0].children[0].classList.contains("covernote"));
    }
  }
});

// From rule version 12 an identity's rules name the wallet whose validator
// stands for it (chain-exec validator_seat.rs:6-14, roster.rs cid_verdict):
// the screen that sets or changes them says so; before 12 it says the above.
test("from rule version 12 the screen that sets or changes the rules says they choose the validator", () => {
  globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
  assert.equal(C.SEAT_COVER, "With signing rules, your rules choose which wallet's validator stands for your identity. Until you choose, the validator of an identity with one wallet counts, and with two or more wallets none counts.");
  for (const policy of [RULES, null]) {
    for (const rv of [12, 16]) {
      const S = rulesState({ path: "/identity/rules", policy, chain: { ...CHAIN, rule_version: rv } });
      assert.deepEqual(notes(R.rulesPage(S, actions()).main), [C.SEAT_COVER], `${policy ? "change" : "set"}, rule version ${rv}`);
    }
    const S = rulesState({ path: "/identity/rules", policy, chain: { ...CHAIN, rule_version: 11 } });
    assert.deepEqual(notes(R.rulesPage(S, actions()).main), [BEFORE_SEAT], `${policy ? "change" : "set"}, rule version 11`);
    // the rule version unread, or no chain read at all: never the words
    // that are false from 12, only what holds either way
    const U = rulesState({ path: "/identity/rules", policy, chain: CHAIN });
    const n = notes(R.rulesPage(U, actions()).main);
    assert.deepEqual(n, [R.RULES_COVER_UNSURE], `${policy ? "change" : "set"}, rule version unread`);
    assert.doesNotMatch(n[0], /Signing rules don't cover your validator/);
    // with no chain read at all the screen shows no note yet
    assert.ok(notes(R.rulesPage(rulesState({ path: "/identity/rules", policy, chain: null }), actions()).main).every((x) => !/Signing rules don't cover your validator/.test(x)));
  }
});

test("How keys work and the archived key guide say it in the stolen-wallet answer, and the stale line is gone", async () => {
  const P = await import("../assets/pages.js");
  const [, blocks] = P.KEY_FAQ.find(([q]) => q === "If someone gets a wallet in your identity");
  assert.equal(blocks[1], COVER_GUIDE);
  assert.match(blocks[2], /^Your wallets form one identity on the 6529 chain\. Without signing rules, any wallet can take itself out, but only your long-standing wallets can add or remove other wallets or set your first signing rules\. /);
  // the way with rules, before the steps without them; the first
  // paragraph no longer says the auditor's point twice
  assert.equal(blocks[3], "With signing rules, remove it on Identity: Remove a wallet. Without them, this page can't remove another wallet yet, so:");
  assert.ok(Array.isArray(blocks[4]), "the steps after it");
  assert.ok(blocks[0].startsWith(`${THIEF_WITHOUT} Then they can make a key sign twice`), blocks[0]);
  const doc = readFileSync(new URL("../tests/fixtures/help/keys.md", import.meta.url), "utf8").replace(/\s+/g, " ");
  assert.ok(doc.includes(COVER_GUIDE), "the archived key guide");
  for (const t of [P.KEY_FAQ.flat(3).join(" "), doc]) assert.doesNotMatch(t, /comes in a later update/);
});

// Every way a wallet authorizes keys today: setup's Authorize step, Keys'
// Add, Replace and Move, each through the grant page.
test("where a wallet authorizes keys today, the grant page says the newest takes the validator's place, with the way", async () => {
  const G = await import("../assets/grant.js");
  const F2 = await import("./fixtures.mjs");
  for (const variant of ["setup", "add", "replace", "move"]) {
    store.clear();
    const st = F2.status({ today: 20790, history: "NONE", peers: 3, cycles: [F2.rec(20790, "OPEN")] });
    const S = F2.state(st, { grants: [] });
    S.chain = { ...(S.chain || {}), rule_version: 12 };
    S.gf = { phase: "review", account: F2.ACCOUNT, wallet: { info: { name: "MetaMask", icon: "" } }, acct: { address: F2.ACCOUNT, wallets: [F2.ACCOUNT, B1], tdh: 13843, tdh_source: "own", tdh_day: 20790, latest_grant: null }, verdict: "ok",
      draft: { typed: { message: { authVersion: "1", refBlockNumber: "26000000", keys: [{ pubkey: F2.PUB, share: "1" }] } }, digest: "0x" + "11".repeat(32) }, reply: null };
    S.grantPlan = { variant, account: F2.ACCOUNT, keys: [[F2.KEY_ID, 1]], pubkeys: [F2.PUB], ...(variant === "move" ? { from: B1 } : {}), ...(variant === "replace" ? { replaces: "9f3a2c71" } : {}) };
    const main = G.grantPage(S, actions()).main;
    const line = all(main, "p.coverline");
    assert.ok(line.length >= 1, variant);
    assert.equal(textOf(line[0]), COVER, variant);
    assert.equal(all(line[0], "a")[0].getAttribute("href"), "/keys/how", variant);
  }
});

// Each place says both cases, without signing rules and with them, and
// nothing of the old one-case line.
test("each place says what happens without signing rules and with them", async () => {
  const P = await import("../assets/pages.js");
  const G = await import("../assets/grant.js");
  const F2 = await import("./fixtures.mjs");
  const both = (t, where, guide = false) => {
    const x = t.replace(/\s+/g, " ");
    assert.ok(x.includes(WITHOUT), `${where}: without`);
    assert.ok(x.includes(WITH), `${where}: with`);
    assert.ok(x.includes(guide ? STOLEN_WHEN : STOLEN_WITH), `${where}: a stolen wallet`);
    // the with-rules step said once, and by its place on the page
    if (guide) assert.equal(x.split(/With signing rules, remove (a stolen wallet|it) /).length, 3, `${where}: the with-rules step once`);
    assert.doesNotMatch(x, /under Remove a wallet/, where);
    assert.doesNotMatch(x, /Signing rules don't cover your validator|newest authorization takes your validator's place/, where);
  };
  // How keys work, and its copy in the archived key guide, with the thief's answer in
  // both cases too
  const thief = (t, where) => {
    const x = t.replace(/\s+/g, " ");
    assert.ok(x.includes(THIEF_WITHOUT), `${where}: the thief without rules`);
    assert.ok(x.includes(THIEF_WITH), `${where}: the thief with rules`);
    assert.doesNotMatch(x, /(^|\. )A thief with one of your wallets/, `${where}: the one-case line`);
  };
  thief(P.KEY_FAQ.find(([q]) => q === "If someone gets a wallet in your identity")[1].filter((b) => typeof b === "string").join(" "), "How keys work");
  thief(readFileSync(new URL("../tests/fixtures/help/keys.md", import.meta.url), "utf8"), "the archived key guide");
  both(P.KEY_FAQ.find(([q]) => q === "If someone gets a wallet in your identity")[1].filter((b) => typeof b === "string").join(" "), "How keys work", true);
  both(readFileSync(new URL("../tests/fixtures/help/keys.md", import.meta.url), "utf8"), "the archived key guide", true);
  // the grant page, where a wallet authorizes keys
  store.clear();
  const st = F2.status({ today: 20790, history: "NONE", peers: 3, cycles: [F2.rec(20790, "OPEN")] });
  const S = F2.state(st, { grants: [] });
  S.chain = { ...(S.chain || {}), rule_version: 12 };
  S.gf = { phase: "review", account: F2.ACCOUNT, wallet: { info: { name: "MetaMask", icon: "" } }, acct: { address: F2.ACCOUNT, wallets: [F2.ACCOUNT, B1], tdh: 13843, tdh_source: "own", tdh_day: 20790, latest_grant: null }, verdict: "ok",
    draft: { typed: { message: { authVersion: "1", refBlockNumber: "26000000", keys: [{ pubkey: F2.PUB, share: "1" }] } }, digest: "0x" + "11".repeat(32) }, reply: null };
  S.grantPlan = { variant: "add", account: F2.ACCOUNT, keys: [[F2.KEY_ID, 1]], pubkeys: [F2.PUB] };
  both(textOf(all(G.grantPage(S, actions()).main, "p.coverline")[0]), "the grant page");
  // the validator's page, the first state that shows the validator
  globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
  win.ethereum = undefined;
  let seen = 0;
  for (const [name, s, Q2] of stories()) {
    NOWMS = s.now || NOW;
    store.clear();
    const main = Q.chainAuthPage(Q2, actions()).main;
    const n = notes(main);
    if (!n.length) continue;
    both(n.join(" "), `the validator's page, ${name}`);
    seen++;
  }
  assert.ok(seen > 20, `${seen} states`);
});

// The validator's page in every state the fake node tells, as
// chainauthoff29 walks them: each story's authorization views, with and
// without GET /chain/me, registered or not, in the app's window and opened
// without the link. As shipped (chainauth.js CHAIN_SIGNING off) the last
// two show why the validator joins later; a second pass turns the
// wallet's chain signature on (setChainSigning, reset after), so the
// signing flow's own screens say it too. Only "reading" and "not open
// yet" have nothing to say yet.
let NOWMS = 0;
Date.now = () => NOWMS;
const pubOf = (s) => (s.me && s.me.keys[0] ? s.me.keys[0].pubkey : "0x" + "9f".repeat(44) + "9f3a2c71");
// `rv`: the chain's rule version for the cover line (chain.js
// validatorCover: the two-case words from 12)
function chainState(s, auth, me, granted, o = {}, rv = 12) {
  return {
    session: { admin: true, mode: "node", network: "mainnet", ...(o.session || {}) },
    status: { keys: [{ key: { pubkey: pubOf(s), label: "Mac mini" }, granted_for: granted ? F.account : null }] },
    setup: { os: "macos", device: "Mac mini" },
    chain: s.chain && rv != null ? { ...s.chain, rule_version: rv } : s.chain, awards: s.awards ?? null, awardsDays: s.days, transfers: s.transfers,
    chainMe: me, chainAuth: auth, chainAuthUnknown: auth === undefined, chainAuthAsked: true,
    now: () => Math.floor(NOWMS / 1000),
    ...(o.cauth ? { cauth: o.cauth } : {}),
  };
}
function* stories(rv = 12) {
  for (const [name, s] of Object.entries(F.stories)) {
    const a = s.auth || {};
    const none = { ...(a.holder || {}), wallet: F.account, state: "none", keys: [], auth_version: null };
    for (const [i, auth] of [a.holder, ...(a.states || []), none, null, undefined].entries()) {
      for (const me of [s.me || null, null]) {
        for (const granted of [true, false]) yield [`${name} view ${i}, ${me ? "me" : "no me"}, ${granted ? "registered" : "not registered"}`, s, chainState(s, auth, me, granted, {}, rv)];
      }
    }
    yield [`${name}, in the app's window`, s, chainState(s, null, null, true, { session: { app: true } }, rv)];
    yield [`${name}, not signed in`, s, chainState(s, null, null, true, { session: { admin: false } }, rv)];
  }
}

function walk(rv = 12) {
  globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
  win.ethereum = undefined;
  const heads = new Set();
  const missing = [];
  let shown = 0;
  const want = rv >= 12 ? COVER : BEFORE_SEAT;
  for (const [name, s, S] of stories(rv)) {
    NOWMS = s.now || NOW;
    store.clear();
    const main = Q.chainAuthPage(S, actions()).main;
    const h1 = textOf(all(main, "h1")[0] || main);
    if (/^Reading the 6529 chain\.$|^Signing for the chain isn't open yet\.$/.test(h1)) continue;
    shown++;
    heads.add(h1);
    const n = notes(main);
    if (n.length !== 1 || n[0] !== want) missing.push(`${name}: "${h1}" ${JSON.stringify(n)}`);
    // its last words the one link to How keys work's answer
    const a = all(all(main, "div.covernote")[0] || main, "a");
    if (a.length !== 1 || a[0].getAttribute("href") !== "/keys/how" || textOf(a[0]) !== GUIDE) missing.push(`${name}: "${h1}" the link`);
  }
  return { shown, heads, missing };
}

test("the validator's page says it in every state that shows the validator, as shipped", () => {
  const { shown, heads, missing } = walk();
  assert.ok(shown > 20, `${shown} states shown`);
  assert.ok(![...heads].some((x) => /^Authorize your key for the chain\.$/.test(x)), "no signing screen as shipped");
  assert.deepEqual(missing, []);
});

// Before rule version 12 the rules don't choose the validator: where the
// page knows the chain it says the auditor's words, as the rules screens do
// (chain.js validatorCover).
test("before rule version 12 the validator's page and the grant page say the words that hold then", async () => {
  const { shown, missing } = walk(11);
  assert.ok(shown > 20, `${shown} states shown`);
  assert.deepEqual(missing, []);
  assert.equal(C.validatorCover({ rule_version: 11 }), BEFORE_SEAT);
  assert.equal(C.validatorCover({ rule_version: 12 }), COVER);
  assert.equal(C.validatorCover(null), BEFORE_SEAT, "unknown: the words that hold before 12, as the rules screens");
  const G = await import("../assets/grant.js");
  const F2 = await import("./fixtures.mjs");
  store.clear();
  const st = F2.status({ today: 20790, history: "NONE", peers: 3, cycles: [F2.rec(20790, "OPEN")] });
  const S = F2.state(st, { grants: [] });
  S.chain = { ...(S.chain || {}), rule_version: 11 };
  S.gf = { phase: "review", account: F2.ACCOUNT, wallet: { info: { name: "MetaMask", icon: "" } }, acct: { address: F2.ACCOUNT, wallets: [F2.ACCOUNT, B1], tdh: 13843, tdh_source: "own", tdh_day: 20790, latest_grant: null }, verdict: "ok",
    draft: { typed: { message: { authVersion: "1", refBlockNumber: "26000000", keys: [{ pubkey: F2.PUB, share: "1" }] } }, digest: "0x" + "11".repeat(32) }, reply: null };
  S.grantPlan = { variant: "add", account: F2.ACCOUNT, keys: [[F2.KEY_ID, 1]], pubkeys: [F2.PUB] };
  assert.equal(textOf(all(G.grantPage(S, actions()).main, "p.coverline")[0]), BEFORE_SEAT);
});

test("with the wallet's chain signature on, the signing flow's screens say it too", () => {
  Q.setChainSigning(true);
  try {
    const { heads, missing } = walk();
    // the signing screens, which the shipped build never shows
    assert.ok([...heads].some((x) => /^Authorize your key for the chain\.$/.test(x)), [...heads].join(" | "));
    assert.deepEqual(missing, []);
  } finally {
    Q.setChainSigning(false);
  }
});
