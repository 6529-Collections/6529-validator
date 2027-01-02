// Rule version 8's handles (0.29.1, assets/
// identity.js): an identity is created without a handle, and claims one
// after, when the chain allows it. GET identities/{p} says so in
// handleClaim (eligible, seasonedTdh, minTdh, nextClaimAt, shortNamesOpen,
// reason); GET handles/{h}?for= adds `claimable`; a draft may carry
// handleClaimTdh. With no such field every screen is as before. Every
// wallet, handle and figure is made up.
//
//   node --test crates/node-ui/tools/handles29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

installDom();
const X = await import("../assets/identity.js");
const C = await import("../assets/chain.js");
const L = await import("../assets/lib.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ASSET = "0x" + "80".repeat(32);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
const DAY = 86400000;
const settle = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));

// ---------------------------------------------------------------- the node's draft
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function draftOf(req, o = {}) {
  const spec = X.OPS[req.opType];
  const now = o.now || NOW;
  const header = { ruleVersion: o.rv || 7, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(now - 60000), expiresAt: String(now + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.maxFee || "640000000000000000", maxWork: o.maxWork || "185300", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^uint\d+$/.test(t) ? (SMALL(t) ? Number(req.body[n]) : String(req.body[n])) : t === "string" ? String(req.body[n] ?? "") : t === "bytes16" && req.body[n] == null ? "0x" + "0".repeat(32) : String(req.body[n] ?? "").toLowerCase()]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  const d = { txId: C.eip712Digest(typedData), typedData, unsigned: "0x01", fee: { maxWork: header.maxWork, worst: o.worst || "284000000000000000", maxFee: header.maxFee, sizeBytes: 412 } };
  if (o.feePayer !== undefined) d.feePayer = o.feePayer;
  return d;
}
let sent = [];
let reply = {};
function serve(extra = {}) {
  sent = [];
  reply = { [`/api/v1/chain/account/${ME}`]: () => [200, { available: "5000000000000000000" }], [`/api/v1/chain/account/${P}`]: () => [200, { available: "3200000000000000000" }], ...extra };
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);

// ---------------------------------------------------------------- the identity's screens
const CHAIN = (rv) => ({ state: "live", rule_version: rv, network_id: NET, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true } });
const OPS = (rv) => ({ ruleVersion: rv, currencyAsset: ASSET, rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET"].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: null, anchor: ME, primary: ME, wallets: [ME, W2, W3], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 1, raw: "240", rep: "0", tdh: "240", tdhDay: 20777 }, ...o });
// handleClaim as the node builds it: decimal strings for TDH, ms or null
const CLAIM = (o = {}) => ({ eligible: true, seasonedTdh: "2400", minTdh: "1000", nextClaimAt: null, shortNamesOpen: false, reason: null, ...o });
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method }) => { w.calls.push([method]); if (method === "eth_requestAccounts") return [w.account]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(rv, o = {}) {
  return { idPreMs: 0, path: o.path || "/identity", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN(rv), chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: OPS(rv), membership: MB, mine: "mine" in o ? o.mine : ID(), mineFor: ME, balance: { available: "3200000000000000000" }, tx: o.tx || {} },
    idf: flowOf({ wallet: wallet(ME), account: ME, form: o.form || {}, ask: o.ask || {}, draft: o.draft || null }) };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const signBtn = (S) => all(view(S).main, "button").find((x) => /Sign with MetaMask/.test(textOf(x)));
const signOff = (S) => { const b = signBtn(S); return !b || b.hasAttribute("disabled"); };
const inputs = (S) => all(view(S).main, "input");
const hrefs = (S) => all(view(S).main, "a").map((a) => a.getAttribute("href"));

const LEVEL = (o = {}) => ({
  eligible: true, level: 6, minLevel: 6, testEligible: true, testPrefix: "t-", testDisplayPrefix: "T-",
  testMinSuffix: 8, testMaxSuffix: 13, claimWaitDays: 7, seasonedTdh: null, minTdh: null,
  nextClaimAt: null, shortNamesOpen: false, reason: null, ...o,
});
const LOW = LEVEL({ eligible: false, level: 0, reason: "level" });
const TEST = "t-test_123";
const shown = "T-test_123";
const claimPath = "/identity/handle";
const lookup = (hd) => `/api/v1/chain/id/handles/${hd}?at=head&for=${P}`;
const claim = (hd, hc, opts = {}) => state(21, { path: claimPath, form: { handle: hd }, mine: ID({ handleClaim: hc, ...opts }) });
// The fake node's first response is immediate. The form queues its exact
// draft with setTimeout(idPreMs), even when the test's idPreMs is zero.
// Drain that timer before replacing the fake node for the next fixture.
const drainDraft = () => new Promise((resolve) => setTimeout(resolve, 0));
const answered = async (S) => { view(S); await settle(); view(S); await drainDraft(); return words(S); };

test("the next-slot rules open test claims at Level 0 without changing ordinary names or old slots", async () => {
  const free = { available: true, status: "free", claimable: true, handleClaim: LEVEL() };
  serve({
    [lookup(TEST)]: () => [200, { data: free }],
    [lookup("test_123")]: () => [200, { data: free }],
    "/api/v1/chain/id/draft": (b) => [200, { data: draftOf(b, { rv: 21 }) }],
  });
  const before = state(20, { path: claimPath, mine: ID({ handleClaim: CLAIM() }), form: { handle: shown } });
  assert.ok(signOff(before));
  assert.doesNotMatch(words(before), /Level 6|8–13/);
  await settle();
  assert.ok(!sent.some(([url]) => url === lookup(TEST)));
  assert.ok(!drafts().some((d) => d.body.handle === TEST));
  const mine = state(21, { mine: ID({ handleClaim: LOW }) });
  assert.ok(hrefs(mine).includes(claimPath));
  const after = claim(shown, LOW);
  const page = await answered(after);
  assert.match(page, /Level 0.*T-.*8–13.*Level 6.*REP.*TDH/);
  assert.match(page, /7 days/);
  assert.doesNotMatch(page, /eligible TDH|30 daily|level_unchecked/);
  assert.ok(page.includes("T-test_123 is available."));
  assert.ok(page.includes("This identity takes the handle T-test_123."));
  assert.ok(page.includes("handle t-test_123"), "the wallet's exact lowercase field");
  assert.ok(page.includes("$fake6529"));
  assert.equal(signOff(after), false);
  assert.deepEqual(drafts().at(-1).body, { handle: TEST, expectedCurrent: "" });
  assert.ok(sent.some(([url]) => url === lookup(TEST)));
  assert.ok(!sent.some(([url]) => url === lookup("test_123")));
  assert.equal(after.idf.wallet.calls.length, 0, "no signature for a preview");
  const low = claim("test_123", LEVEL({ eligible: false, reason: "level", level: 5 }));
  assert.match(words(low), /Level 6/);
  assert.ok(signOff(low));
  const six = claim("test_123", LEVEL(), { handle: TEST });
  const rename = await answered(six);
  assert.match(rename, /T-test_123 becomes test_123\./);
  assert.match(rename, /expectedCurrent t-test_123/);
  assert.equal(signOff(six), false);
  assert.deepEqual(drafts().at(-1).body, { handle: "test_123", expectedCurrent: TEST });
  assert.ok(signOff(claim("four", LEVEL())));
  await drainDraft();
  assert.equal(six.idf.wallet.calls.length, 0);
});

test("test claim syntax preserves exactly one prefix and 8 to 13 lower ASCII suffix characters", async () => {
  serve();
  for (const name of ["T-1234567", "T-12345678901234", "T-Abcdefgh", "t-Kelvin22", "t-Kelvin22", "t-abc–defg", "t-t-abcdef", "T-abc def7", " T-abcdefgh", "t-abcdefgh ", "@" + shown]) {
    const S = claim(name, LOW);
    assert.ok(signOff(S), name);
    assert.equal(inputs(S)[0].hasAttribute("maxlength"), false, "never truncate a longer paste into a different valid name");
  }
  await settle();
  assert.ok(!sent.some(([url]) => url.includes("/handles/")));
  assert.ok(drafts().length > 0);
  for (const d of drafts()) assert.equal(d.body.handle, "t-fee_check");
  for (const hd of [TEST, "t-1234567890123", "t-________"]) {
    assert.equal(C.displayHandle(hd), "T-" + hd.slice(2));
    assert.equal(C.lookupHandle("@" + C.displayHandle(hd)), hd);
    assert.equal(C.lookupHandle(hd, false), null);
    const S = claim(C.displayHandle(hd), LOW);
    serve({ [lookup(hd)]: () => [200, { data: { available: true, claimable: true, handleClaim: LEVEL() } }] });
    await answered(S);
    assert.equal(signOff(S), false);
  }
});

test("the node can refuse a name or leave the check incomplete, even with an eligible identity", async () => {
  for (const data of [
    { available: true, claimable: false, handleClaim: LOW },
    { available: true, claimable: true, handleClaim: LOW },
    { handle: "test_123", available: true, claimable: true, handleClaim: LEVEL() },
    { valid: false, available: true, claimable: true, handleClaim: LEVEL() },
    { available: true },
    { available: false, status: "reserved" },
    { available: false, status: "claimed" },
  ]) {
    serve({ [lookup(TEST)]: () => [200, { data }] });
    const S = claim(shown, LOW);
    assert.doesNotMatch(await answered(S), /is available\./);
    assert.ok(signOff(S));
  }
  serve();
  const stale = claim(shown, CLAIM());
  await answered(stale);
  assert.ok(signOff(stale));
  assert.ok(!sent.some(([url]) => url === lookup(TEST)));
});

test("a seven-day wait covers both namespaces and an unchecked Level only affects regular claims", () => {
  const at = NOW + DAY * 7;
  const waiting = LEVEL({ eligible: false, testEligible: false, reason: "wait", nextClaimAt: at });
  for (const [hd, current] of [["northlight", TEST], [TEST, "northlight"]]) {
    const S = claim(hd, waiting, { handle: current });
    assert.ok(signOff(S));
    assert.match(words(S), /7 days/);
    assert.ok(words(S).includes(L.whenHere(at / 1000).replace(/\u00a0/g, " ")));
    assert.doesNotMatch(words(S), /30 days|enough TDH/);
    assert.equal(inputs(S).length, 0);
  }
  const unknown = LEVEL({ level: null, reason: "level_unchecked" });
  assert.match(words(claim("northlight", unknown)), /can't check Level.*fee is paid either way/);
  assert.doesNotMatch(words(claim(TEST, unknown)), /can't check Level/);
  const said = (message, ruleVersion) => X.refusalWords({ status: 400, data: { error: { message } } }, { ruleVersion });
  assert.match(said("0x2131 HANDLE_CLAIM_WAIT", 20), /30 days/);
  assert.match(said("0x2131 HANDLE_CLAIM_WAIT", 21), /7 days/);
  assert.match(said("0x2133 HANDLE_LEVEL_LOW", 21), /Level 6/);
  assert.match(X.resultWords("HANDLE_CLAIM_WAIT", null, 21), /7 days/);
  assert.doesNotMatch(said("0x2131 HANDLE_CLAIM_WAIT", null), /days/);
});

test("a failed claim receipt never guesses a wait from today's rules", () => {
  const id = "0x" + "7e".repeat(32);
  const tx = { [id]: { txId: id, status: "failed", height: 57851, result: { name: "HANDLE_CLAIM_WAIT", feePaid: "284000000000000000" } } };
  const S = state(21, { path: "/identity/tx/" + id, tx });
  const receipt = words(S);
  assert.match(receipt, /You can claim a handle later\./);
  assert.doesNotMatch(receipt, /7 days|30 days/);
});

test("releasing and taking back a test name use the separate 30-day reservation during a rename wait", async () => {
  serve({ "/api/v1/chain/id/draft": (b) => [200, { data: draftOf(b, { rv: 21 }) }] });
  const visit = (route, takeBack, confirm) => {
    const mine = ID({ handle: TEST, takeBack, handleClaim: LEVEL({ eligible: false, testEligible: false, reason: "wait", nextClaimAt: NOW + 7 * DAY }) });
    const S = state(21, { path: claimPath + route, mine, form: { release: { confirm } } });
    S.idv.ops.ops.push({ name: "HANDLE_RELEASE" });
    return S;
  };
  assert.ok(signOff(visit("/release", null, "test_123")));
  const release = visit("/release", null, shown);
  const page = await answered(release);
  assert.ok(page.includes(shown + " leaves your identity."));
  assert.ok(page.includes(L.whenHere((NOW + 30 * DAY) / 1000).replace(/\u00a0/g, " ")));
  assert.equal(signOff(release), false);
  assert.deepEqual(drafts().at(-1).body, { expectedCurrent: TEST });
  const takeBack = { handle: "t-previous", reservedUntil: NOW + 29 * DAY };
  const active = visit("/back", takeBack);
  const back = await answered(active);
  assert.match(back, /T-test_123 becomes T-previous again\./);
  assert.match(back, /30 days/);
  assert.equal(signOff(active), false);
  assert.deepEqual(drafts().at(-1).body, { handle: takeBack.handle, expectedCurrent: TEST });
  assert.ok(signOff(visit("/back", { ...takeBack, reservedUntil: NOW })));
  assert.deepEqual([release.idf.wallet.calls, active.idf.wallet.calls], [[], []]);
});

test("identity search, recovery, sponsorship and batch payments keep both namespaces distinct", async () => {
  const B = await import("../assets/batch.js");
  const W = await import("../assets/wallet.js");
  const SP = await import("../assets/sponsor.js");
  const typed = "@" + shown;
  assert.equal(X.targetOf(typed).key, TEST);
  assert.equal(X.targetOf("test_123").key, "test_123");
  assert.deepEqual(W.whoOf(typed), { handle: TEST });
  assert.equal(W.whoOf(typed, false), null);
  const other = ID({ handle: TEST, primary: W2 });
  const sponsor = SP.beneficiary(typed, W3, (key) => key === "h:" + TEST && other);
  assert.equal(sponsor.member.value, P);
  assert.ok(sponsor.words.includes(typed));
  assert.ok(SP.beneficiary(typed, W3, () => ID({ handle: "test_123" })).why);
  const result = B.recipientOf(typed, (key) => key === TEST && other);
  assert.equal(result.to, W2);
  assert.equal(result.via.handle, TEST);
  assert.ok(B.recipientOf(typed, () => other, false).why);
  assert.ok(B.recipientOf(typed, () => ({ ...other, handle: "test_123" })).why);
  assert.ok(B.recipientOf(typed, () => ({ ...other, wallets: [ME] })).why);
  for (const suffix of ["test_123", "@" + "test_123"]) {
    assert.ok(B.recipientOf(suffix, () => other).why);
    assert.ok(SP.beneficiary(suffix, W3, () => other).why);
    assert.equal(B.recipientOf(suffix, () => ({ ...other, handle: "test_123" })).to, W2);
  }
  assert.equal(B.recipientOf(TEST, () => other).to, W2);
  assert.equal(SP.beneficiary(P, W3, () => other).member.value, P);
  assert.equal(C.matchesHandle(P, other), true);
  assert.equal(C.paymentAddress("test_123", { primary: W2 }), W2);
  assert.equal(C.paymentAddress(TEST, { primary: W2, wallets: [W2] }), null);
});

test("every language preserves both name formats, the qualifying levels and the shared wait", async () => {
  const { languages } = await import("../assets/language-list.js");
  const { useLanguage, language } = await import("../assets/language.js");
  const { readFileSync } = await import("node:fs");
  const catalog = (path) => JSON.parse(readFileSync(new URL(".." + path, import.meta.url), "utf8"));
  try {
    for (const tag of Object.keys(languages)) {
      await useLanguage(tag, [], catalog);
      assert.equal(language().locale, tag);
      const what = C.handleOptions(LOW);
      for (const part of ["0", "T-", "8–13", "6", "REP + TDH", "5–15", "a–z, 0–9, _"]) assert.ok(what.includes(part), tag + " " + what);
      assert.match(C.handleWait(LOW.claimWaitDays), /7/, tag);
      assert.equal(C.lookupHandle("@" + shown), TEST);
      assert.equal(C.displayHandle(TEST), shown);
    }
  } finally {
    await useLanguage("en-US", [], catalog);
  }
});

test("a test handle and its predecessor must both match the exact wallet draft", () => {
  const body = { handle: TEST, expectedCurrent: "t-previous" };
  const d = draftOf({ opType: "HANDLE_CLAIM", principal: P, signer: ME, body }, { rv: 21 });
  const check = (asked) => X.checkIdentityDraft(d.typedData, { op: "HANDLE_CLAIM", body: asked, principal: P, signer: ME, networkId: NET, txId: d.txId, now: NOW });
  assert.deepEqual(check(body), []);
  for (const changed of [{ handle: shown }, { handle: "test_123" }, { expectedCurrent: "previous" }, { expectedCurrent: "T-previous" }]) assert.ok(check({ ...body, ...changed }).length);
});

test("one helper tells rule version 8: GET /chain's rule_version", () => {
  assert.equal(C.rulesV8({ rule_version: 8 }), true);
  assert.equal(C.rulesV8({ rule_version: 9 }), true);
  assert.equal(C.rulesV8({ rule_version: 7 }), false);
  assert.equal(C.rulesV8(null), false);
});

test("Create an identity: from rule version 8 without a handle, and the plain word that one comes later", async () => {
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { rv: 8 }) }] });
  const S = state(8, { mine: null, path: "/identity/create" });
  const t = words(S);
  assert.match(t, /^Create an identity\. ?It starts without a handle\. You can claim a handle later\./);
  assert.equal(inputs(S).length, 0, "no handle field");
  await settle();
  view(S);
  await settle();
  assert.equal(signOff(S), false, "nothing to fill in, so Sign once the draft is checked");
  // the chain refuses a handle at creation (0x010D, field 2): the request carries none
  assert.ok(drafts().length >= 1);
  for (const d of drafts()) assert.equal(d.body.handle, "", JSON.stringify(d.body));
  // before rule version 8: the optional handle as before
  const seven = state(7, { mine: null, path: "/identity/create" });
  assert.match(words(seven), /^Create an identity\. ?The identity's balance starts at 0\./);
  assert.equal(inputs(seven).length, 1);
  assert.match(words(seven), /Handle ?Optional/);
});

test("a created identity's page: the way to claim a handle, and that it can come later", () => {
  const id = "0x" + "c4".repeat(32);
  const rec = { op: "IDENTITY_CREATE", what: "", payer: "wallet" };
  const at = (rv, status) => {
    const S = state(rv, { path: `/identity/tx/${id}`, tx: { [id]: { txId: id, status, height: 900, result: status === "pending" ? null : { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } } } });
    X.rememberChange(S, id, rec);
    return S;
  };
  const done = at(8, "final");
  assert.match(words(done), /^Identity created\. ?It has no handle yet\. You can claim a handle later\. ?Claim a handle/);
  assert.ok(hrefs(done).includes("/identity/handle"));
  // done once in a block: the way to claim one then too, with the note
  // until it is final; not before rule version 8
  assert.match(words(at(8, "in_block")), /^Identity created\. ?Final in a few minutes\. It has no handle yet\. You can claim a handle later\. ?Claim a handle/);
  assert.doesNotMatch(words(at(8, "pending")), /no handle yet/);
  assert.doesNotMatch(words(at(7, "final")), /no handle yet/);
});

test("Claim a handle: shut, in plain words and with Sign off, while the chain doesn't allow a claim", () => {
  const at = (hc, o = {}) => state(8, { path: "/identity/handle", mine: ID({ handleClaim: hc, ...o }) });
  // The threshold applies to the eligible total. Each new wallet has its own wait.
  const tdh = at(CLAIM({ eligible: false, reason: "tdh", seasonedTdh: "240.5" }));
  assert.match(words(tdh), /You need 1,000 eligible TDH for a handle\. You have 240 eligible TDH\. A newly linked wallet counts after 30 daily TDH updates\. Wallets imported with your identity count immediately\. You can claim a handle later\./);
  const noTotal = X.claimWhy(CLAIM({ eligible: false, reason: "tdh", minTdh: "2500", seasonedTdh: null }));
  assert.match(noTotal, /You need 2,500 eligible TDH/);
  assert.doesNotMatch(noTotal, /You have/);
  assert.equal(inputs(tdh).length, 0, "nothing to type");
  assert.ok(signOff(tdh));
  // one change per 30 days: the day the next one can be
  const next = NOW + 12 * DAY;
  const wait = at(CLAIM({ eligible: false, reason: "wait", nextClaimAt: next }), { handle: "sample_holder" });
  assert.ok(words(wait).includes(`One handle change per 30 days. Your wait ends on ${L.dayDate(Math.floor(next / DAY))}. You still need enough TDH.`));
  assert.equal(X.claimWhy({ eligible: false, reason: "wait" }), "One handle change per 30 days. You still need enough TDH.");
  assert.ok(signOff(wait));
  // a reason this release doesn't know: still shut, and still later
  assert.match(words(at(CLAIM({ eligible: false, reason: "other" }))), /This identity can't claim a handle now\. You can claim a handle later\./);
  // the refusals the draft can carry, in the same words
  const said = (code) => X.refusalWords({ status: 400, data: { error: { message: `${code} detail` } } });
  assert.equal(said("0x2130 HANDLE_TOO_SHORT"), "Short handles open later.");
  assert.equal(said("0x2131 HANDLE_CLAIM_WAIT"), "One handle change per 30 days.");
  assert.equal(said("0x2132 HANDLE_TDH_LOW"), "You need 1,000 eligible TDH for a handle. A newly linked wallet counts after 30 daily TDH updates.");
});

test("Identity: the way to Claim a handle only while the chain allows a claim; else, with none yet, that it comes later", () => {
  const shut = state(8, { mine: ID({ handleClaim: CLAIM({ eligible: false, reason: "tdh" }) }) });
  assert.ok(!hrefs(shut).includes("/identity/handle"));
  assert.match(words(shut), /You can claim a handle later\./);
  const open = state(8, { mine: ID({ handleClaim: CLAIM() }) });
  assert.ok(hrefs(open).includes("/identity/handle"));
  assert.match(words(open), /Claim a handle/);
  // a handle already, waiting out its 30 days: no way to change it now, no line
  const waiting = state(8, { mine: ID({ handle: "sample_holder", handleClaim: CLAIM({ eligible: false, reason: "wait", nextClaimAt: NOW + DAY }) }) });
  assert.ok(!hrefs(waiting).includes("/identity/handle"));
  assert.doesNotMatch(words(waiting), /Change your handle|claim a handle later/);
});

test("short handles: open later, said in the lede and as typed; claimable decides, for this identity", async () => {
  const at = (hd, ask = {}, hc = CLAIM()) => state(8, { path: "/identity/handle", mine: ID({ handleClaim: hc }), form: { handle: hd }, ask: known(ask) });
  assert.match(words(at("")), /^Claim a handle\. ?5 to 15 lowercase letters, digits or underscores\. Short handles open later\./);
  const four = at("abcd");
  assert.match(words(four), /Short handles open later\. Use 5 to 15 characters for now\./);
  assert.ok(signOff(four));
  // the node says the name is free but this identity can't take it now
  const no = at("sample_name", { "h:sample_name": { available: true, status: "free", claimable: false, handleClaim: CLAIM({ eligible: false, reason: "wait", nextClaimAt: NOW + DAY }) } });
  assert.match(words(no), /One handle change per 30 days\./);
  assert.doesNotMatch(words(no), /is available/);
  // the node's short reason, from its own check
  assert.match(words(at("abcde", { "h:abcde": { available: true, claimable: false, handleClaim: CLAIM({ reason: "short" }) } })), /Short handles open later\./);
  // claimable: available and allowed
  assert.match(words(at("sample_name", { "h:sample_name": { available: true, status: "free", claimable: true, handleClaim: CLAIM() } })), /sample_name is available\./);
  // asked for this identity
  serve();
  const asked = at("sample_other");
  view(asked); await settle();
  assert.ok(sent.some(([p]) => p === `/api/v1/chain/id/handles/sample_other?at=head&for=${P}`), JSON.stringify(sent.map(([p]) => p)));
  // short handles open: 3 to 15 again
  assert.match(words(at("", {}, CLAIM({ shortNamesOpen: true }))), /^Claim a handle\. ?3 to 15 lowercase letters, digits or underscores\./);
});

test("TDH the node can't check now: the chain checks it when the claim runs, said before Sign", () => {
  const unchecked = state(8, { path: "/identity/handle", mine: ID({ handleClaim: CLAIM({ reason: "tdh_unchecked", seasonedTdh: "0" }) }), form: { handle: "sample_name" }, ask: known({ "h:sample_name": { available: true, claimable: true } }) });
  assert.match(words(unchecked), /This validator can't check TDH now\. The chain checks it when the claim runs, and the fee is paid either way\./);
  // the draft's own word, as the node gives it
  const S = state(8, { path: "/identity/handle", mine: ID({ handleClaim: CLAIM() }), form: { handle: "sample_name" }, ask: known({ "h:sample_name": { available: true, claimable: true } }) });
  S.idf.pre = { key: "x", state: "ok", maxFee: "640000000000000000", worst: null, feePayer: null, claimTdh: "TDH checked when the transaction runs" };
  assert.match(words(S), /TDH checked when the transaction runs/);
});

test("the claim's fee is asked with a handle the chain takes: 5 to 15 characters, never a short one", async () => {
  assert.match(X.FEE_HANDLE, /^[a-z0-9_]{5,15}$/);
  for (const typed of ["", "ab", "abcd", "Not valid!"]) {
    serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { rv: 8 }) }] });
    const S = state(8, { path: "/identity/handle", mine: ID({ handleClaim: CLAIM() }), form: { handle: typed } });
    view(S); await settle(); view(S); await settle();
    const claims = drafts().filter((b) => b.opType === "HANDLE_CLAIM");
    assert.ok(claims.length >= 1, `the fee asked for ${JSON.stringify(typed)}`);
    for (const b of claims) assert.match(b.body.handle, /^[a-z0-9_]{5,15}$/, JSON.stringify(typed));
  }
});

test("no handleClaim from the node: every screen as before", async () => {
  // before rule version 8, nothing is asked and nothing is shut
  serve();
  const seven = state(7, { path: "/identity/handle", form: { handle: "sample_name" }, ask: known({ "h:sample_name": { available: true, status: "free" } }) });
  assert.match(words(seven), /^Claim a handle\. ?3 to 15 lowercase letters, digits or underscores\./);
  assert.match(words(seven), /sample_name is available\./);
  await settle();
  assert.ok(!sent.some(([p]) => p.startsWith(`/api/v1/chain/id/identities/${P}`)), "nothing asked before rule version 8");
  // rule version 8, the identity read without the field: asked once, and a node without it reads as before
  serve({ [`/api/v1/chain/id/identities/${P}?at=head`]: () => [200, { read: {}, data: ID() }] });
  const eight = state(8, { path: "/identity/handle", form: { handle: "sample_name" }, ask: known({ "h:sample_name": { available: true, status: "free" } }) });
  assert.match(words(eight), /Checking whether this identity can claim a handle now/);
  await settle();
  assert.match(words(eight), /sample_name is available\./);
  assert.equal(X.claimOf(eight, actions(), eight.idv.mine), null);
  assert.equal(X.claimWhy(null), null);
});
