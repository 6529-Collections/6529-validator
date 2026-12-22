// Release 0.31.1: a wallet that signs with a passkey can't be a shared
// wallet's member or recovery person. A shared wallet's requests are
// signed here in a browser wallet (cosign.js), so its passkey could never
// approve. The member field asks the chain whether the wallet has the
// Wallet tab's wallet rules (GET /wallets/{W}, signed by passkeys and a
// recovery code) and refuses it in these words, typed, pasted, or already
// in the rules being changed; the page then builds no POLICY_SET or
// SHARED_CREATE and offers none. A wallet with no such rules (a browser
// wallet's) is taken as before.
//
//   node --test crates/node-ui/tools/sharedpasskey311.test.mjs
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs it against another
// release's page: against 0.31.0's, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const RL = await import(DIR + "rules.js");

// The words of 2 Dec, one text for a passkey wallet
// and a MetaMask wallet protected on 6529, which the page can't tell apart.
const WORDS = "This wallet has its own approval rules on 6529, so it can't approve for a shared wallet yet and can't be a member. Choose a wallet without its own rules, such as one a wallet app in your browser holds alone.";
const PERSON = "This wallet has its own approval rules on 6529, so it can't approve for a shared wallet yet and can't be the recovery person. Choose a wallet without its own rules, such as one a wallet app in your browser holds alone.";
const NET = "0x" + "4e".repeat(32);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0x3c9e0000000000000000000000000000000071d4";
const PK = "0x9d1e00000000000000000000000000000000b7a5"; // a Wallet tab wallet
const QUIET = "0x4b1d0000000000000000000000000000000077c3"; // a 404 that isn't the route's "no rules"
const SH = "0x" + "5e".repeat(32);
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
const lc = (x) => String(x).toLowerCase();
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// The node: every wallet has signed on the chain; PK has the Wallet tab's
// wallet rules (a passkey and a recovery code), the others none (404).
function serve() {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const ok = (data) => ({ ok: true, status: 200, json: async () => ({ read: {}, data }) });
    const no = { ok: false, status: 404, json: async () => ({ read: {}, error: { code: "not_found", message: "not found" } }) };
    const noRules = { ok: false, status: 404, json: async () => ({ read: {}, error: { code: "no_rules", message: "this wallet has no rules; its own key signs" } }) };
    let m;
    if ((m = /^\/api\/v1\/chain\/id\/policy\/wallet\/(0x[0-9a-f]{40})\?at=head$/.exec(path))) return ok({ wallet: m[1], proven: true, boundTo: null });
    if ((m = /^\/api\/v1\/chain\/id\/wallets\/(0x[0-9a-f]{40})\?at=head$/.exec(path))) {
      if (m[1] === PK) return ok({ wallet: PK, balance: "0", policy: { version: 2, members: [{ index: 0, kind: 1, kindName: "wallet", id: "0x" + "0".repeat(24) + PK.slice(2), address: PK }, { index: 1, kind: 1, kindName: "wallet", id: "0x" + "0".repeat(24) + "b".repeat(40), address: "0x" + "b".repeat(40) }] } });
      return m[1] === QUIET ? no : noRules;
    }
    if (path === `/api/v1/chain/id/identities/by-wallet/${A1}?at=head`) return ok({ principalId: P, handle: "sample_holder", wallets: [A1] });
    if (path === "/api/v1/chain/id/draft") return { ok: false, status: 503, json: async () => ({ read: {}, error: { code: "unavailable", message: "later" } }) };
    return no;
  };
  return sent;
}
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method }) => { w.calls.push(method); return method === "eth_requestAccounts" ? [w.account] : "0x" + "ab".repeat(65); } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const OPS9 = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE", "IDENTITY_JOIN", "IDENTITY_REMOVE"].map((name) => ({ name })) };
const actions = () => ({ went: null, rerender() {}, go(p) { this.went = p; }, flash() {} });
function screenAt(path, rv = { shared: {}, wallets: {} }) {
  store.clear();
  const S = { path, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: A1 }, now: () => NOW / 1000, idv: { ops: OPS9, tx: {} }, rulesPreMs: 0, rv };
  S.rf = { wallet: wallet(A1), account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path };
  return S;
}
// Types or pastes `text` into member row `i`, as the browser's input event.
function type(S, A, i, text) {
  const input = all(RL.rulesPage(S, A).main, "input").find((x) => x.getAttribute("aria-label") === `Member ${i + 1}`);
  for (const f of input.listeners.input) f({ target: { value: text } });
}
const drafts = (sent) => sent.filter(([p]) => p === "/api/v1/chain/id/draft");
const signable = (S, A) => all(RL.rulesPage(S, A).main, "button").some((b) => /^Sign with/.test(textOf(b).trim()) && !b.hasAttribute("disabled"));

test("must fail on 0.31.0: a passkey wallet typed as a member is refused in these words, and nothing is built", async () => {
  const sent = serve();
  const S = screenAt("/shared/create");
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, 1, B1);
  type(S, A, 2, PK);
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.ok(t.includes(WORDS), t);
  assert.equal(t.split(WORDS).length - 1, 1, "once, on the passkey wallet's row");
  await settle();
  assert.equal(drafts(sent).length, 0, "no SHARED_CREATE drafted");
  assert.ok(!signable(S, A), "nothing offered to sign");
});

test("must fail on 0.31.0: a pasted address, spaces and line breaks in it, is refused the same way", async () => {
  const sent = serve();
  const S = screenAt("/shared/create");
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, 1, B1);
  type(S, A, 2, ` ${PK.slice(0, 22)}\n${PK.slice(22)} `);
  RL.rulesPage(S, A);
  await settle();
  assert.equal(S.rf.form.rows[2], PK);
  assert.ok(textOf(RL.rulesPage(S, A).main).includes(WORDS));
  await settle();
  assert.equal(drafts(sent).length, 0);
});

test("control, 0.31.0 took it too: browser-wallet members are taken, and the shared wallet is drafted", async () => {
  const sent = serve();
  const S = screenAt("/shared/create");
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, 1, B1);
  type(S, A, 2, C1);
  RL.rulesPage(S, A);
  await settle();
  assert.ok(!textOf(RL.rulesPage(S, A).main).includes("passkey"));
  await settle();
  assert.ok(drafts(sent).length >= 1, "SHARED_CREATE drafted");
  assert.equal(drafts(sent).at(-1)[1].opType, "SHARED_CREATE");
  assert.deepEqual(drafts(sent).at(-1)[1].body.members.map((m) => "0x" + lc(m.id).slice(-40)), [A1, B1, C1]);
});

test("must fail on 0.31.0: changing a shared wallet's rules refuses a passkey wallet already among its members", async () => {
  const sent = serve();
  const acct = { account: SH, kind: "shared", status: "active", seq: "0", balance: { available: "0" },
    policy: { version: 1, members: [A1, B1, PK].map((address, index) => ({ index, address })), recovery: false, rules: ["money", "policy"].map((c) => ({ class: c, tree: RL.thresholdTree(2, 3) })) }, pending: null };
  const S = screenAt(`/shared/${SH}/rules`, { shared: { [SH]: acct }, wallets: {} });
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  assert.deepEqual(S.rf.form.rows, [A1, B1, PK], "the current members, prefilled");
  assert.ok(textOf(RL.rulesPage(S, A).main).includes(WORDS));
  await settle();
  assert.equal(drafts(sent).length, 0, "no POLICY_SET drafted");
  // removing it, the change is drafted
  S.rf.form.rows.splice(2, 1);
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  assert.ok(!textOf(RL.rulesPage(S, A).main).includes(WORDS));
  assert.ok(drafts(sent).length >= 1, "POLICY_SET drafted");
  assert.equal(drafts(sent).at(-1)[1].opType, "POLICY_SET");
});

test("must fail on 0.31.0: a passkey wallet can't be a shared wallet's recovery person either", async () => {
  const sent = serve();
  const S = screenAt("/shared/create");
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, 1, B1);
  type(S, A, 2, C1);
  S.rf.form.recoveryOn = true;
  S.rf.form.person = PK;
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.ok(t.includes(PERSON), t);
  await settle();
  assert.ok(drafts(sent).every(([, b]) => !b.body.members.some((m) => lc(m.id).endsWith(PK.slice(2)))), "no draft names it");
});

test("must fail on 0.31.0: the words are exactly these, and say nothing of when", () => {
  assert.equal(RL.PASSKEY_MEMBER_WORDS, WORDS);
  assert.equal(RL.PASSKEY_PERSON_WORDS, PERSON);
  for (const w of [WORDS, PERSON]) assert.doesNotMatch(w, /soon|later|0\.31|next release|for now|until/i);
});

test("must fail on 0.31.0: only the route's own 'no rules' answer lets a wallet in; any other 404 blocks", async () => {
  const sent = serve();
  const S = screenAt("/shared/create");
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, 1, B1);
  type(S, A, 2, QUIET);
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.ok(t.includes("This validator didn't say how this wallet signs."), t);
  await settle();
  assert.equal(drafts(sent).length, 0, "nothing drafted while it's unknown");
});

// ---------------------------------------------------------------- members this browser doesn't know
const UNSEEN = "Your validator lists this wallet as a member, but this browser has no record of it. Check the address with the other members before you sign.";
const UNSEEN_P = "Your validator lists this wallet as the recovery person, but this browser has no record of it. Check the address with the other members before you sign.";
function sharedRules(members, person = null) {
  const signers = members.filter((a) => a !== person);
  return { account: SH, kind: "shared", status: "active", seq: "0", balance: { available: "0" },
    policy: { version: 1, members: members.map((address, index) => ({ index, address })), recovery: !!person,
      rules: [...["money", "policy"].map((c) => ({ class: c, tree: RL.thresholdTree(2, signers.length) })), ...(person ? [{ class: "recovery", tree: { op: "member", member: members.indexOf(person) } }] : [])] }, pending: null };
}
test("must fail on 0.31.0: changing a shared wallet's rules flags a member the read names that this browser doesn't know", async () => {
  const sent = serve();
  const S = screenAt(`/shared/${SH}/rules`, { shared: { [SH]: sharedRules([A1, B1, C1]) }, wallets: {} });
  // this browser signed the shared wallet's rules with A1 and B1
  RL.rememberSharedMembers(SH, [A1, B1]);
  assert.deepEqual(RL.knownSharedMembers(SH), [A1, B1]);
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.equal(t.split(UNSEEN).length - 1, 1, "one member flagged");
  assert.ok(t.indexOf(UNSEEN) > t.indexOf("Remove member 3") || t.includes(UNSEEN), t);
  const rows = all(RL.rulesPage(S, A).main, ".rulerow").map((r) => [all(r, "input")[0] && all(r, "input")[0].getAttribute("value"), textOf(r).includes(UNSEEN)]);
  assert.deepEqual(rows.filter(([, f]) => f).map(([a]) => a), [C1], "the flag is on C1's row");
  // a flag, not a refusal: the change is still drafted for the members to check
  await settle();
  assert.ok(drafts(sent).length >= 1);
});

test("must fail on 0.31.0: with no record of the shared wallet, every member and the recovery person the read names are flagged", async () => {
  serve();
  const S = screenAt(`/shared/${SH}/rules`, { shared: { [SH]: sharedRules([A1, B1, C1], C1) }, wallets: {} });
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.equal(t.split(UNSEEN).length - 1, 2, "both signers flagged");
  assert.equal(t.split(UNSEEN_P).length - 1, 1, "the recovery person flagged");
  // a member typed here is the person's own: not flagged
  all(RL.rulesPage(S, A).main, "button").find((x) => textOf(x).trim() === "Add a member").click();
  type(S, A, 2, "0x" + "4d".repeat(20));
  RL.rulesPage(S, A);
  await settle();
  assert.equal(textOf(RL.rulesPage(S, A).main).split(UNSEEN).length - 1, 2);
});

test("must fail on 0.31.0: the members this browser knows are kept per shared wallet, and only addresses", () => {
  store.clear();
  const OTHER = "0x" + "77".repeat(32);
  RL.rememberSharedMembers(SH, [A1, "not an address", B1]);
  RL.rememberSharedMembers(SH, [C1, A1]);
  RL.rememberSharedMembers(OTHER, [C1]);
  assert.deepEqual(RL.knownSharedMembers(SH), [A1, B1, C1]);
  assert.deepEqual(RL.knownSharedMembers(OTHER), [C1]);
  assert.deepEqual(RL.knownSharedMembers("0x" + "88".repeat(32)), []);
  RL.rememberSharedMembers("not an id", [A1]);
  assert.equal(Object.keys(JSON.parse(window.localStorage.getItem("validator.shared.members"))).length, 2);
});
