// A change whose answer didn't arrive (the connection closed with no
// answer, a fetch that failed after the request went out, node-ui's 504)
// may have gone through. The page says "It may have gone through;
// checking.", finds out, and says what it found: never "That didn't work."
// for a grant the validator kept (the devnet's S10 H3: the grant was kept
// and published, and the client read zero bytes).
//
//   node --test crates/node-ui/tools/lost15.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, PUB, KEY_ID, rec, status, state, actions } from "./fixtures.mjs";

installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");
const P = await import("../assets/peers.js");

const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
const ok = (body) => ({ ok: true, status: 200, json: async () => body });
const refused = (status, error) => ({ ok: false, status, json: async () => ({ error }) });
// No answer: the connection closed after the request went out.
const dropped = () => { throw new TypeError("Failed to fetch"); };
// An answer cut short: a status line and no body.
const cut = () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError("Unexpected end of JSON input"); } });

// The node's answers, in turn; every request is kept.
let sent = [];
let answers = [];
globalThis.fetch = async (path, o = {}) => {
  const body = o.body ? JSON.parse(o.body) : null;
  sent.push([path, body]);
  const next = answers.length > 1 ? answers.shift() : answers[0];
  return next(path, body);
};
const answer = (...a) => { sent = []; answers = a; };

test("postJson: no answer, a cut answer and a 504 are lost answers; a refusal is not", async () => {
  for (const [what, a] of [["dropped", dropped], ["cut", cut]]) {
    answer(a);
    const e = await L.postJson("/api/v1/control", { command: "pause_signing" }).then(() => null, (x) => x);
    assert.ok(L.lostAnswer(e), what);
    assert.equal(e.message, L.LOST, what);
  }
  answer(() => ({ ok: false, status: 504, json: async () => ({ error: "The validator worked on this for 3 minutes without finishing, and it goes on by itself." }) }));
  const late = await L.postJson("/api/v1/control", { command: "pause_signing" }).then(() => null, (x) => x);
  assert.ok(L.lostAnswer(late));
  assert.equal(late.status, 504);
  assert.match(late.message, /^The validator worked on this for 3 minutes/);
  answer(() => refused(409, "Tor is still trying to connect."));
  const no = await L.postJson("/api/v1/control", { command: "connect_without_tor" }).then(() => null, (x) => x);
  assert.equal(L.lostAnswer(no), false);
  assert.equal(no.status, 409);
});

test("every control command but generate_key is sent again after a lost answer", () => {
  for (const c of ["submit_grant", "pause_signing", "resume_signing", "retire_key", "resume_key", "configure", "system_proxy", "connect_without_tor", "use_tor_here", "check_updates", "download_update", "cancel_download", "whats_new_seen", "auto_result_seen", "tor_speed_start", "tor_speed_cancel", "acknowledge", "draft_grant", "key_code"]) {
    assert.ok(L.safeAgain({ command: c }), c);
  }
  assert.equal(L.safeAgain({ command: "generate_key" }), false);
  assert.equal(L.safeAgain(null), false);
});

test("sendChecked: a grant whose answer didn't arrive is sent once more, and the node's answer says it was kept", async () => {
  answer(dropped, () => ok({ reply: "grant", grant_hash: "0x" + "ab".repeat(32), effective_from_day: 20761, already_submitted: true }));
  let said = 0;
  const r = await L.sendChecked({ command: "submit_grant", account: ACCOUNT, auth_version: 1, signature: "0x" + "5a".repeat(65) }, { checking: () => { said += 1; } });
  assert.equal(r.already_submitted, true);
  assert.equal(said, 1);
  assert.equal(sent.filter(([, b]) => b.command === "submit_grant").length, 2);
  assert.equal(L.CHECKING, "The validator's answer didn't arrive. It may have gone through; checking.");
});

test("sendChecked: no answer twice says the page can't tell; a refusal the second time is the refusal", async () => {
  answer(dropped);
  const e = await L.sendChecked({ command: "pause_signing" }).then(() => null, (x) => x);
  assert.ok(L.lostAnswer(e));
  assert.equal(e.message, L.NO_ANSWER);
  answer(dropped, () => refused(409, "Tor refused the proxy. The proxy setting wasn't changed."));
  const r = await L.sendChecked({ command: "configure", tor_proxy: "socks5://192.0.2.9:1080" }).then(() => null, (x) => x);
  assert.equal(r.status, 409);
  assert.equal(L.lostAnswer(r), false);
});

test("sendChecked: generate_key is never sent twice; the keys read again say whether one was made", async () => {
  const before = status({ noKey: true });
  const made = status();
  for (const [reread, want] of [[async () => made, "made"], [async () => before, "none yet"], [async () => null, "unknown"]]) {
    answer(dropped);
    const r = await L.sendChecked({ command: "generate_key", label: "Mac mini" }, { reread, before, every: 0 }).then((x) => ({ x }), (e) => ({ e }));
    assert.equal(sent.length, 1, `${want}: sent once`);
    if (want === "made") assert.deepEqual(r.x, { reply: "key", key: made.keys[0].key, again: true });
    if (want === "none yet") assert.equal(r.e.message, L.KEY_UNKNOWN);
    if (want === "unknown") assert.equal(r.e.message, L.NO_ANSWER);
  }
  assert.equal(status().keys[0].key.key_id, KEY_ID);
});

test("review: a key made under load shows on a later read of the keys; never 'No key was made'", async () => {
  const before = status({ noKey: true });
  const made = status();
  const reads = [before, before, made];
  let n = 0;
  answer(dropped);
  const r = await L.sendChecked({ command: "generate_key", label: "Mac mini" }, { reread: async () => reads[Math.min(n++, 2)], before, every: 0 });
  assert.equal(r.key.key_id, KEY_ID, "found on the third read");
  assert.equal(sent.length, 1, "sent once");
  // None after every read: it can't tell yet, and says to look first.
  answer(dropped);
  const e = await L.sendChecked({ command: "generate_key" }, { reread: async () => before, before, every: 0 }).then(() => null, (x) => x);
  assert.equal(e.message, "The validator hasn't listed a new key yet, so this page can't tell whether it made one. Look at Keys in a minute before you make another.");
  assert.doesNotMatch(e.message, /No key was made|Try again/);
});

test("review: with no status before the press, a key held all along is never named as the new one", async () => {
  const held = status();
  for (const before of [null, undefined, { keys: null }]) {
    answer(dropped);
    const e = await L.sendChecked({ command: "generate_key" }, { reread: async () => held, before, every: 0 }).then((x) => ({ x }), (x) => x);
    assert.ok(!e.x, `${JSON.stringify(before)}: named ${JSON.stringify(e.x)} as made`);
    assert.match(e.message, /^The validator hasn't listed a new key yet, so this page can't tell whether it made one\./);
  }
});

test("review: a re-send that finds the first still at work is no error (Tor's choice, the speed test)", async () => {
  answer(dropped, () => refused(409, "The last choice is still being saved. Try again in a moment."));
  const r = await L.sendChecked({ command: "connect_without_tor" });
  assert.deepEqual(r, { reply: "ok", again: true });
  answer(dropped, () => ok({ reply: "tor_speed_refused", why: "RUNNING" }));
  const t = await L.sendChecked({ command: "tor_speed_start" });
  assert.deepEqual(t, { reply: "tor_speed_refused", why: "RUNNING", again: true });
  // The same refusal to a first send stays a refusal.
  answer(() => refused(409, "The last choice is still being saved. Try again in a moment."));
  await assert.rejects(L.sendChecked({ command: "connect_without_tor" }), (e) => e.status === 409);
  const src = readFileSync(new URL("../assets/torspeed.js", import.meta.url), "utf8");
  assert.match(src, /r\.reply === "tor_speed_refused" && !\(r\.again && r\.why === "RUNNING"\)/);
});

// ------------------------------------------------- the grant flow

const T = V.MAINNET_FIRST_DAY + 5;
const SIG = "0x" + "5a".repeat(65);
function wallet() {
  const w = { pending: [] };
  w.provider = { request: ({ method }) => (method === "eth_signTypedData_v4" ? new Promise((ok2, no) => w.pending.push({ ok: ok2, no })) : Promise.resolve([ACCOUNT])) };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function review(w) {
  const S = state(status({ today: T, cycles: [rec(T, "OPEN")] }), { setup: undefined });
  S.session.mode = "node";
  S.grantPlan = null;
  const typed = { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: "2", refBlockNumber: "26315346" } };
  S.gf = { phase: "review", wallet: w, account: ACCOUNT,
    acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_source: "own", tdh_state: "COUNTED", latest_grant: null }, verdict: "ok",
    draft: { typed, text: JSON.stringify(typed), digest: "0x" + "11".repeat(32), problems: [] }, others: 0 };
  return S;
}

test("S10 H3: the wallet signed, the answer didn't arrive, and the grant was kept: checking, then the receipt, no error", async () => {
  const w = wallet();
  const S = review(w);
  const A = actions();
  let shown = null;
  A.rerender = () => { if (S.gf.checking) shown = textOf(U.authorize(S, A).main); };
  let granted = null;
  A.granted = (g) => { granted = g; };
  answer(dropped, () => ok({ reply: "grant", grant_hash: "0x" + "ab".repeat(32), effective_from_day: T + 1, received_unix: 7, already_submitted: true, sent_to: 4 }));
  const b = all(U.authorize(S, A).main, "button").find((x) => /Open MetaMask to sign/.test(textOf(x)));
  b.click();
  await settle();
  w.pending[0].ok(SIG);
  await settle();
  assert.match(shown || "", /The validator's answer didn't arrive\. It may have gone through; checking\./);
  assert.equal(sent.filter(([, x]) => x && x.command === "submit_grant").length, 2, "the same signature, sent again");
  assert.equal(S.gf.phase, "done");
  assert.equal(S.gf.checking, false);
  assert.equal(granted && granted.already_submitted, true);
  assert.doesNotMatch(textOf(U.authorize(S, A).main), /didn't take it|didn't answer|That didn't work/);
  // The receipt says the first send went through.
  assert.match(textOf(G.grantBody(S, A, { variant: "edit" }).main), /Your first send went through\. The validator had it already\./);
});

test("S10 H3: no answer to either send still says the wallet signed and where to look", async () => {
  const w = wallet();
  const S = review(w);
  const A = actions();
  answer(dropped);
  const b = all(U.authorize(S, A).main, "button").find((x) => /Open MetaMask to sign/.test(textOf(x)));
  b.click();
  await settle();
  w.pending[0].ok(SIG);
  await settle();
  assert.equal(S.gf.phase, "error");
  const t = textOf(U.authorize(S, A).main);
  assert.match(t, /Your wallet signed, but the validator didn't answer\. Keys shows whether it took the authorization\./);
});

// ------------------------------------------------- Settings › Peers

const PEER = "12D3KooW" + "A".repeat(44);
const ADDR = `/ip4/192.0.2.10/tcp/4001/p2p/${PEER}`;
const view = (ids) => ({ peers: ids.map((id) => ({ operator: "", address: `/ip4/192.0.2.10/tcp/4001/p2p/${id}`, peer_id: id, kind: "tcp", built_in: false, connected: false, reachable: true })), connected: 0, editable: true, tor: false, running: true, devnet: false, bootstrap: { on: false, available: true } });

test("a peer change whose answer didn't arrive: the list read again says whether it went through", async () => {
  const [p] = P.readPasted(ADDR);
  assert.ok(p && p.id, "a valid address for the test");
  answer(() => ok(view([p.id])));
  assert.equal((await P.afterLoss({ add: ADDR })).message, "The peer is in your list now.");
  answer(() => ok(view([])));
  await assert.rejects(P.afterLoss({ add: ADDR }), /The peer isn't in your list\. Add it again\./);
  answer(() => ok(view([])));
  assert.equal((await P.afterLoss({ remove: p.id })).message, "The peer is no longer in your list.");
  answer(() => ok(view([p.id])));
  await assert.rejects(P.afterLoss({ remove: p.id }), /The peer is still in your list\. Remove it again\./);
  answer(dropped);
  await assert.rejects(P.afterLoss({ remove: p.id }), (e) => e.message === L.NO_ANSWER);
  // The Bootstrap switch: the list read again says it is set, as success,
  // never "Nothing to change"; nothing is sent again.
  const boot = (on) => ({ ...view([]), bootstrap: { on, available: true, active: false, keyed: false } });
  answer(() => ok(boot(true)));
  assert.equal((await P.afterLoss({ bootstrap: true })).message, "Saved. On from the next start.");
  assert.deepEqual(sent.map(([path, b]) => [path, b]), [["/api/v1/peers", null]], "read, never sent again");
  answer(() => ok(boot(true)));
  await assert.rejects(P.afterLoss({ bootstrap: false }), /It's still on\. Press the switch again\./);
});

test("the page's actions check a lost answer: A.control through sendChecked, with the status read again", () => {
  const app = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(app, /const r = await sendChecked\(command, \{\n\s+checking: \(\) => \{ S\.flashMsg = \[false, CHECKING\]; render\(true\); \},\n\s+reread: async \(\) => \{ await refresh\(true\); return S\.lost \? null : S\.status; \},\n\s+before: S\.status,/);
  // No page script sends a control command around the check.
  for (const f of ["app.js", "grant.js", "views.js", "pages.js", "setup.js", "torspeed.js", "notes.js", "peers.js"]) {
    const src = readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8");
    assert.doesNotMatch(src, /[^.\w]control\(\{/, `${f} calls lib.js control directly`);
  }
});
