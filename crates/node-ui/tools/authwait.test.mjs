// rc.8, from testers of rc.7 at the Authorize step: it waits for Ethereum
// instead of failing (B132), offers the step's address for the browser
// that has the wallet (B131), and never drafts an authorization that
// drops the account's other keys because this computer hadn't fetched
// them yet (B135).
//
//   node --test crates/node-ui/tools/authwait.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, rec, status, state, actions } from "./fixtures.mjs";

const { store, win } = installDom();
// The page's timers, run by the test one round at a time.
const timers = [];
win.setTimeout = (f) => { timers.push(f); return timers.length; };
const settle = () => new Promise((r) => setImmediate(r));
async function tick() {
  for (const f of timers.splice(0)) await f();
  await settle();
}

const V = await import("../assets/views.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");
const api = readFileSync(new URL("../../node/src/api.rs", import.meta.url), "utf8");
// The node's own words for a draft that has to wait (api.rs).
const NO_FINAL_BLOCK = /pub const NO_FINAL_BLOCK: &str =\s*"([^"]+)"/.exec(api)[1];
const GRANTS_UNSEEN = /pub const GRANTS_UNSEEN: &str = "([^"\\]+)/.exec(api)[1];

const OTHER = "0x" + "c4".repeat(44) + "4c1b77e0";
const OTHER_ID = "0x" + "4c".repeat(32);
const D1 = V.MAINNET_FIRST_DAY;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));

// The typed data the node drafts, for `pubkeys`.
function typed(pubkeys, version = 1) {
  const f = (list) => list.map(([name, type]) => ({ name, type }));
  return JSON.stringify({
    types: {
      EIP712Domain: f([["name", "string"], ["version", "string"], ["salt", "bytes32"]]),
      ValidatorGrant: f([["purpose", "string"], ["account", "address"], ["authVersion", "uint64"], ["refBlockNumber", "uint64"], ["refBlockHash", "bytes32"], ["keys", "ValidatorKey[]"]]),
      ValidatorKey: f([["pubkey", "bytes"], ["share", "uint16"]]),
    },
    primaryType: "ValidatorGrant",
    domain: { name: G.DOMAIN_NAME, version: G.DOMAIN_VERSION, salt: G.MAINNET_SALT },
    message: { purpose: G.PURPOSE, account: ACCOUNT, authVersion: String(version), refBlockNumber: "26315380", refBlockHash: "0x" + "11".repeat(32), keys: pubkeys.map((p) => ({ pubkey: p, share: "10000" })) },
  });
}
const accountWith = (grant) => ({ address: ACCOUNT, wallets: [ACCOUNT], tdh: null, tdh_source: "none", tdh_day: null, weight_ppm: null, is_contract: false, delegate_only: false, latest_grant: grant, tdh_state: "UNKNOWN", account_grant: null, wallets_known: false });
// The account's authorization #1 from another computer, as peers serve it.
const OTHERS_GRANT = { account: ACCOUNT, auth_version: 1, grant_hash: "0x" + "ab".repeat(32), ref_block_number: 26315346, keys: [[OTHER_ID, 10000]], state: "SUBMITTED", effective_from_day: null, seen_by: null, received_unix: null, pubkeys: [OTHER] };

// The node as the page sees it: `node.account()` and `node.draft(body)`
// answer each request; every request is kept.
let node;
const asked = [];
globalThis.fetch = async (path, o = {}) => {
  const body = o.body ? JSON.parse(o.body) : null;
  asked.push([path, body]);
  const reply = (code, json) => ({ ok: code < 400, status: code, json: async () => json });
  if (path.startsWith("/api/v1/account/")) return reply(200, node.account());
  if (path === "/api/v1/control" && body.command === "draft_grant") {
    const r = node.draft(body);
    return r.error ? reply(409, { error: r.error }) : reply(200, { reply: "draft", typed_data: r.typed, digest: "0x" + "22".repeat(32) });
  }
  if (path === "/api/v1/session/login-url") return reply(200, { url: `http://127.0.0.1:6529/login?token=${"ab".repeat(32)}&next=${body.next}` });
  return reply(404, { error: "not here" });
};
// The wallet in this browser.
win.ethereum = { request: async ({ method }) => (method === "eth_requestAccounts" ? [ACCOUNT] : null) };
const drafts = () => asked.filter(([p, b]) => p === "/api/v1/control" && b.command === "draft_grant").map(([, b]) => b);

// A new computer on release night: its key is made, no wallet has
// authorized it, and its validator started a few minutes ago.
function setup(o = {}) {
  store.clear();
  asked.length = 0;
  timers.length = 0;
  const st = status({ today: D1 - 1, now: (D1 - 1) * DAY + 20 * 3600, history: "NONE", cycles: [rec(D1 - 1, "OPEN")], pending: ["GRANT"], peers: o.peers });
  if (o.noAnchor) st.data.anchor_number = null;
  const S = state(st, { setup: undefined });
  S.session.app = !!o.app;
  S.gf = { phase: "connect" };
  S.path = "/setup/authorize";
  node = { account: () => accountWith(null), draft: () => ({ typed: typed([PUB]) }) };
  return S;
}
async function connect(S, A) {
  const v = U.authorize(S, A);
  const w = all(v.main, "button.wallet")[0];
  assert.ok(w, "a wallet to connect");
  for (const f of w.listeners.click) await f({});
  await settle();
}
const signButton = (v) => all(v.main, "button").find((b) => /to sign$/.test(textOf(b)));

// -------------------------------------------------------------- B132
test("before Ethereum's newest final block, the step waits instead of failing, and goes on by itself", async () => {
  const S = setup({ noAnchor: true });
  const now = S.now();
  S.status.data.connecting = { since_unix: now - 300, tried: 4, of: 4, rounds: 1, next_try_unix: now + 120, last_error: "UNAVAILABLE: bootstrap at 0x…" };
  S.status.data.servers = [{ name: "a", role: "beacon", healthy: false, via_tor: true, last_error: null, state: "FAILING" }, { name: "b", role: "beacon", healthy: true, via_tor: true, last_error: null, state: "OK" }];
  const A = actions();
  await connect(S, A);
  assert.equal(S.gf.phase, "wait");
  assert.equal(drafts().length, 0, "no draft before there is a block to name");
  let v = U.authorize(S, A);
  const t = words(v);
  assert.match(t, /Waiting to reach Ethereum\. This takes a minute or two after the validator starts\./);
  // what it waits on, from the status
  assert.match(t, /Tor is connected\. Step 1 of 2, asking Ethereum's 2 servers: 1 answered, 1 failed\. Next try in about 2 minutes\./);
  assert.doesNotMatch(t, /That didn't work|Nothing was signed|no finalized anchor/, "no error box for a normal wait");
  assert.equal(signButton(v).getAttribute("disabled"), "", "the wallet's button is off");
  assert.doesNotMatch(t, /Over 10 minutes/);
  // still none: it looks again, and asks nothing of the node meanwhile
  await tick();
  assert.equal(S.gf.phase, "wait");
  assert.equal(drafts().length, 0);
  // the block arrives: it drafts and shows the request by itself
  S.status.data.anchor_number = 26315400;
  S.status.data.connecting = null;
  await tick();
  assert.equal(S.gf.phase, "review");
  assert.equal(drafts().length, 1);
  v = U.authorize(S, A);
  assert.equal(signButton(v).getAttribute("disabled"), null, "the wallet's button is on");
});

test("the node's own refusal waits too, as on the sign page, which reads no status", async () => {
  assert.match(NO_FINAL_BLOCK, /no confirmed block this validator can name yet/);
  const S = setup();
  const A = actions();
  let refuse = true;
  node.draft = () => (refuse ? { error: `${NO_FINAL_BLOCK} (unavailable: no finalized anchor yet)` } : { typed: typed([PUB]) });
  await connect(S, A);
  assert.equal(S.gf.phase, "wait");
  assert.equal(S.gf.wait, "eth");
  assert.doesNotMatch(words(U.authorize(S, A)), /That didn't work/);
  await tick();
  assert.equal(S.gf.phase, "wait", "asked again, and still waiting");
  refuse = false;
  await tick();
  assert.equal(S.gf.phase, "review");
});

test("after ten minutes it says so and points to This computer", async () => {
  const S = setup({ noAnchor: true });
  const A = actions();
  await connect(S, A);
  S.gf.waitSince = S.now() - 11 * 60;
  let t = words(U.authorize(S, A));
  assert.match(t, /Waiting to reach Ethereum\. Tor is connected\. .*Over 10 minutes now, longer than it should take\. This computer shows the details\./);
  assert.doesNotMatch(t, /a minute or two/, "no longer said once it is long");
  const link = all(U.authorize(S, A).main, "a").find((a) => textOf(a) === "This computer");
  assert.equal(link.getAttribute("href"), "/this");
  // Tor not connected: said, as the reason it can't read Ethereum
  S.gf.waitSince = S.now();
  S.status.tor.state = "BOOTSTRAPPING";
  t = words(U.authorize(S, A));
  assert.match(t, /Tor isn't connected yet\. This computer reads Ethereum through it\./);
  assert.doesNotMatch(t, /Over 10 minutes/);
  // the node's own word that its polls have failed for ten minutes
  S.status.tor.state = "READY";
  S.status.net.warnings = ["the data source does not answer: unavailable: UNAVAILABLE: light-client updates from period 1898 to 1899"];
  t = words(U.authorize(S, A));
  assert.match(t, /Step 2 of 2: it has a starting point and checks the newest final block\./);
  assert.match(t, /Over 10 minutes/);
});

test("each server's last answer is said, and servers that turn Tor away are said plainly, with the way out", async () => {
  const S = setup({ noAnchor: true });
  const A = actions();
  await connect(S, A);
  const now = S.now();
  const beacon = (name, state, healthy = false) => ({ name, role: "beacon", healthy, via_tor: true, last_error: null, state });
  S.status.data.connecting = { since_unix: now - 120, tried: 3, of: 4, rounds: 2, next_try_unix: now + 40, last_error: "UNAVAILABLE: checkpoint …" };
  S.status.data.servers = [beacon("a", "SLOW"), beacon("b", "TOR_REFUSED"), beacon("c", "NOT_ASKED"), beacon("d", "OK", true)];
  let t = words(U.authorize(S, A));
  assert.match(t, /Step 1 of 2, asking Ethereum's 4 servers: 1 answered, 1 timed out, 1 turned Tor away, 1 not asked yet\. Next try in less than a minute\./);
  assert.doesNotMatch(t, /turn away connections through Tor/, "one answered: not all of them");
  // every server asked turned Tor away
  S.status.data.servers = [beacon("a", "TOR_REFUSED"), beacon("b", "TOR_REFUSED"), beacon("c", "NOT_ASKED")];
  t = words(U.authorize(S, A));
  assert.doesNotMatch(t, /a minute or two/, "not a usual wait");
  assert.match(t, /Waiting to reach Ethereum\. Tor is connected\. Step 1 of 2: Ethereum's servers turn away connections through Tor\. Next try in less than a minute\. What to do To reach them without Tor, set ethereum = false under \[tor\] in config\.toml and restart the validator service\. Other validators still reach this computer only through Tor\./);
});

// -------------------------------------------------------------- B135
test("before it has reached another validator, a new computer waits for the account's keys", async () => {
  const S = setup({ peers: 0 });
  const A = actions();
  await connect(S, A);
  assert.equal(S.gf.phase, "wait");
  assert.equal(S.gf.wait, "grants");
  assert.equal(drafts().length, 0, "no draft that could drop the account's keys");
  assert.match(words(U.authorize(S, A)), /Looking up your identity's keys\. This validator asks other validators which keys your identity already has, so they stay\. It hasn't reached another validator yet\./);
  // a validator is reached, and serves the account's authorization from
  // another computer: the holder chooses the shares, as on any account
  // with keys
  S.status.net.peers = 2;
  node.account = () => accountWith(OTHERS_GRANT);
  await tick();
  assert.equal(S.gf.phase, "split");
  assert.equal(drafts().length, 0);
  assert.match(words(U.authorize(S, A)), /This identity already authorizes 1 key on another computer, in authorization #1\./);
});

test("the node's refusal while no validator answered waits too", async () => {
  assert.match(GRANTS_UNSEEN, /^Can't see this account's existing authorizations yet/);
  const S = setup();
  const A = actions();
  let unseen = true;
  node.draft = () => (unseen ? { error: GRANTS_UNSEEN } : { typed: typed([PUB]) });
  await connect(S, A);
  assert.equal(S.gf.phase, "wait");
  assert.equal(S.gf.wait, "grants");
  assert.match(words(U.authorize(S, A)), /No validator has answered yet\./);
  unseen = false;
  await tick();
  assert.equal(S.gf.phase, "review");
});

test("a setup keeps the account's keys this page hadn't seen, and asks about them first", async () => {
  const S = setup();
  const A = actions();
  // the page's first look shows no authorization; the node, asked to keep
  // the account's keys, finds #1 and lists its key
  let served = false;
  node.account = () => accountWith(served ? OTHERS_GRANT : null);
  node.draft = (b) => { served = true; return { typed: typed(b.keep_current ? [OTHER, PUB] : [PUB], 2) }; };
  await connect(S, A);
  assert.equal(drafts()[0].keep_current, true, "a setup asks to keep the account's keys");
  assert.equal(S.gf.phase, "split", "the holder sees the other computer's key before the wallet opens");
  assert.equal(S.gf.draft, null);
  // Keep only this computer's key: asked for, and drafted so
  node.draft = (b) => ({ typed: typed(b.keep_current ? [OTHER, PUB] : [PUB], 2) });
  const v = U.authorize(S, A);
  const only = all(v.main, "button").find((b) => /^Remove the other computer's key$/.test(textOf(b)));
  for (const f of only.listeners.click) await f({});
  await settle();
  assert.equal(drafts().at(-1).keep_current, undefined);
  assert.equal(S.gf.phase, "review");
  assert.deepEqual(S.gf.draft.typed.message.keys.map((k) => k.pubkey), [PUB]);
});

test("a first setup for an account with no keys drafts this key alone", async () => {
  const S = setup();
  const A = actions();
  await connect(S, A);
  assert.equal(S.gf.phase, "review");
  assert.equal(drafts().length, 1);
  assert.equal(drafts()[0].keep_current, true, "kept: none, so the draft lists this key");
  assert.match(words(U.authorize(S, A)), /The key ends in 9f3a2c71/);
});

// -------------------------------------------------------------- B131
test("the app's window offers a sign-in link to the step for the browser that has the wallet", async () => {
  const S = setup({ app: true });
  const A = actions();
  U.authorize(S, A);
  await settle();
  const v = U.authorize(S, A);
  const t = words(v);
  assert.match(t, /Wallet in another browser\? Link for this computer Link for another device Each link is private and works once, within 5 minutes\./);
  assert.doesNotMatch(t, /Another browser on this computer/, "said once");
  // Copy puts a one-time link to this step on the clipboard, which signs
  // the other browser in; the token is in no word on the page
  assert.doesNotMatch(t, /token=/);
  let copied = null;
  Object.defineProperty(globalThis, "navigator", { value: { clipboard: { writeText: async (x) => { copied = x; } } }, configurable: true });
  const copy = all(v.main, "button").find((b) => textOf(b) === "Link for this computer");
  for (const f of copy.listeners.click) await f({});
  await settle();
  assert.match(copied, /^http:\/\/127\.0\.0\.1:6529\/login\?token=[0-9a-f]{64}&next=\/setup\/authorize$/);
  assert.match(A.calls.find((c) => c[0] === "flash")[1], /^Copied\. Paste it into the address bar of the browser that has your wallet\. It works once, on this computer, within 5 minutes\.$/);
  // a link for this computer, asked for with each one
  assert.ok(asked.filter(([p]) => p === "/api/v1/session/login-url").every(([, b]) => b.local === true && b.next === "/setup/authorize"));
});
