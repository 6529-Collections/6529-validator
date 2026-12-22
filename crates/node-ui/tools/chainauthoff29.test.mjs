// 0.29.1: the wallet's own chain signature is off as shipped
// (assets/chainauth.js CHAIN_SIGNING). The node answers its draft (POST
// /api/v1/chain/authorization/draft) and its submit (POST
// /api/v1/chain/authorization) with Unavailable in this release, and keys
// are authorized by the daily grant. So no state of the chain page offers
// the signature or asks for a draft or a submit, nor does a page that leads
// to it, and the node's own view of an authorization (GET
// /api/v1/chain/authorization) still shows in each of its states. Every
// story the fake node tells (tools/fakechain.json), each authorization
// state in it, registered or not. This file never calls setChainSigning:
// it reads the switch as it ships.
//
//   node --test crates/node-ui/tools/chainauthoff29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

const { win } = installDom();
const F = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const Q = await import("../assets/chainauth.js");
const W = await import("../assets/awards.js");
const X = await import("../assets/send.js");
const P = await import("../assets/chainpage.js");
const I = await import("../assets/identity.js");
const C = await import("../assets/chain.js");

// the page's clock is each story's moment
let NOW = 0;
Date.now = () => NOW;
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
const ME = F.account;

// Every request the page makes. The draft and the submit answer as this
// release's node does (503, Unavailable); a read gets what `reply` holds.
const asked = [];
let reply = {};
globalThis.fetch = async (path, o = {}) => {
  const method = o.method || "GET";
  asked.push(`${method} ${path}`);
  const r = method === "GET" && reply[path];
  const [status, body] = r ? r() : method === "POST" ? [503, { error: "unavailable" }] : [404, {}];
  return { ok: status < 400, status, json: async () => body };
};
const toNode = (re) => asked.filter((a) => re.test(a));
const DRAFT_OR_SUBMIT = /^POST \/api\/v1\/chain\/authorization(\/draft)?$/;

// A wallet in this browser and one in the app's window, so a signing
// screen would have one to offer; neither may ever be asked.
const walletCalls = [];
win.ethereum = { request: async ({ method }) => { walletCalls.push(method); return method === "eth_requestAccounts" ? [ME] : "0x" + "cd".repeat(65); } };
win.ipc = { postMessage() {} };
const flowWallet = () => ({ info: { name: "MetaMask", uuid: "mm" }, provider: win.ethereum });

const A = { rerender() {}, go() {}, flash() {} };
const pubOf = (s) => (s.me && s.me.keys[0] ? s.me.keys[0].pubkey : "0x" + "9f".repeat(44) + "9f3a2c71");
// The page's state for a story, as app.js reads it: the node's view of this
// wallet's chain authorization (`auth`; null its 404, undefined unread),
// GET /chain/me (`me`), and whether this computer's key holds a daily grant.
function state(s, auth, me, granted, o = {}) {
  return {
    session: { admin: true, mode: "node", network: "mainnet", ...(o.session || {}) },
    status: { keys: [{ key: { pubkey: pubOf(s), label: "Mac mini" }, granted_for: granted ? ME : null }] },
    setup: { os: "macos", device: "Mac mini" },
    chain: s.chain, awards: s.awards ?? null, awardsDays: s.days, transfers: s.transfers,
    chainMe: me, chainAuth: auth, chainAuthUnknown: auth === undefined, chainAuthAsked: true,
    now: () => Math.floor(NOW / 1000),
    ...(o.cauth ? { cauth: o.cauth } : {}),
  };
}
// Each story's authorization views: the holder's, every state the fake
// gives, none, the node's 404 and unread.
function views(s) {
  const a = s.auth || {};
  const none = { ...(a.holder || {}), wallet: ME, state: "none", keys: [], auth_version: null };
  return [a.holder, ...(a.states || []), none, null, undefined];
}
function* cases() {
  for (const [name, s] of Object.entries(F.stories)) {
    for (const [i, auth] of views(s).entries()) {
      for (const me of [s.me || null, null]) {
        for (const granted of [true, false]) {
          yield [`${name} view ${i} (${auth === undefined ? "unread" : auth ? auth.state : "404"}), ${me ? "me" : "no me"}, ${granted ? "registered" : "not registered"}`, s, () => state(s, auth, me, granted)];
        }
      }
    }
    // a flow another tab left connected, its answer read: the page with
    // the signature on would go straight to Sign
    const info = { ...(s.auth && s.auth.holder), wallet: ME, state: "none", keys: [], auth_version: 0, tdh: { day: 0, date: "", wallet_tdh: "1843211", counted: "1843211" } };
    yield [`${name}, a wallet left connected`, s, () => state(s, info, null, true, { cauth: { wallet: flowWallet(), account: ME, phase: "idle", info, msg: null, req: 0, done: null, draftKeys: null, again: false } })];
    // "Authorize again" pressed on a page with the signature on
    if (s.auth && s.auth.holder) yield [`${name}, again`, s, () => state(s, s.auth.holder, null, true, { cauth: { wallet: null, account: null, phase: "idle", info: null, msg: null, req: 0, done: null, draftKeys: null, again: true } })];
    // in the app's window, and a page opened without the one-time link
    yield [`${name}, in the app's window`, s, () => state(s, null, null, true, { session: { app: true } })];
    yield [`${name}, not signed in`, s, () => state(s, null, null, true, { session: { admin: false } })];
  }
}

// What the signature's screens show (chainauth.js choose, appWindow, ready,
// cantRead, noTdh, lead and status's Authorize again), and Keys' line's
// links to it.
const SIGN_WORDS = /Authorize your (key|\d+ keys) for the chain|One more signature|Your wallet shows this sentence|Why a second signature|Wallets in this browser|No wallet in this browser|Sign in your browser|Other ways to sign|Sign in \w|Use another wallet|Two things to check|Authorize again|Use a wallet of an identity with TDH|Signing waits until it can|Open it from 6529 Validator to sign/;
const SIGN_PARTS = ["button.wallet", ".signrow", ".checkcard", ".promise", ".walletcard", ".waitcard", ".othercard"];
// What a view offers that would lead to the signature: its words, its
// parts, the wallet's sentence, and a link to the chain page that says
// Authorize.
function offers(main) {
  const t = textOf(main);
  const out = [];
  const m = SIGN_WORDS.exec(t);
  if (m) out.push(`says "${m[0]}"`);
  if (t.includes(C.AUTH_PURPOSE)) out.push("shows the wallet's sentence");
  for (const sel of SIGN_PARTS) if (all(main, sel).length) out.push(`has ${sel}`);
  for (const a of all(main, "a")) if (a.getAttribute("href") === "/keys/chain" && /Authorize/.test(textOf(a))) out.push(`links "${textOf(a)}" to /keys/chain`);
  return out;
}
// What another page offers that leads to the signature: a link to the
// chain page that says Authorize, or the words of Account's and Send's
// screens for it (awards.js notAuthorized, send.js). Their own wallet
// steps, Send's transfer among them, are not the chain signature.
function leadsTo(main) {
  const t = textOf(main);
  const out = [];
  const m = /Authorize for the chain|your wallet signs once more|One signature, with no fee|Authorize again|Authorize your key/.exec(t);
  if (m) out.push(`says "${m[0]}"`);
  for (const a of all(main, "a")) if (a.getAttribute("href") === "/keys/chain" && /Authorize/.test(textOf(a))) out.push(`links "${textOf(a)}" to /keys/chain`);
  return out;
}
// Presses every button on the view, and every link that runs code.
function pressAll(main) {
  for (const b of [...all(main, "button"), ...all(main, "a")]) {
    if (b.tagName === "A" && !(b.listeners.click || []).length) continue;
    try { b.click(); } catch (_) { /* a press that throws asks nothing */ }
  }
}

test("as shipped, no state of the chain page offers the wallet's chain signature or asks for a draft or a submit", async () => {
  const problems = [];
  let n = 0;
  asked.length = 0;
  walletCalls.length = 0;
  for (const [label, s, make] of cases()) {
    NOW = s.now;
    const S = make();
    for (const round of ["shown", "after every press"]) {
      const main = Q.chainAuthPage(S, A).main;
      for (const p of offers(main)) problems.push(`${label}, ${round}: ${p}`);
      if (round === "shown") { pressAll(main); await settle(); }
    }
    n++;
  }
  assert.ok(n > 300, `every story, view and flow (${n})`);
  // what reached the node or a wallet first, then what the screens offered
  const calls = [...toNode(DRAFT_OR_SUBMIT).map((a) => `asked the node: ${a}`), ...walletCalls.map((w) => `asked the wallet: ${w}`)];
  assert.deepEqual([...calls.slice(0, 4), ...problems.slice(0, 8)], [], `${calls.length} requests for a draft, a submit or a wallet's answer; ${problems.length} offers of the signature`);
  // the switch itself, last: the screens above are what it guards
  assert.equal(Q.chainSigning(), false, "the chain signature ships off");
});

test("Keys' line, Account, Send, Chain and Identity never lead to the signature", () => {
  const problems = [];
  // the screens past each page's own switch (send.js and awards.js
  // chainSigning): an account this computer has none of on the chain, or
  // one it only watches
  const past = { Send: 0, Account: 0 };
  for (const [name, s] of Object.entries(F.stories)) {
    NOW = s.now;
    // GET /awards as the story gives it, the node's 404, and the account
    // watched, not signing
    const accounts = [["awards", s.awards ?? null], ["no awards", null], ["watcher", s.awards ? { ...s.awards, role: "watcher" } : null]];
    for (const auth of views(s)) {
      for (const [me, granted] of [[s.me || null, true], [null, true], [null, false]]) {
        for (const [aw, awards] of accounts) {
          const S = { ...state(s, auth, me, granted), awards };
          const at = `${name} (${auth === undefined ? "unread" : auth ? auth.state : "404"}, ${me ? "me" : "no me"}, ${granted ? "registered" : "not registered"}, ${aw})`;
          const line = Q.chainKeysCard(S);
          if (line) for (const p of offers(line)) problems.push(`${at}, Keys: ${p}`);
          const w = Q.chainStanding(S);
          if (w && /^Authorize/.test(w.link || "")) problems.push(`${at}, Keys and Chain: the link "${w.link}"`);
          if (w && /One signature/.test(w.words)) problems.push(`${at}, Keys and Chain: "${w.words}"`);
          for (const [page, view] of [["Account", () => W.awardsPage(S, null)], ["Send", () => X.sendPage(S, A, null)], ["Chain", () => P.chainPage(S, A)]]) {
            const main = view().main;
            for (const p of leadsTo(main)) problems.push(`${at}, ${page}: ${p}`);
            const t = textOf(main);
            if (page === "Send" && /Your validator joins the 6529 chain/.test(t)) past.Send++;
            if (page === "Account" && /Your validator joins|Authorize your validator first/.test(t)) past.Account++;
          }
        }
      }
    }
  }
  assert.ok(past.Send > 0 && past.Account > 0, `Send and Account each reach the screens past their switch (${JSON.stringify(past)})`);
  // Identity with no wallet for this validator: the daily grant, on Keys
  const live = F.stories.awards;
  NOW = live.now;
  const ops = { ruleVersion: 6, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "IDENTITY_JOIN"].map((x) => ({ name: x })) };
  const membership = { import: { count: 1, next: 1, completed: true } };
  const S = { ...state(live, null, { keys: [], wallet: null }, false), awards: null, path: "/identity", idv: { ops, membership } };
  assert.equal(I.screenOf(S), "no-wallet");
  const main = I.identityPage(S, A).main;
  for (const p of leadsTo(main)) problems.push(`Identity, no wallet: ${p}`);
  if (all(main, "a").some((a) => a.getAttribute("href") === "/keys/chain")) problems.push("Identity, no wallet: links to the chain page");
  assert.deepEqual(problems.slice(0, 12), [], `${problems.length} problems`);
  assert.match(textOf(main), /Authorize it for daily TDH on Keys, and it shows here\. ?Open Keys/);
  assert.ok(all(main, "a").some((a) => a.getAttribute("href") === "/keys" && textOf(a) === "Open Keys"), "Open Keys, where the daily grant is");
});

test("the node's own view of the authorization still shows in each state, read from GET /api/v1/chain/authorization", async () => {
  const s = F.stories.awards;
  NOW = s.now;
  const H1 = { sent: /Your signature is waiting for a block\./, in_block: /Authorized for the chain\./, in_roster: /Your key votes on the chain\./, left_roster: /Your key isn't validating\.|Your validator isn't voting\./, left: /Your validator left the chain\./, superseded: /A newer authorization took its place\./ };
  assert.deepEqual(s.auth.states.map((v) => v.state).sort(), Object.keys(H1).sort(), "a check for every state the fake gives");
  for (const v of s.auth.states) {
    asked.length = 0;
    const path = Q.authUrl(ME);
    reply = { [path]: () => [200, v] };
    const S = state(s, undefined, s.me, true);
    S.chainAuth = undefined;
    await Q.readAuth(S, ME);
    assert.deepEqual(asked, [`GET ${path}`], v.state);
    assert.equal(S.chainAuth, v, v.state);
    const main = Q.chainAuthPage(S, A).main;
    const t = textOf(main);
    assert.match(t, H1[v.state], v.state);
    // the tag, the key with its striped code, and the way back
    assert.ok(all(main, "[data-answer]").length && all(main, ".tag").length, `${v.state}: the state's tag`);
    assert.match(t, /Wallet .*Your identity's TDH .*Keys? .*Daily TDH/, `${v.state}: the card`);
    assert.match(t, /9f3a2c71 ?Mac mini, this computer/, `${v.state}: the key`);
    assert.match(t, /Back to Keys/, v.state);
    assert.deepEqual(offers(main), [], v.state);
    // and Keys' line, with its Details
    assert.match(textOf(Q.chainKeysCard(S)), /The 6529 chain .*Details/, v.state);
  }
  // the node's 404, for a validator with no daily grant yet: the daily
  // grant's way in, on Keys
  reply = {};
  const S = { ...state(s, undefined, null, false), awards: null };
  await Q.readAuth(S, ME);
  assert.equal(S.chainAuth, null);
  const t = textOf(Q.chainAuthPage(S, A).main);
  assert.match(t, /Your validator isn't authorized yet\./);
  assert.match(t, /Authorize it for daily TDH on Keys\./);
  assert.match(t, /Open Keys/);
});

test("an authorization in a block shows the recorded date only when supplied and makes no voting promise", () => {
  const s = F.stories.awards;
  NOW = s.now;
  const view = (name) => s.auth.states.find((v) => v.state === name);
  const S = state(s, view("sent"), s.me, true);
  const render = () => {
    const main = Q.chainAuthPage(S, A).main;
    assert.deepEqual(offers(main), []);
    return textOf(main);
  };
  assert.match(render(), /Your signature is waiting for a block\./);
  for (const day of [null, 20798]) {
    S.chainAuth = { ...view("in_block"), joins_day: day, first_spendable_day: day == null ? null : day + 2 };
    const t = render(), card = textOf(Q.chainKeysCard(S));
    assert.match(t, /Authorized for the chain\..*This account isn't on today's validator list\./);
    assert.match(t, /In a block ?Block 57,821/);
    assert.match(t, /Daily TDH signing goes on as before\./);
    assert.match(t, /Not on today's list/);
    assert.doesNotMatch(t + card, /from that day|Your first .* is available|Validating from|It earns|Your key joins/);
    if (day == null) {
      assert.match(t, /No start date is shown\./);
      assert.doesNotMatch(t + card, /recorded join date/);
    } else {
      for (const words of [t, card]) assert.match(words, /The recorded join date is Fri 11 Dec\./);
    }
  }
  S.chainAuth = view("in_roster");
  assert.match(render(), /Your key votes on the chain\./);
});
