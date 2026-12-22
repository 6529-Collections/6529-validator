// The identity page's Wallets and money section (idwallets.js): the total
// across an identity's wallets, each wallet with its balance, what it holds
// and its roles; on your own identity also which wallets this computer
// signs with, each wallet's daily limit and recovery, what waits to be
// claimed, and the actions, each opening today's own screen. A viewer who
// isn't you sees none of the "only you" items.
//
//   node --test crates/node-ui/tools/idwallets316.test.mjs
//
// IDW_ASSETS=<a folder of assets> runs it against another release's page:
// against the one before this section, every test here fails.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import * as FX from "./idfix-wallets.mjs";

const { win } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const copied = [];
Object.defineProperty(globalThis, "navigator", { get: () => ({ userAgent: WINDOWS, credentials: { create: async () => null, get: async () => null }, clipboard: { writeText: async (t) => { copied.push(t); } } }), configurable: true });

// The browser's wallet apps (EIP-6963): Rabby, with the accounts it has
// connected to this page, and what it answers when asked to connect.
let rabbyAccounts = [FX.PRIMARY];
let rabbyConnects = [FX.PRIMARY];
const rabby = { request: async ({ method }) => (method === "eth_accounts" ? [...rabbyAccounts] : method === "eth_requestAccounts" ? [...rabbyConnects] : null) };
let announce = null;
win.addEventListener = (t, f) => { if (t === "eip6963:announceProvider") announce = f; };
win.dispatchEvent = (ev) => { if (ev && ev.type === "eip6963:requestProvider" && announce) announce({ detail: { info: { uuid: "rabby-1", name: "Rabby", icon: null }, provider: rabby } }); };

const DIR = process.env.IDW_ASSETS ? pathToFileURL(process.env.IDW_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const IW = await import(DIR + "idwallets.js");

const tick = () => new Promise((r) => setTimeout(r, 5));
const settle = async () => { for (let i = 0; i < 4; i++) await tick(); };

const NOW = Date.UTC(2026, 11, 5, 20, 0, 0);
// The answers the section asked for, by its keys (as the page hands them).
function dataFor(ctx, routes = FX.routes) {
  let data = {};
  for (let i = 0; i < 3; i++) {
    const next = {};
    for (const r of IW.reads(ctx, data)) if (routes[r.url] !== undefined) next[r.key] = routes[r.url];
    data = next;
  }
  return data;
}
function ctxFor(o = {}) {
  const went = [];
  const flashed = [];
  const session = o.session === undefined ? { admin: true, mode: "node", app: !!o.app, ...FX.session } : o.session;
  const S = { path: o.path || "/identity", session, chain: { rule_version: 12, network_id: "0x01" }, chainMe: { wallet: FX.VALIDATOR }, idv: { mine: o.mine === false ? null : FX.IDENTITY, ops: { ops: [], ...(o.cap !== undefined ? { maxWalletsPerIdentity: o.cap } : {}) } } };
  const A = { go: (p) => { went.push(p); S.path = p; }, rerender: () => {}, flash: (m, bad) => flashed.push([m, !!bad]) };
  const identity = o.identity || FX.IDENTITY;
  return {
    went, flashed, S, A,
    ctx: { principalId: identity.principalId, identity, mine: o.mine !== false, session, app: !!o.app, now: NOW, go: A.go, rerender: A.rerender, S, A, idv: S.idv, me: FX.VALIDATOR, can: o.can !== false, chain: S.chain, cur: "$fake6529" },
  };
}
const rowOf = (el, w) => all(el, "li").find((li) => li.getAttribute("data-wallet") === w.toLowerCase());
const hrefs = (el) => all(el, "a").map((a) => a.getAttribute("href"));
const buttonsOf = (el) => all(el, "button").map(textOf).concat(all(el, "a").filter((a) => (a.getAttribute("class") || "").includes("btn")).map(textOf));
async function drawn(o = {}) {
  const c = ctxFor(o);
  IW.resetApps();
  IW.render(c.ctx, dataFor(c.ctx, o.routes));
  await settle();
  const el = IW.render(c.ctx, dataFor(c.ctx, o.routes));
  return { ...c, el, text: textOf(el) };
}

// ---------------------------------------------------------------- anyone
test("anyone sees the total across the wallets, each wallet's balance and its roles", async () => {
  const { el, text } = await drawn({ mine: false });
  assert.equal(IW.SECTION.title, "Wallets and money");
  assert.match(text, /northlight's 3 wallets hold 15,680\.50 \$fake6529\./);
  // the primary first, with its balance and role
  const rows = all(el, "li").filter((li) => li.getAttribute("data-wallet"));
  assert.equal(rows[0].getAttribute("data-wallet"), FX.PRIMARY.toLowerCase());
  assert.match(textOf(rowOf(el, FX.PRIMARY)), /0x5eed…a1b2 .*Primary .*12,480\.50 \$fake6529/);
  assert.match(textOf(rowOf(el, FX.VALIDATOR)), /0xa1c4…9f02 .*This validator's wallet .*3,200\.00 \$fake6529/);
  assert.match(textOf(rowOf(el, FX.MADE)), /0x3c9e…71d4 .*0\.00 \$fake6529/);
  // no full address on screen; each copies in full
  assert.doesNotMatch(text, new RegExp(FX.PRIMARY.slice(2, 20), "i"));
});

test("anyone sees what each wallet holds on the 6529 chain, and Memes as coming", async () => {
  const { el, text } = await drawn({ mine: false });
  assert.match(textOf(rowOf(el, FX.PRIMARY)), /8 NFTs on the 6529 chain, from 2 works\. 120\.00 GOLD · 4\.50 POOL\./);
  // the currency's own row is the balance, never an asset
  assert.doesNotMatch(textOf(rowOf(el, FX.PRIMARY)), /12,480\.50 \$fake6529,/);
  // a wallet with nothing on the 6529 chain has no holdings line, never "no NFTs"
  assert.doesNotMatch(textOf(rowOf(el, FX.VALIDATOR)), /NFT|GOLD/);
  const coming = all(el, "div").filter((d) => d.classList.contains("idp-coming")).map(textOf);
  assert.ok(coming.includes("Memes and other Ethereum NFTs: wallet by wallet and the full gallery Coming"), coming.join(" | "));
  assert.ok(coming.includes("Each wallet's NFTs by name Coming"));
  // each short address opens its page on Chain
  assert.ok(hrefs(rowOf(el, FX.VALIDATOR)).includes(`/chain/account/${FX.VALIDATOR.toLowerCase()}`));
});

test("a viewer who isn't you sees no only-you item and asks no only-you read", async () => {
  const { ctx } = ctxFor({ mine: false });
  const urls = IW.reads(ctx, dataFor(ctx)).map((r) => r.url);
  assert.ok(!urls.some((u) => /\/wallets\/0x|\/held\//.test(u)), urls.join(" "));
  const { el, text } = await drawn({ mine: false });
  for (const w of [/can pay up to/, /daily limit/i, /recovery code/i, /recovery contact/i, /Made on this computer/, /in this browser/, /from this computer/, /In this window/,
    /Claim/, /waits for/, /Use it on this computer/, /Add a wallet/, /Recover a wallet/, /Remove a wallet/, /Leave this identity/, /Send/, /Move it to a wallet/]) {
    assert.doesNotMatch(text, w, String(w));
  }
  assert.deepEqual(buttonsOf(el).filter((b) => b), []);
});

test("your own identity read on a session that can't change anything shows no action", async () => {
  const { text } = await drawn({ can: false });
  for (const w of [/Claim/, /Use it on this computer/, /Add a wallet/, /Leave this identity/, /Send/, /can pay up to/]) assert.doesNotMatch(text, w, String(w));
});

// ---------------------------------------------------------------- only you
test("on your own identity: which wallets this computer signs with", async () => {
  const { el } = await drawn();
  assert.match(textOf(rowOf(el, FX.PRIMARY)), /Rabby, in your browser/);
  assert.match(textOf(rowOf(el, FX.MADE)), /Made on this computer, opens with Windows Hello/);
  // this computer runs the validator, so its wallet says plainly what it can't do yet
  // this computer runs the validator: its wallet says what it does here, and what isn't set up
  assert.match(textOf(rowOf(el, FX.VALIDATOR)), /This validator signs for it\. Paying from it isn't set up on this computer yet\./);
  assert.doesNotMatch(textOf(el), /Not on this computer/);
});

test("on your own identity: each wallet's daily limit, recovery code and recovery contacts as a count", async () => {
  const { el } = await drawn();
  const p = textOf(rowOf(el, FX.PRIMARY));
  // the recovery code named in full the first time only
  assert.match(p, /Rabby can send up to 100\.00 \$fake6529 a day\. Above that, you also need your recovery code \(a backup code you keep on paper\)\./);
  assert.match(p, /Recovery set · 1 recovery contact/);
  assert.equal((textOf(el).match(/a backup code you keep on paper/g) || []).length, 1);
  assert.doesNotMatch(textOf(el), /seed|alone pays/i);
  // never who the contact is
  assert.doesNotMatch(p, /0x4e1f/i);
  const m = textOf(rowOf(el, FX.MADE));
  assert.match(m, /This computer can send up to 250\.00 \$fake6529 a day\. Above that, you also need your recovery code\./);
  // no contact: the way to add one, where this computer offers it, never a bare "No recovery contact"
  assert.match(m, /Recovery set · Add a recovery contact/);
  assert.ok(hrefs(rowOf(el, FX.MADE)).includes("/wallet/contact"));
  // a wallet with no rules, or none of its own backup: the same words Control and safety uses
  assert.match(textOf(rowOf(el, FX.VALIDATOR)), /No recovery set/);
  assert.doesNotMatch(textOf(rowOf(el, FX.PRIMARY)), /No recovery set/);
  // no daily limit on a wallet this computer can't use: how to set one
  assert.match(textOf(rowOf(el, FX.VALIDATOR)), /This wallet has no daily limit yet\. To set one, use it on this computer first\./);
  assert.doesNotMatch(textOf(el), /any amount/);
});

test("on your own identity: the actions open today's own screens", async () => {
  const { el } = await drawn();
  const prim = rowOf(el, FX.PRIMARY), made = rowOf(el, FX.MADE), val = rowOf(el, FX.VALIDATOR);
  assert.ok(hrefs(prim).includes(`/transactions/send?from=${FX.PRIMARY.toLowerCase()}`));
  // it holds 0.00: no Send
  assert.ok(!hrefs(made).includes("/wallet/pay"));
  assert.ok(hrefs(made).includes("/wallet/limit"));
  // Request, and the wallet's own page, now at /wallet/home (/wallet opens the identity page)
  assert.ok(hrefs(made).includes("/wallet/request"));
  assert.ok(hrefs(made).includes(`/wallet/home?wallet=${FX.MADE.toLowerCase()}`));
  assert.match(textOf(made), /Ask for \$fake6529 Change the daily limit Open this wallet/);
  assert.doesNotMatch(textOf(made), /Send/);
  // every wallet this computer remembers opens its own page, Rabby's too; the
  // validator's wallet, which this computer doesn't remember, has none
  assert.ok(hrefs(prim).includes(`/wallet/home?wallet=${FX.PRIMARY.toLowerCase()}`));
  assert.ok(!hrefs(val).some((u) => u.startsWith("/wallet/home")));
  // the validator's wallet: Claim what waits for it, and Use it on this computer
  // what waits for a wallet this computer can't use yet: which wallet, and what comes first
  assert.match(textOf(val), /25\.00 \$fake6529 waits for 0xa1c4…9f02\. To claim it, use it on this computer first\./);
  assert.ok(!hrefs(val).includes("/claim"));
  assert.ok(buttonsOf(val).includes("Use it on this computer"));
  assert.ok(!hrefs(val).some((u) => /^\/transactions\/send/.test(u)), "no Send from a wallet this computer can't use");
  // Add a wallet and Lost access?
  assert.ok(hrefs(el).includes("/identity/wallets/add"));
  assert.match(textOf(el), /Make a new wallet on this computer and add it to northlight in one step Coming/);
  assert.match(textOf(el), /Add \$fake6529 to a wallet yourself, without asking someone to send it Coming/);
  assert.ok(hrefs(el).includes("/wallet/new#find"));
  assert.ok(hrefs(el).includes("/wallet/lost"));
  assert.ok(!hrefs(el).includes("/wallet/help"), "Help someone only when this computer agreed to help");
});

test("Leave this identity: on the wallet that signs here, through Identity's own form", async () => {
  const { el, went, S } = await drawn({ path: "/wallet" });
  const leave = all(el, "button").filter((b) => textOf(b) === "Leave this identity");
  assert.equal(leave.length, 1);
  assert.equal(leave[0].getAttribute("aria-label"), "Leave this identity: 0xa1c4…9f02");
  leave[0].click();
  assert.equal(S.idf.target, FX.VALIDATOR.toLowerCase());
  // the form keeps its wallet only when opened from Identity
  assert.deepEqual(went, ["/identity", "/identity/wallets/remove"]);
});

test("a wallet app's wallet with no daily limit: Daily limit opens the wallet app's step for that wallet", async () => {
  // Rabby connected in this tab on the validator's wallet (Use it on this
  // computer); the page asks wallet apps nothing but to connect and sign
  rabbyConnects = [FX.VALIDATOR];
  try {
    const c = await drawn();
    all(rowOf(c.el, FX.VALIDATOR), "button").find((x) => textOf(x) === "Use it on this computer").click();
    all(rowOf(IW.render(c.ctx, dataFor(c.ctx)), FX.VALIDATOR), "button").find((x) => textOf(x) === "Rabby").click();
    await settle();
    const el = IW.render(c.ctx, dataFor(c.ctx));
    const val = rowOf(el, FX.VALIDATOR);
    assert.match(textOf(val), /Rabby, in this browser/);
    assert.match(textOf(val), /This wallet has no daily limit yet\. With one, Rabby can send up to a set amount a day; above that, you also need your recovery code/);
    assert.ok(hrefs(val).includes(`/wallet/protect?wallet=${FX.VALIDATOR.toLowerCase()}`));
    assert.ok(buttonsOf(val).includes("Set a daily limit"));
    // and what waits for it goes in through Claim, into this wallet
    assert.match(textOf(val), /Claim 25\.00 \$fake6529 into 0xa1c4…9f02/);
    assert.ok(hrefs(val).includes("/claim"));
    assert.ok(hrefs(val).includes(`/transactions/send?from=${FX.VALIDATOR.toLowerCase()}`));
    assert.ok(!buttonsOf(val).includes("Use it on this computer"));
  } finally { rabbyAccounts = [FX.PRIMARY]; rabbyConnects = [FX.PRIMARY]; }
});

test("Use it on this computer: the wallet apps by name, and the one chosen must have this wallet", async () => {
  const c = await drawn();
  const press = (el, label) => { const b = all(el, "button").find((x) => textOf(x) === label); assert.ok(b, label); b.click(); };
  press(rowOf(c.el, FX.VALIDATOR), "Use it on this computer");
  let el = IW.render(c.ctx, dataFor(c.ctx));
  let val = rowOf(el, FX.VALIDATOR);
  assert.match(textOf(val), /Use 0xa1c4…9f02 on this computer Which wallet app has it\? Rabby/);
  assert.match(textOf(val), /Not in any wallet app here\? Recover a wallet/);
  // Rabby on another account
  rabbyConnects = [FX.PRIMARY];
  press(val, "Rabby");
  await settle();
  el = IW.render(c.ctx, dataFor(c.ctx));
  assert.match(textOf(rowOf(el, FX.VALIDATOR)), /Rabby is on 0x5eed…a1b2, which isn't this wallet\. Switch Rabby to 0xa1c4…9f02\./);
  // then on this one
  rabbyConnects = [FX.VALIDATOR];
  rabbyAccounts = [FX.PRIMARY, FX.VALIDATOR];
  try {
    press(rowOf(el, FX.VALIDATOR), "Rabby");
    await settle();
    el = IW.render(c.ctx, dataFor(c.ctx));
    assert.match(textOf(rowOf(el, FX.VALIDATOR)), /Rabby has it\. This computer can use it now\./);
  } finally { rabbyAccounts = [FX.PRIMARY]; rabbyConnects = [FX.PRIMARY]; }
});

test("in the app's window, Use it on this computer opens in the browser with the wallet app's sentence", async () => {
  const c = await drawn({ app: true });
  const b = all(rowOf(c.el, FX.VALIDATOR), "button").find((x) => textOf(x) === "Use it on this computer");
  assert.ok(b);
  b.click();
  const el = IW.render(c.ctx, dataFor(c.ctx));
  const val = textOf(rowOf(el, FX.VALIDATOR));
  assert.match(val, /Rabby runs in your browser, so this step opens there\./);
  assert.match(val, /Open in your browser/);
  // the window lists no wallet apps of its own
  assert.doesNotMatch(val, /Which wallet app has it\?/);
  // the window says once what a wallet's action does there, and never "in this browser"
  assert.equal((textOf(el).match(/In this window, a wallet's actions open in your browser./g) || []).length, 1);
  assert.doesNotMatch(textOf(el), /in this browser/);
  // the wallet app this computer set a daily limit with, by the name it saved
  assert.match(textOf(rowOf(el, FX.PRIMARY)), /Rabby, in your browser/);
  // and Send from it, which opens in the browser from Send's own page
  assert.ok(hrefs(rowOf(el, FX.PRIMARY)).includes(`/transactions/send?from=${FX.PRIMARY.toLowerCase()}`));
});

test("a leftover shows only above 0, with Move it to a wallet for you alone", async () => {
  const acct = `/api/v1/chain/account/${FX.PRINCIPAL}`;
  const routes = { ...FX.routes, [acct]: { ...FX.routes[acct], holdings: { ...FX.routes[acct].holdings, identity: "25000000000000000000", total: "15705500000000000000000" } } };
  const mine = await drawn({ routes });
  assert.match(mine.text, /25\.00 \$fake6529 isn't in any wallet yet\. Move it to a wallet/);
  // the identity's figure stays the sum of its wallets
  assert.match(mine.text, /northlight's 3 wallets hold 15,680\.50 \$fake6529\./);
  assert.ok(hrefs(mine.el).includes("/identity/move"));
  const other = await drawn({ routes, mine: false });
  assert.match(other.text, /25\.00 \$fake6529 isn't in any wallet yet\./);
  assert.doesNotMatch(other.text, /Move it to a wallet/);
  const none = await drawn();
  assert.doesNotMatch(none.text, /isn't in any wallet yet/);
});

test("the wallet count shows only at the cap, the chain's most as the node gives it, never a number of its own", async () => {
  const many = (n) => Array.from({ length: n }, (_, i) => "0x" + (i + 1).toString(16).padStart(40, "0"));
  // each wallet holding 0, so the total line shows
  const routesFor = (n) => ({ ...FX.routes, [`/api/v1/chain/account/${FX.PRINCIPAL}`]: { holdings: { total: "0", identity: "0", wallets: many(n).map((address) => ({ address, amount: "0" })) } } });
  const at = (n, cap) => drawn({ identity: { ...FX.IDENTITY, wallets: many(n), primary: many(n)[0] }, routes: routesFor(n), cap });
  assert.match((await drawn()).text, /3 wallets hold/);
  // the chain's most (GET ops maxWalletsPerIdentity) as the rule set sets it
  for (const cap of [16, 4]) {
    assert.match((await at(cap - 1, cap)).text, new RegExp(`${cap - 1} wallets hold`));
    assert.doesNotMatch((await at(cap - 1, cap)).text, /the most an identity holds/);
    const full = await at(cap, cap);
    assert.match(full.text, new RegExp(`${cap} of ${cap}, the most an identity holds\\.`));
    assert.doesNotMatch(full.text, /Add a wallet/);
  }
  // a node that doesn't give it, or before it is read: full at 16, the
  // most any rule set allows, said with no number; under it, Add a wallet
  for (const cap of [undefined, null, "x", 0]) {
    const unknown = await at(16, cap);
    assert.doesNotMatch(unknown.text, /of 16|the most an identity holds|Add a wallet/);
    assert.match(unknown.text, /No more wallets can join this identity\./);
    const under = await at(15, cap);
    assert.match(under.text, /Add a wallet/);
    assert.doesNotMatch(under.text, /No more wallets can join/);
  }
});

test("a read that failed says so in one line, and the rest still shows", async () => {
  const routes = { ...FX.routes, [`/api/v1/chain/account/${FX.PRINCIPAL}`]: { error: "This validator didn't answer.", status: 503 } };
  const { el, text } = await drawn({ routes, mine: false });
  assert.match(text, /This validator didn't answer for this part\. It asks again in a few seconds\./);
  assert.equal(all(el, "li").filter((li) => li.getAttribute("data-wallet")).length, 3);
});

test("one wallet: its own words, and no Leave", async () => {
  const one = { ...FX.IDENTITY, wallets: [FX.PRIMARY] };
  const { text } = await drawn({ identity: one });
  assert.match(text, /northlight's wallet holds 12,480\.50 \$fake6529\./);
  assert.doesNotMatch(text, /Leave this identity/);
});

test("the old page's lines under the wallets: one wallet can't leave; under signing rules Remove a wallet works", async () => {
  const one = await drawn({ identity: { ...FX.IDENTITY, wallets: [FX.PRIMARY] } });
  assert.match(one.text, /An identity keeps at least one wallet, so this one can't leave\./);
  const many = await drawn();
  assert.match(many.text, /Remove another wallet from your identity Coming/);
  // signing rules in force: their own Remove a wallet screen
  const c = ctxFor();
  c.S.rv = { id: { policy: { members: [] } }, idFor: FX.PRINCIPAL.toLowerCase() };
  IW.resetApps();
  const el = IW.render(c.ctx, dataFor(c.ctx));
  assert.match(textOf(el), /Your signing rules decide who removes another wallet\. Remove a wallet/);
  assert.ok(hrefs(el).includes("/identity/rules/remove"));
});

test("a wallet app's wallet this computer remembers reaches its own page (Lock, Unlock, records), first or not", async () => {
  const session = { admin: true, mode: "node", app: false, wallets: { wallets: [FX.session.wallets.wallets[1], FX.session.wallets.wallets[0]] } };
  const { el } = await drawn({ session });
  assert.ok(hrefs(rowOf(el, FX.PRIMARY)).includes(`/wallet/home?wallet=${FX.PRIMARY.toLowerCase()}`));
  // remembered second: the same link
  assert.ok(hrefs(rowOf((await drawn()).el, FX.PRIMARY)).includes(`/wallet/home?wallet=${FX.PRIMARY.toLowerCase()}`));
  assert.match(textOf(rowOf(el, FX.PRIMARY)), /Open this wallet/);
});

test("the choice of the wallet that stands for your identity is Wallets and money's coming row, yours alone", async () => {
  const mine = await drawn();
  assert.match(mine.text, /Choose which wallet stands for your identity Coming/);
  const other = await drawn({ mine: false });
  assert.doesNotMatch(other.text, /which wallet stands for/);
});

const tip = (at = "head") => ({ at, height: 15, time: 100, network: "0x" + "51".repeat(32), root: "0x" + "13".repeat(32) });
const readsAt = (id, at = "head") => ({
  championTip: { data: { ready: true, [at]: tip(at) } },
  championIdentity: { read: tip(at), data: id },
});

test("Champion wallet checks the head, exact fees and freeze before offering Send", async () => {
  const identity = { ...FX.IDENTITY, wallets: [FX.PRIMARY], champion: true };
  const { ctx } = await drawn({ identity });
  const p = identity.principalId;
  const path = () => IW.reads(ctx).find((r) => r.key === "championLevel").url;
  assert.equal(path(), `/api/v1/chain/id/level/${p}?at=head`);
  const state = { paused: false, frozen: false, dailyOutCap: "1000000000000000000", capLeftToday: "1" };
  const answer = (s = state, at = "head") => ({ read: tip(at), data: { principalId: p, champion: s } });
  const account = { account: p, as_of: { height: 15, time: 100 },
    holdings: { wallets: [{ address: FX.PRIMARY, amount: "10000" }] } };
  const panel = (a, overrides = {}) => IW.render(ctx, {
    ...dataFor(ctx), account, ...readsAt(identity, a?.read?.at), championLevel: a, ...overrides,
  });
  const sends = (el) => hrefs(el).includes(`/transactions/send?from=${FX.PRIMARY.toLowerCase()}`);
  const good = panel(answer());
  assert.match(textOf(good), /0\.000000000000000001 of 1 /);
  assert.ok(sends(good));
  assert.ok(!buttonsOf(good).includes("Add a wallet"));
  for (const a of [undefined, { status: 503, error: "no_lists" }, answer(null),
    answer({ ...state, paused: true }), answer({ ...state, frozen: true }), answer({ ...state, capLeftToday: "0" }),
    answer({ ...state, dailyOutCap: "0" }), answer({ ...state, capLeftToday: "9".repeat(48) }),
    { ...answer(), data: { principalId: "0x" + "43".repeat(32), champion: state } }]) {
    assert.ok(!sends(panel(a)));
  }
  const other = "0x" + "7f".repeat(32);
  for (const wrong of [{ height: 14 }, { root: other }, { network: other }, { time: 99 }]) {
    const stale = panel({ ...answer(), read: { ...tip(), ...wrong } });
    assert.ok(!sends(stale));
    assert.doesNotMatch(textOf(stale), /0\.000000000000000001/);
    assert.ok(!sends(panel(answer(), { championIdentity: { read: { ...tip(), ...wrong }, data: identity } })));
  }
  for (const override of [readsAt({ ...identity, principalId: other }), readsAt({ ...identity, wallets: [FX.MADE] }),
    { account: { ...account, account: other } }, { account: { ...account, as_of: { height: 16, time: 101 } } },
    { championTip: undefined }, { championIdentity: undefined }]) assert.ok(!sends(panel(answer(), override)));
  assert.ok(sends(panel(answer())));
  all(good, "button").find((b) => textOf(b) === "Show finalized records").click();
  assert.ok(path().endsWith("?at=finalized"));
  assert.doesNotMatch(textOf(panel(answer())), /0\.000000000000000001/);
  assert.match(textOf(panel(answer(state, "finalized"))), /Finalized block 15/);
  assert.ok(!sends(panel(answer(state, "finalized"))));
});

test("Founders can page through sparse records without adopting another identity's wallet", () => {
  const { ctx } = ctxFor({ mine: false, identity: { ...FX.IDENTITY, championFounder: true } });
  const p = ctx.principalId;
  const path = () => IW.reads(ctx).find((r) => r.key.startsWith("championList:")).url;
  const first = `/api/v1/chain/id/champions?founder=${p}&limit=10&at=head`;
  assert.equal(path(), first);
  const key = () => IW.reads(ctx).find((r) => r.url === path()).key;
  const old = key();
  const show = (data, next = null, k = key()) => IW.render(ctx, { ...readsAt(ctx.identity), [k]: { read: tip(), data, next } });
  all(show([], "0"), "button").find((b) => textOf(b) === "Next page").click();
  assert.equal(path(), first + "&after=0");
  const champion = "0x" + "ac".repeat(32);
  const row = { index: 1, founder: p, champion, charterHash: "0x" + "de".repeat(32), paused: true, dailyOutCap: "15",
    identity: { principalId: champion, handle: "rowname", champion: true, wallets: [FX.PRIMARY] }, level: null };
  assert.notEqual(key(), old);
  assert.doesNotMatch(textOf(show([row], null, old)), /rowname/);
  assert.doesNotMatch(textOf(show([{ ...row, index: 0 }])), /rowname/);
  const page = show([row]);
  assert.match(textOf(page), /remaining limit unavailable/);
  assert.ok(hrefs(page).includes(`/identity/${champion}`));
  assert.ok(hrefs(page).includes(`/chain/account/${FX.PRIMARY.toLowerCase()}`));
  assert.ok(!hrefs(page).some((url) => /send|draft|submit/.test(url)));
  for (const bad of [{ ...row, founder: champion }, { ...row, identity: { ...row.identity, principalId: p } },
    { ...row, identity: { ...row.identity, wallets: FX.WALLETS } }]) {
    assert.doesNotMatch(textOf(show([bad])), /rowname/);
  }
  assert.ok(!buttonsOf(show([], "0")).includes("Next page"));
  all(page, "button").find((b) => textOf(b) === "First page").click();
  assert.equal(path(), first);
});

test("Champion wire forms are version specific and do not assign new signing paths", async () => {
  const { txTypeOf, CHAMPION_FORMS } = await import(DIR + "chain.js");
  for (const [op, name] of [[0x1101, "ChampionCreate"], [0x1134, "StoreRootSet"], [0x1135, "ChampionUpdate"], [0x1137, "ChampionRelease"]]) {
    assert.equal(txTypeOf(op, 1).primary, name);
    assert.equal(txTypeOf(op, 1, 2), null);
    assert.equal(txTypeOf(op, 2), null);
  }
  const allowed = [
    [0x110d, 2, "MANDATE_SET", "MandateSet2"],
    [0x1112, 3, "KEY_COMMITTEE_RESHARE", "KeyCommitteeReshare3"],
    [0x1113, 1, "CHAMPION_VOTE", "ChampionVote"],
    [0x1113, 2, "CHAMPION_VOTE", "ChampionVote2"],
    [0x1114, 1, "CHAMPION_FINDING", "ChampionFinding"],
    [0x1103, 4, "CHAMPION_ACT", "ChampionAct4"],
  ];
  assert.deepEqual(CHAMPION_FORMS.map(({ op, version, name, primary }) => [op, version, name, primary]), allowed);
  for (const op of [0x1136, 0x1103, 0x1106, 0x1107, 0x1108, 0x110a, 0x110b, 0x110c, 0x110d, 0x1110, 0x1112, 0x1113, 0x1114]) {
    for (const version of [0, 1, 2, 3, 4, 5]) {
      const i = allowed.findIndex(([code, v]) => code === op && version === v);
      const form = i < 0 ? null : CHAMPION_FORMS[i];
      assert.equal(txTypeOf(op, version), form);
      assert.equal(txTypeOf(op, version, 1), form);
      assert.equal(txTypeOf(op, version, 2), null);
    }
  }
  assert.deepEqual(txTypeOf(0x110d, 2).body, [["action", "bytes"]]);
  assert.deepEqual(txTypeOf(0x1113, 1).body, [["actDigest", "bytes32"], ["choice", "uint8"]]);
  assert.deepEqual(txTypeOf(0x1113, 2).body, [["actDigest", "bytes32"], ["cut", "bytes32"], ["index", "uint64"], ["prior", "bytes32"]]);
});
