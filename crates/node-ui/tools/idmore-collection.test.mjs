// The identity page's Collected and created (idcollection.js): what the
// identity holds across all its wallets, as counts and its first pieces,
// and what it made, from this node's routes only. Anyone viewing the
// identity sees it. What the node doesn't serve yet (Memes cards, a
// gallery of every wallet, assets it issued, AI models it listed) shows
// as coming, never dropped. Every key and figure is made up
// (idfix-more.mjs).
//
//   node --test crates/node-ui/tools/idmore-collection.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const C = await import("../assets/idcollection.js");
const X = await import("./idfix-more.mjs");
// the page's clock: a day outside this year carries its year
Date.now = () => X.NOW;

const ctx = (o = {}) => ({ principalId: X.P, identity: X.IDENTITY, mine: true, session: {}, app: false, now: X.NOW, go() {}, rerender() {}, ...o });
const draw = (c, data) => C.render(c, data === undefined ? X.dataRounds(C, c) : data);
const comings = (el) => all(el, "div.idp-coming").map((d) => textOf(d));
const links = (el) => all(el, "a").map((a) => [textOf(a), a.getAttribute("href")]);

test("its reads are this node's: works and collections by the identity, holdings and assets by each wallet", () => {
  const r = C.reads(ctx());
  assert.equal(C.SECTION.title, "Collected and created");
  for (const { url } of r) assert.match(url, /^\/api\/v1\/chain\/id\//);
  const urls = r.map((x) => x.url);
  assert.ok(urls.includes(`/api/v1/chain/id/works/by-identity/${X.P}?at=head&limit=200`));
  assert.ok(urls.includes(`/api/v1/chain/id/collections/by-identity/${X.P}?at=head&limit=200`));
  for (const w of X.WALLETS) {
    assert.ok(urls.includes(`/api/v1/chain/id/holdings/by-wallet/${w}?at=head&limit=1000`), w);
    assert.ok(urls.includes(`/api/v1/chain/id/assets/by-wallet/${w}?at=head&limit=100`), w);
  }
  assert.equal(r.length, 2 + 2 * X.WALLETS.length);
  assert.deepEqual(C.reads(ctx({ principalId: null, identity: null })), []);
});

test("what it holds is summed across its wallets: units and works, the first three pieces, assets by symbol", () => {
  const el = draw(ctx());
  const t = textOf(el);
  // W1 holds 3 + 1 of its works and 5 + 2 of others; W2 2 more of work 1 and 1 other
  assert.match(t, /NFTs on the 6529 chain 14 NFTs on the 6529 chain, from 5 works/);
  const pieces = all(all(el, "div.idm-holds")[0], "ul.idm-list")[0];
  assert.equal(all(pieces, "li").length, 4, "three pieces and the rest as a count");
  assert.match(textOf(pieces), /· 5 NFTs .*· 5 NFTs .*· 2 NFTs and 2 more$/);
  for (const a of all(pieces, "a")) assert.match(a.getAttribute("href"), /^\/nft\/work\/0x[0-9a-f]{64}$/);
  // GLOW is held in two wallets: one line, the sum
  assert.match(t, /Other assets 2 assets 1,500\.00 GLOW 40.00 TIDE/);
  assert.ok(links(el).some(([w, href]) => w === "1,500.00 GLOW" && /^\/asset\/0x[0-9a-f]{64}$/.test(href)));
});

test("what it made counts only works it made or co-created and collections it created, newest first", () => {
  const el = draw(ctx());
  const made = textOf(all(el, "div.idm-made")[0]);
  // four works come back; one it only controls is left out
  assert.match(made, /Works 3 works, 1 still a draft A draft work, proposed Fri 4 Dec A work, made Fri 27 Nov A work, made Sat 21 Nov/);
  assert.match(made, /Collections 1 collection A collection by northlight, started Fri 20 Nov · 3 works/);
  assert.equal(C.madeWorks(X.P, X.routes[`/api/v1/chain/id/works/by-identity/${X.P}?at=head&limit=200`].data.works).length, 3);
});

test("what the node doesn't serve yet shows as coming; on your own page in your words", () => {
  for (const mine of [true, false]) assert.deepEqual(comings(draw(ctx({ mine }))), ["Memes and other Ethereum NFTs: wallet by wallet and the full gallery Coming", "Names of works and collections, shared between validators Coming"]);
});

test("anyone sees the collection: another viewer gets the same figures, said of it, not you", () => {
  const you = textOf(draw(ctx())), them = textOf(draw(ctx({ mine: false })));
  assert.match(you, /^What you hold /);
  assert.match(them, /^What it holds /);
  assert.match(them, /What it made/);
  assert.doesNotMatch(them, /\byou\b/i);
  const bare = (t) => t.replace(/What (you|it) (holds?|made)/g, "");
  assert.equal(bare(them), bare(you));
});

test("no hex and no invented name: a work by its maker and day, distinct rows, from what the reads serve", () => {
  const t = textOf(draw(ctx()));
  assert.doesNotMatch(t, /0x[0-9a-f]/i);
  assert.doesNotMatch(t, /Untitled/);
  assert.match(t, /A work by northlight, made Sat 21 Nov · 5 NFTs/);
  assert.match(t, /A work by saltmarsh, made Thu 12 Nov · 5 NFTs/);
  assert.match(t, /A work by lanternfish, made Fri 13 Nov · 2 NFTs/);
  // two rows that would read the same get their edition counts
  const data = X.dataRounds(C, ctx());
  for (const k of Object.keys(data)) if (k.startsWith("work:")) data[k] = { data: { ...data[k].data, bornMs: Date.UTC(2026, 10, 12, 16), maker: data[k].data.maker } };
  const same = all(all(draw(ctx(), data), "div.idm-holds")[0], "li").map(textOf);
  assert.equal(new Set(same).size, same.length, same.join(" | "));
});

test("the section sits in the page's full-width card", () => {
  const el = draw(ctx());
  assert.ok(el.classList.contains("card") && el.classList.contains("idp-card"));
});

test("a read that fails says so in one plain line; a wallet with nothing is a plain none; reading says reading", () => {
  const data = X.dataFor(C.reads(ctx()));
  for (const w of X.WALLETS) data[`nfts:${w}`] = { error: { status: 500 } };
  data.works = { error: "timeout" };
  let t = textOf(draw(ctx(), data));
  assert.match(t, /This validator didn't answer for its NFTs\. Try again in a minute\./);
  assert.match(t, /This validator didn't answer for its works\. Try again in a minute\./);
  // the rest still shows
  assert.match(t, /1,500\.00 GLOW/);
  // one wallet's read failing: the rest's pieces, and a line
  const some = X.dataFor(C.reads(ctx()));
  some[`nfts:${X.W2}`] = { error: { status: 503 } };
  t = textOf(draw(ctx(), some));
  assert.match(t, /11 NFTs on the 6529 chain, from 4 works/);
  assert.match(t, /Some of your wallets' NFTs couldn't be read\./);
  // nothing anywhere (404s and empty lists)
  const none = {};
  for (const { key } of C.reads(ctx())) none[key] = { error: { status: 404 } };
  t = textOf(draw(ctx(), none));
  assert.match(t, /No NFTs on the 6529 chain yet\. .*No other assets yet\. .*No works yet\. .*No collections yet\./);
  // still reading
  t = textOf(draw(ctx(), {}));
  assert.match(t, /Reading its NFTs… .*Reading its assets… .*Reading its works… .*Reading its collections…/);
});

test("the chain's own currency is the wallets' balance, never an other asset", () => {
  // the node lists each wallet's $fake6529 as a kind-1 row of assets/by-wallet
  const rows = X.routes[`/api/v1/chain/id/assets/by-wallet/${X.W1}?at=head&limit=100`].data;
  assert.ok(rows.some((r) => Number(r.kind) === 1), "the fixture has the currency row");
  const t = textOf(all(draw(ctx()), "div.idm-assets")[0]);
  assert.match(t, /Other assets 2 assets 1,500\.00 GLOW 40\.00 TIDE/);
  assert.doesNotMatch(t, /fake6529/);
  assert.equal(C.heldAssets(rows).length, 2);
});
