// The identity page (assets/idpage.js) and its first three sections
// (idwho.js, idneeds.js, idstanding.js): where it opens, the sections in
// their order, the "coming" row, who sees what (anything that needs you only
// on this validator's own identity, and only with an item), the words of
// each section, and a read that fails as one plain line. The node's answers
// are tools/idfix-shell.mjs's, every handle, wallet and figure made up.
//
//   node --test crates/node-ui/tools/idpage.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
installDom();
const X = await import("../assets/idpage.js");
const WHO = await import("../assets/idwho.js");
const NEEDS = await import("../assets/idneeds.js");
const ST = await import("../assets/idstanding.js");
const F = await import("./idfix-shell.mjs");
await X.loaded;
// the other sections' files, absent or not, stand aside here: these tests
// hold the shell and its own three sections
X.useSections({ wallets: null, validators: null, collection: null, control: null, history: null });

const CHAIN = { state: "live", rule_version: 12, network_id: "0x" + "4e".repeat(32), currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const dataOfRoute = (r) => (r && r.__status ? { error: r.__status === 404 ? "Not on this validator." : X.READ_FAILED, status: r.__status } : r);
// the page's state as app.js holds it once every read answered
function state(o = {}) {
  const routes = { ...F.routes, ...(o.routes || {}) };
  const answers = {};
  for (const [url, v] of Object.entries(routes)) answers[url] = dataOfRoute(v);
  const ID = "/api/v1/chain/id";
  const docs = {};
  for (const [url, v] of Object.entries(routes)) { const m = /\/docs\/(0x[0-9a-f]{64})$/.exec(url); if (m) docs[m[1]] = v.__status ? null : v.data; }
  const mine = "mine" in o ? o.mine : F.MINE;
  return {
    path: o.path || "/identity", session: { admin: o.admin !== false, mode: "node", reads: true }, chain: CHAIN,
    chainMe: { wallet: F.VALIDATOR }, awards: { account: F.VALIDATOR }, now: () => F.NOW / 1000,
    idv: { ops: routes[`${ID}/ops`].data, membership: routes[`${ID}/membership?at=head`].data, mine, mineFor: F.VALIDATOR, totals: routes[`${ID}/ratings/totals/${F.P}?at=head`].data,
      stmts: routes[`${ID}/identities/${F.P}/statements?at=head`].data, docs, tx: {} },
    idp: { answers, ownAt: {}, seq: 0, visit: null, since: 0 },
  };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S) => X.idPage(S, actions());
const words = (S) => textOf(view(S).main);
const sections = (main) => all(main, "section.idp-sec").map((s) => s.id.replace(/^idp-/, ""));

// ---------------------------------------------------------------- where it opens
test("the page opens at /identity, /wallet, and another identity by its ID or a wallet", () => {
  for (const p of ["/identity", "/wallet", `/identity/${F.OTHER}`, `/identity/${F.OTHER_W1}`]) assert.ok(X.isIdPagePath(p), p);
  for (const p of ["/identity/handle", "/identity/wallets/add", "/identity/tx/" + "0x" + "ab".repeat(32), "/wallet/pay", "/wallet/home", "/identities"]) assert.ok(!X.isIdPagePath(p), p);
  assert.deepEqual(X.viewedOf("/identity"), { kind: "mine", id: null });
  assert.deepEqual(X.viewedOf(`/identity/${F.OTHER.toUpperCase().replace("0X", "0x")}`), { kind: "principal", id: F.OTHER });
  assert.deepEqual(X.viewedOf(`/identity/${F.OTHER_W1}`), { kind: "wallet", id: F.OTHER_W1 });
});

test("one tab, Identity: the Wallet tab is gone and /wallet still opens", async () => {
  const N = await import("../assets/nav.js");
  assert.ok(N.TABS.some((t) => t.route === "/identity" && t.label === "Identity"));
  assert.ok(!N.TABS.some((t) => t.route === "/wallet" || t.label === "Wallet"));
  const v = view(state({ path: "/wallet" }));
  assert.equal(v.top.on, "identity");
  assert.equal(v.title, "Identity");
  // the wallets section to open at, once its file draws it
  X.useSections({ wallets: { SECTION: { id: "wallets", title: "Wallets and money" }, reads: () => [], render: () => document.createElement("div") } });
  try { assert.ok(all(view(state({ path: "/wallet" })).main, "section#idp-wallets").length === 1, "the wallets section is there to open at"); } finally { X.useSections({ wallets: null }); }
});

test("the eight sections in the spec's order; every Coming row in one Coming soon list", () => {
  const main = view(state()).main;
  // sections not built here are rows of Coming soon, at the end
  // what needs you is its own box inside Who this is, on the first screen
  // the details open the Identity tab's part, after the header
  assert.deepEqual(sections(main), ["who", "identity", "standing", "soon"]);
  assert.equal(all(all(main, "section#idp-who")[0], "section#idp-needs").length, 1);
  assert.deepEqual(X.ORDER.map((o) => o.title), ["Who this is", "Anything that needs you", "Standing", "Wallets and money", "Validators", "Collected and created", "Control and safety", "History"]);
  assert.equal(textOf(all(main, "section#idp-soon")[0]), "Coming soon Remove a website link Identity Upload your own picture and banner Identity TDH a day Identity Wallets and money Wallets Validators Validators Collected and created Collected Control and safety Control History History");
  // no dashed Coming row is left inside a section
  for (const id of ["who", "needs", "standing"]) assert.equal(all(all(main, `section#idp-${id}`)[0] || main, "div.idp-coming").length, id === "needs" || all(main, `section#idp-${id}`).length ? 0 : 0, id);
  // the coming row, the same words everywhere: the label, then "Coming"
  assert.equal(textOf(X.coming("TDH a day")), "TDH a day Coming");
  // the tabs replace the phone's short index; with only the Identity part
  // on the page, there are none
  assert.equal(all(main, "nav.idp-index").length, 0);
  assert.equal(all(main, "nav.idp-tabs").length, 0);
  assert.equal(all(main, "span.idp-tabsmore").length, 0);
});

test("a section that throws is one plain line; the rest of the page stays", () => {
  X.useSections({ history: { SECTION: { id: "history", title: "History" }, reads: () => [], render: () => { throw new Error("boom"); } } });
  const orig = console.error; console.error = () => {};
  try {
    const t = words(state());
    assert.match(t, /History This part of the page couldn't be shown\. The rest of the page still works\./);
    assert.match(t, /northlight/);
  } finally { console.error = orig; X.useSections({ history: null }); }
});

// ---------------------------------------------------------------- 1 Who this is
test("who this is: name, level beside it, classification, words, since, actions", () => {
  const main = view(state()).main;
  const who = all(main, "section#idp-who")[0];
  const t = textOf(who);
  // 6529.io's order: the name with the level beside it, the classification,
  // one row of figures, then the words
  assert.match(t, /^Who this is northlight Level 134 Pseudonym • On the chain since 1 Nov 2026 • Validator on record since 1 Nov 2026 TDH 91,204,330 \+61,420 on Thu 10 Dec NIC 2,818,500 from 141 raters REP 4,952,507 from 236 raters Collecting since 2021\. Mostly Memes, some generative art\. northlight\.example/);
  // one About: the header's line is the Identity tab's About detail, not
  // the document's other words
  assert.doesNotMatch(t, /Collector and builder/);
  assert.match(t, /Manage handle Change your handle Release your handle Its page on Chain/);
  // the details: the Identity tab's part, after the tabs
  const tw = textOf(all(main, "section#idp-identity")[0]);
  assert.match(tw, /Website https:\/\/northlight\.example/);
  assert.match(tw, /About Collecting since 2021\. Mostly Memes, some generative art\./);
  // one row in a group: no heading over it; no device tag by default
  assert.match(tw, /Discord northlight Change Remove/);
  assert.doesNotMatch(tw, /Contact Discord|Set by a signed-in device/);
  assert.match(tw, /Edit your details/);
  // no coming row in the header
  assert.doesNotMatch(t, /Coming/);
  assert.doesNotMatch(tw, /Coming/);
  // the level ring with its wallets and their roles
  const ring = all(who, "svg.idring")[0];
  assert.equal(ring.getAttribute("aria-label"), "northlight: level 134, 3 wallets");
  assert.match(textOf(ring), /Primary/);
  assert.match(textOf(ring), /This validator/);
  const tree = all(who, "div.idtree")[0];
  assert.match(textOf(tree), /^134 Level 0x5eed…a1b2 Primary 0xa1c4…9f02 This validator 0x3c9e…71d4$/);
  // the banner in the document's two colours, and the picture, with no
  // picture checked, in the two drawn from the ID (the spec's table), as
  // attributes
  const stopsOf = (sel) => [...new Set(all(all(who, sel)[0], "stop").map((x) => x.getAttribute("stop-color")))];
  assert.deepEqual(stopsOf("svg.idp-bannersvg"), ["#1f3a8a", "#0f766e"]);
  assert.deepEqual(stopsOf("svg.idp-pfpsvg"), WHO.idColours(F.P));
  assert.equal(all(who, "[style]").length, 0);
  // the account's page on Chain
  assert.ok(all(who, "a").some((a) => a.getAttribute("href") === `/chain/account/${F.P}` && a.textContent === "Its page on Chain"));
});

test("who this is, without the document: colours from the ID, the rest coming, no handle: the primary", () => {
  const routes = { [`/api/v1/chain/id/docs/${F.DOC_CID}?principal=${F.P}`]: { __status: 404, body: {} } };
  const S = state({ routes, mine: { ...F.MINE, handle: null } });
  const main = view(S).main;
  const who = all(main, "section#idp-who")[0];
  const t = textOf(who);
  assert.match(t, /^Who this is 0x5eed…a1b2 Level 134 /);
  assert.match(textOf(all(main, "section#idp-soon")[0]), /Classification Identity/);
  assert.match(t, /Claim a handle/);
  const stops = [...new Set(all(who, "stop").map((x) => x.getAttribute("stop-color")))];
  assert.deepEqual(stops, WHO.idColours(F.P));
  // the same two on every node: drawn from the ID alone
  assert.deepEqual(WHO.idColours(F.P), WHO.idColours(F.P.toUpperCase().replace("0X", "0x")));
  assert.notDeepEqual(WHO.idColours(F.P), WHO.idColours(F.OTHER));
});

test("the profile document reads back its fields; bytes that aren't one read as none", () => {
  const got = WHO.docFields(F.routes[`/api/v1/chain/id/docs/${F.DOC_CID}?principal=${F.P}`]);
  assert.equal(got.classification, "PSEUDONYM");
  assert.equal(got.website, "https://northlight.example");
  assert.equal(WHO.profileFields(new Uint8Array([0, 0, 0, 3, 97, 98, 99])), null);
  assert.equal(WHO.profileFields(new Uint8Array([0, 0])), null);
  assert.equal(WHO.classWords("GOVERNMENT_NAME"), "Government name");
});

// ---------------------------------------------------------------- 2 Anything that needs you
test("anything that needs you: one box on the first screen, each item one line and one action", () => {
  const main = view(state()).main;
  const sec = all(all(main, "section#idp-who")[0], "section#idp-needs")[0];
  const items = all(sec, "li");
  assert.deepEqual(items.map((i) => i.getAttribute("data-need")), [`claim:${F.THIRD}`, `prop:${F.PROPOSAL}`]);
  assert.equal(textOf(sec), "Anything that needs you 250.00 $fake6529 waits for 0x3c9e…71d4. Use that wallet on this computer to claim it. Claim from Wallets A payment of 250.00 $fake6529 from shared wallet 0x8a2f…61b9 to 0x51a7…0f13 waits for your approval. 1 member has approved so far. Open the payment");
  // a wallet not used here: Claim opens its card, which says so and offers Use it on this computer
  const claim = all(items[0], "a")[0];
  assert.equal(claim.getAttribute("href"), "#idp-wallets");
  assert.equal(textOf(claim), "Claim from Wallets");
  assert.match(claim.getAttribute("class"), /\bbtn\b/);
  assert.equal(claim.getAttribute("data-nav"), null);
  assert.equal(all(items[1], "a")[0].getAttribute("href"), `/proposal/${F.PROPOSAL}`);
  // shown once: no second, longer listing further down
  assert.equal(all(main, "li.idp-need").length, 0);
  assert.equal(all(main, "section#idp-needs").length, 1);
});

test("anything that needs you shows only with an item, and only on your own identity", () => {
  const ID = "/api/v1/chain/id";
  const none = { ...Object.fromEntries(F.WALLETS.map((w) => [`${ID}/held/${w}?at=head`, { read: {}, data: { address: w, waitingForYou: [] } }])), [`${ID}/proposal/${F.PROPOSAL}?at=head`]: { read: {}, data: { takesApprovals: true, members: [{ address: F.PRIMARY, approved: true }] } } };
  const main = view(state({ routes: none })).main;
  assert.equal(all(main, "section#idp-needs").length, 0);
  assert.doesNotMatch(textOf(main), /needs you/i);
  // another identity's page: none of it, and none of its reads asked
  const other = view(state({ path: `/identity/${F.OTHER}` })).main;
  assert.equal(all(other, "section#idp-needs").length, 0);
  const ctx = X.contextOf(state({ path: `/identity/${F.OTHER}` }), actions());
  assert.equal(ctx.mine, false);
  assert.deepEqual(NEEDS.reads(ctx, {}), []);
  assert.deepEqual(NEEDS.needsOf(ctx, Object.fromEntries(Object.entries(F.routes).map(([k, v]) => [k, v]))), []);
});

test("a recovery under way says so; one this computer didn't start asks to stop it", () => {
  const ID = "/api/v1/chain/id";
  const at = F.NOW + 6 * 86_400_000;
  const routes = { [`${ID}/wallets/${F.THIRD}?at=head`]: { read: {}, data: { address: F.THIRD, policy: { members: [] }, pending: { kind: "recovery", appliesAtMs: at, txId: "0x" + "77".repeat(32) } } } };
  const sec = all(view(state({ routes })).main, "section#idp-needs")[0];
  const it = all(sec, "li").find((i) => i.getAttribute("data-need") === `recovery:${F.THIRD}`);
  assert.equal(textOf(it), "Check the recovery of 0x3c9e…71d4");
  assert.ok(it.classList.contains("alert"));
});

// ---------------------------------------------------------------- 3 Standing
test("standing: TDH on its day, NIC and REP with raters, the way to the next level", () => {
  const sec = all(view(state()).main, "section#idp-standing")[0];
  const t = textOf(sec);
  // the figures are on the ring card: Standing opens with the way to the next level
  assert.match(t, /^Standing Level 134 96,156,837 TDH \+ Rep 91,204,330 TDH 94\.8% 4,952,507 Rep 5\.2% 2,495,355 to Level 135 Per level Total 124 134 144 154 A level counts Rep and TDH together\. Each bar shows the cost of one level\. The colors at level 134 show the split of the full score\. ‹ Level 134 → 135 \+3,794,315 · 98,652,192 total › Reset REP by category/);
  // All categories' raters are people, counted from the ratings (236 of
  // 497 ratings); each category's are the chain's, one rating each
  assert.match(t, /REP by category Category REP Raters All categories 4,952,507 236 Builder 1,820,400 140 Artist 1,104,900 98 Collector 806,250 76 Community 512,000 61 Educator 300,100 41 Memes 208,857 37 The other 2 categories Category REP Raters Curation 120,000 26 Coding 80,000 18 A rater who rates in several categories counts once in All categories\./);
  assert.match(t, /Given to others REP 93,000 to 5 identities NIC 8,500 to 3 identities Give REP or NIC What these are TDH How long this identity.s wallets have held 6529 NFTs, counted each day. REP Points other identities give it, by category. NIC Other identities vouching that it is who it says it is\.$/);
  assert.equal(all(sec, "[style]").length, 0);
});

test("REP's raters are people: each rater once, from the node's pages of the ratings; else the chain's count of ratings", () => {
  const ID = "/api/v1/chain/id";
  const url = (after) => `${ID}/ratings/by-target/${F.P}?matter=rep&limit=${ST.RATER_PAGE}&at=head${after ? `&after=${after}` : ""}`;
  const ctx = { principalId: F.P, identity: F.MINE };
  const ratings = F.MINE.rep.raters;
  assert.equal(ratings, 497);
  const rows = F.routes[url(null)].data;
  assert.equal(rows.length, 497);
  // the chain's count of ratings is one per rater per category: 497 ratings, 236 people
  assert.equal(new Set(rows.map((r) => r.rater)).size, F.RATERS);
  const page = (rs, next = null) => ({ read: { at: "head" }, data: rs, next });
  const C = (i) => "0x" + i.toString(16).padStart(4, "0") + "ab";
  // the first page, then each from the one before's `next`, at most RATER_PAGES
  assert.deepEqual(ST.raterReads(ctx, {}).map((r) => [r.key, r.url]), [["raters0", url(null)]]);
  assert.deepEqual(ST.raterReads(ctx, { raters0: page(rows.slice(0, 2), C(1)) }).map((r) => r.url), [url(null), url(C(1))]);
  const full = Object.fromEntries([0, 1, 2, 3].map((i) => [`raters${i}`, page(rows.slice(i * 100, i * 100 + 100), C(i + 1))]));
  assert.equal(ST.raterReads(ctx, full).length, ST.RATER_PAGES);
  // the people across the pages, each once, whatever the case of their id
  const two = { raters0: page(rows.slice(0, 300), C(1)), raters1: page([...rows.slice(300), ...rows.slice(0, 5).map((r) => ({ ...r, rater: r.rater.toUpperCase().replace(/^0X/, "0x") }))]) };
  assert.deepEqual(ST.repRaters(ctx, two), { n: F.RATERS, people: true });
  assert.deepEqual(ST.repRaters(ctx, { raters0: page(rows) }), { n: F.RATERS, people: true });
  // still reading: nothing said yet
  assert.equal(ST.repRaters(ctx, {}), null);
  assert.equal(ST.repRaters(ctx, { raters0: page(rows.slice(0, 2), C(1)) }), null);
  // a page that failed, or more pages than the page reads: the chain's count of ratings
  assert.deepEqual(ST.repRaters(ctx, { raters0: page(rows.slice(0, 2), C(1)), raters1: { error: "x", status: 503 } }), { n: ratings, people: false });
  assert.deepEqual(ST.repRaters(ctx, full), { n: ratings, people: false });
  const many = { ...F.MINE, rep: { ...F.MINE.rep, raters: ST.RATER_PAGE * ST.RATER_PAGES + 1 } };
  assert.deepEqual(ST.raterReads({ ...ctx, identity: many }, {}), []);
  assert.deepEqual(ST.repRaters({ ...ctx, identity: many }, {}), { n: 4001, people: false });
  // no ratings: no reads, "no ratings yet"
  const none = { ...F.MINE, rep: { ...F.MINE.rep, raters: 0 } };
  assert.deepEqual(ST.raterReads({ ...ctx, identity: none }, {}), []);
  assert.equal(ST.ratersWords(ST.repRaters({ ...ctx, identity: none }, {})), "no ratings yet");
  assert.equal(ST.ratersWords({ n: 1, people: true }), "from 1 rater");
  assert.equal(ST.ratersWords({ n: 497, people: false }), "from 497 ratings");
  assert.equal(ST.ratersWords({ n: 1, people: false }), "from 1 rating");
  assert.equal(ST.ratersWords(null), null);
  // on the page: the header and All categories say people; with the read
  // failed, the header says ratings, All categories' raters is a dash, and
  // the note under the table says what the count is
  const failed = view(state({ routes: { [url(null)]: { __status: 503, body: {} } } })).main;
  const head = textOf(all(failed, "section#idp-who")[0]);
  assert.match(head, /REP 4,952,507 from 497 ratings/);
  assert.doesNotMatch(head, /from 497 raters|from 236 raters/);
  const st = all(failed, "section#idp-standing")[0];
  assert.equal(textOf(all(all(st, "table.idp-cats")[0], "tr")[1]), "All categories 4,952,507 –");
  assert.match(textOf(st), /All categories has 497 ratings\. A rater who rates in several categories gives one in each\./);
  assert.doesNotMatch(textOf(st), /counts once/);
  // while the pages are read: no rater line, no note, nothing that is a guess
  const reading = view(state({ routes: { [url(null)]: undefined } })).main;
  assert.match(textOf(all(reading, "section#idp-who")[0]), /REP 4,952,507 Collecting/);
  assert.doesNotMatch(textOf(reading), /from 497 r|from 236 r|counts once|gives one in each/);
  // NIC keeps the chain's raters: one category, so people
  assert.match(head, /NIC 2,818,500 from 141 raters/);
});

test("the level table is the chain's: 6529.io's to 100, then 4% a level", () => {
  assert.equal(ST.minScore(0), 0n);
  assert.equal(ST.minScore(10), 7500n);
  assert.equal(ST.minScore(11), 10000n);
  assert.equal(ST.minScore(100), 25_000_000n);
  assert.equal(ST.minScore(101), 26_000_000n);
  assert.equal(ST.minScore(102), 27_040_000n);
  assert.equal(ST.levelOf("96156837"), 134);
  assert.equal(ST.levelOf("-5"), 0);
  // a sum that doesn't sit in its level draws no bar
  assert.equal(ST.nextLevel({ level: 134, raw: "6156837" }), null);
  assert.deepEqual(ST.nextLevel({ level: 1, raw: "30" }), { level: 1, next: 2, need: "20", share: 0.2 });
});

test("REP and NIC given: totals and identities, 'at least' when there are more pages", () => {
  assert.deepEqual(ST.givenOf({ read: {}, data: [{ target: "0xa", value: 5 }, { target: "0xA", value: -2 }, { target: "0xb", value: 10 }], next: null }), { total: "13", people: 2, more: false });
  assert.equal(ST.givenOf({ read: {}, data: [{ target: "0xa", value: 5 }], next: "0x01" }).more, true);
  assert.equal(ST.givenOf(undefined), undefined);
  assert.equal(ST.givenOf({ error: "x", status: 503 }), null);
});

test("a read that fails is one plain line in its section, never a blank page", () => {
  const ID = "/api/v1/chain/id";
  const routes = { [`${ID}/ratings/totals/${F.P}?at=head`]: { __status: 503, body: {} }, [`${ID}/ratings/by-rater/${F.P}?matter=nic&at=head`]: { __status: 503, body: {} } };
  const t = textOf(all(view(state({ routes })).main, "section#idp-standing")[0]);
  assert.match(t, /REP by category This validator didn't answer for this part\. It asks again in a few seconds\./);
  assert.match(t, /NIC This validator didn't answer for this part\./);
  assert.match(t, /Level 134 96,156,837 TDH \+ Rep 91,204,330 TDH 94\.8% 4,952,507 Rep 5\.2% 2,495,355 to Level 135/);
});

// ---------------------------------------------------------------- another identity
test("another identity: anyone's sections, none of yours, no way to change it", () => {
  const main = view(state({ path: `/identity/${F.OTHER}` })).main;
  const t = textOf(main);
  assert.match(t, /^Who this is quietharbor Level 61 /);
  assert.match(t, /Level 61 1,530,220 TDH \+ Rep 1,211,820 TDH 79\.2% 318,400 Rep 20\.8% 219,780 to Level 62/);
  assert.match(t, /On the chain since 9 Nov 2026/);
  // no paragraph about it: Coming soon says what's to come
  assert.doesNotMatch(t, /only on the computer that set them/);
  assert.match(t, /Coming soon TDH a day Identity Wallets and money/);
  assert.doesNotMatch(t, /shared between validators/);
  assert.doesNotMatch(t, /xTDH/);
  // no Details row that opens to nothing: its details are a Coming soon row
  assert.doesNotMatch(textOf(all(main, "section#idp-who")[0]), /Details/);
  assert.match(t, /TDH 1,211,820/);
  for (const own of [/Change your handle/, /Claim a handle/, /Edit your details/, /Your picture/, /This validator/, /waiting for you/, /Remove/]) assert.doesNotMatch(t, own);
  // by a wallet of it: the same identity
  assert.match(words(state({ path: `/identity/${F.OTHER_W1}` })), /^Who this is quietharbor Level 61/);
  // a wallet in no identity, and a read that failed
  const nobody = "0x" + "12".repeat(20);
  assert.match(words(state({ path: `/identity/${nobody}`, routes: { [`/api/v1/chain/id/identities/by-wallet/${nobody}?at=head`]: { __status: 404, body: {} } } })), /^This wallet isn't in an identity\./);
});

test("read-only: your own page shows, with no way to change it", () => {
  const t = words(state({ admin: false }));
  assert.match(t, /northlight Level 134/);
  for (const own of [/Change your handle/, /Edit your details/, /Remove/, /Finish adding/]) assert.doesNotMatch(t, own);
});

test("no spec terms, internal numbers or full key hex on the page", () => {
  for (const S of [state(), state({ path: `/identity/${F.OTHER}` })]) {
    const t = words(S);
    assert.doesNotMatch(t, /principal|policy|nonce|rule version|PROFILE_|IDENTITY_|0x[0-9a-f]{12,}|profile\b/i);
    assert.doesNotMatch(t, /seamless|robust|leverage|unlock|empower|elevate|delve|journey/i);
  }
});

// ---------------------------------------------------------------- what the page gives its sections
test("Revoke on a delegation: only on your own page at /identity or /wallet, to Identity's own screen", () => {
  for (const path of ["/identity", "/wallet"]) {
    const S = state({ path }), A = actions();
    const ctx = X.contextOf(S, A);
    assert.equal(typeof ctx.revokeDelegation, "function", path);
    const row = { scope: "identity", holder: F.P, delegate: F.OTHER_W1, useCase: 2 };
    ctx.revokeDelegation(row);
    assert.equal(A.went, "/identity/delegations/revoke");
    assert.equal(S.idf.target, row);
  }
  assert.equal(X.contextOf(state({ path: `/identity/${F.OTHER}` }), actions()).revokeDelegation, undefined);
  assert.equal(X.contextOf(state({ admin: false }), actions()).revokeDelegation, undefined);
});

test("every section is the page's own import, in its place", () => {
  const files = ["idwho", "idneeds", "idstanding", "idwallets", "idvalidators", "idcollection", "idcontrol", "idhistory"];
  const src = readFileSync(new URL("../assets/idpage.js", import.meta.url), "utf8");
  for (const f of files) assert.ok(src.includes(`from "./${f}.js";\n`), f);
  assert.ok(!src.includes("import("), "no section loads on its own");
  assert.deepEqual(X.ORDER.map((o) => o.file), files.map((f) => `${f}.js`));
});

// ---------------------------------------------------------------- reads
test("the reads: each section's, the second hop asked from the first's answer", () => {
  const S = state();
  const ctx = X.contextOf(S, actions());
  const first = NEEDS.reads(ctx, {}).map((r) => r.key);
  assert.ok(first.includes(`mem:${F.PRIMARY}`) && !first.some((k) => k.startsWith("props:")));
  const { list } = X.sectionData(S, NEEDS, ctx);
  assert.ok(list.some((r) => r.url === `/api/v1/chain/id/proposal/${F.PROPOSAL}?at=head`));
  // the page asks each URL through app.js's get, and the document routes with its token
  const asked = [];
  X.idpageReads(S, (name, url) => asked.push(url), () => {});
  assert.ok(asked.includes(`/api/v1/chain/id/ratings/by-rater/${F.P}?matter=rep&at=head`));
  assert.ok(asked.includes("/api/v1/chain/block/212"));
  assert.ok(!asked.some((u) => u.includes("/docs/")), "document reads go with the page's token, not get");
  assert.ok(asked.every((u) => u.startsWith("/api/v1/")), "this node's routes only");
});

// ---------------------------------------------------------------- the whole page
// Last: every section's own file, with every fixture's answers merged as
// tools/idpageshots.mjs serves them.
test("the whole page: all eight sections drawn from their own files, none failing", async () => {
  const SH = await import("./idpageshots.mjs");
  X.useSections({ wallets: await import("../assets/idwallets.js"), validators: await import("../assets/idvalidators.js"), collection: await import("../assets/idcollection.js"), control: await import("../assets/idcontrol.js"), history: await import("../assets/idhistory.js") });
  try {
    const S = state({ routes: SH.ROUTES });
    S.session = { ...SH.SESSION, ...S.session };
    for (const [url, v] of Object.entries(SH.ROUTES)) if (v && typeof v.error === "string" && typeof v.status === "number" && !("read" in v)) S.idp.answers[url] = v;
    const orig = console.error; const errs = []; console.error = (e) => errs.push(e);
    let main;
    try { main = view(S).main; } finally { console.error = orig; }
    assert.deepEqual(errs, []);
    assert.deepEqual(sections(main), ["who", "identity", "standing", "wallets", "validators", "collection", "control", "history", "soon"]);
    const t = textOf(main);
    assert.doesNotMatch(t, /couldn't be shown/);
    for (const o of X.ORDER.slice(3)) assert.ok(all(main, `section#idp-${o.id}`).length === 1, o.id);
    assert.equal(all(main, "div.idp-coming").length, 0, "every Coming row is in Coming soon");
    assert.match(t, /northlight Level 134/);
    assert.match(t, /TDH 91,204,330/);
    assert.match(t, /REP 4,952,507 from 236 raters/);
  } finally {
    X.useSections({ wallets: null, validators: null, collection: null, control: null, history: null });
  }
});

// ---------------------------------------------------------------- what the Identity page had
test("kept from the Identity page: the wallet count, REP's All categories row, Give REP or NIC", () => {
  const main = view(state()).main;
  const who = all(main, "section#idp-who")[0];
  // the figures in one row under the name, 6529.io's order: TDH with its
  // day's change, NIC and REP with raters; the ring keeps the wallets of the most
  assert.match(textOf(all(who, "dl.idp-statrow")[0]), /^TDH 91,204,330 \+61,420 on Thu 10 Dec NIC 2,818,500 from 141 raters REP 4,952,507 from 236 raters$/);
  // the sum across its wallets, as the identity's account gives each part
  // the node gives no most wallets (GET ops): no number of the page's own
  assert.match(textOf(all(who, "dl.idp-facts")[0]), /^Wallets 15,680\.50 \$fake6529 across 3 wallets$/);
  // the ring in the header; the details after the tabs, on a phone too
  assert.equal(all(who, "div.idp-ring").length, 1);
  assert.equal(all(who, "div.idp-words").length, 0);
  assert.equal(all(all(main, "section#idp-identity")[0], "div.idp-words").length, 1);
  const st = all(main, "section#idp-standing")[0];
  const first = all(all(st, "table.idp-cats")[0], "tr")[1];
  assert.equal(textOf(first), "All categories 4,952,507 236");
  assert.match(textOf(st), /A rater who rates in several categories counts once in All categories\./);
  const give = all(st, "a").find((a) => textOf(a) === "Give REP or NIC");
  assert.equal(give && give.getAttribute("href"), "/identity/rate");
  // another identity's page: Rate it by its handle, through the same screen
  const S = state({ path: `/identity/${F.OTHER}` }), A = actions();
  const rate = all(X.idPage(S, A).main, "button").find((b) => textOf(b) === "Rate quietharbor");
  assert.ok(rate, "Rate quietharbor");
  rate.click();
  assert.equal(A.went, "/identity/rate");
  assert.equal(S.idf.form.who, "quietharbor");
  // read-only: neither
  assert.doesNotMatch(words(state({ admin: false })), /Give REP or NIC|Rate quietharbor/);
});

// ---------------------------------------------------------------- restored from the Identity page
test("restored: details grouped where two or more, reading, none yet, the note, 64 of 64, take back a handle, balance for fees", () => {
  const ID = "/api/v1/chain/id";
  // the header and the details after the tabs
  const who = (S) => view(S).main;
  // grouped under their headings, with the device tag and the note on where words are kept
  const t = textOf(who(state()));
  assert.match(t, /About Collecting since 2021\. Mostly Memes, some generative art\. Change Remove Discord northlight Change Remove/);
  assert.match(t, /Remove Only this computer shows the details you added here\. Other computers show your identity without them\. Edit your details/);
  // closed on a phone, the fold reads as the list it holds
  assert.equal(textOf(all(all(who(state()), "details.idp-dfold")[0], "summary")[0]), "Website, About, Discord ▸");
  // a group's heading over two or more of its details
  const two = state();
  two.idv.stmts = { principal: F.P, statements: [...two.idv.stmts.statements, { slot: 3, type: 0x0202, walletOnly: false, version: 1, contentHash: "0x" + "33".repeat(32), setBy: "wallet" }] };
  assert.match(textOf(who(two)), /Contact Discord northlight Change Remove Telegram/);
  // while the chain's list is read, and with none yet
  const reading = state({ routes: { [`/api/v1/chain/id/docs/${F.DOC_CID}?principal=${F.P}`]: { __status: 404, body: {} } } }); reading.idv.stmts = undefined;
  assert.match(textOf(who(reading)), /Details ▸ Reading…/);
  const none = state({ routes: { [`/api/v1/chain/id/docs/${F.DOC_CID}?principal=${F.P}`]: { __status: 404, body: {} } } }); none.idv.stmts = { principal: F.P, statements: [] };
  assert.match(textOf(who(none)), /No details yet\. Add your links, accounts and a few words about you\. Add a detail/);
  // all 64 places taken: the line, and no way to add
  const full = state();
  full.idv.stmts = { principal: F.P, statements: Array.from({ length: 64 }, (_, i) => ({ slot: i + 1, type: 0x0201, walletOnly: false, version: 1, contentHash: "0x" + (i + 1).toString(16).padStart(64, "0"), setBy: "wallet" })) };
  const ft = textOf(who(full));
  assert.match(ft, /64 of 64, the most an identity holds\./);
  assert.doesNotMatch(ft, /Edit your details|Add a detail/);
  // a handle given up that only this identity can take back
  const tb = state({ mine: { ...F.MINE, takeBack: { handle: "northlight_og", reservedUntil: String(F.NOW + 4 * 86400000) } } });
  const needs = all(view(tb).main, "section#idp-needs")[0];
  const item = all(needs, "li").find((i) => i.getAttribute("data-need") === "handle-back");
  assert.equal(textOf(item), "Take back your old handle northlight_og by Tue 15 Dec Take it back");
  assert.ok(all(item, "a").some((a) => a.getAttribute("href") === "/identity/handle/back" && textOf(a) === "Take it back"));
  // before rule version 7: the identity's own balance for fees, on the ring card
  const v6 = state(); v6.chain = { ...v6.chain, rule_version: 6 }; v6.idv.balance = { available: "3200000000000000000" };
  assert.match(textOf(all(who(v6), "dl.idp-facts")[0]), /Balance for fees 3\.2\d* \$fake6529$/);
  assert.doesNotMatch(textOf(all(who(state()), "dl.idp-facts")[0]), /Balance for fees/);
});

test("Release your handle: a quiet link beside Change your handle, on your own page only", () => {
  const a = all(all(view(state()).main, "section#idp-who")[0], "a").find((x) => textOf(x) === "Release your handle");
  assert.ok(a, "on your own page");
  assert.equal(a.getAttribute("href"), "/identity/handle/release");
  assert.match(textOf(all(view(state()).main, "div.idp-acts")[0]), /^Manage handle Change your handle Release your handle Its page on Chain$/);
  // not on another identity's page, not read-only, not where the chain doesn't run it
  assert.doesNotMatch(words(state({ path: `/identity/${F.OTHER}` })), /Release your handle/);
  assert.doesNotMatch(words(state({ admin: false })), /Release your handle/);
  const off = state(); off.idv.ops = { ...off.idv.ops, ops: off.idv.ops.ops.filter((o) => o.name !== "HANDLE_RELEASE") };
  assert.doesNotMatch(words(off), /Release your handle/);
});

test("one column below 1100 px: the header, the ring card (the graphic above the fold), then what needs you", () => {
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  const narrow = css.slice(css.indexOf("/* a narrower window: one column"));
  const row = (sel) => { const at = narrow.indexOf(`${sel} { grid-row: `); return at < 0 ? null : Number(narrow.slice(at + sel.length + 13).match(/^\d+/)[0]); };
  const ring = row(".idp-who > .idp-ring"), needs = row(".idp-who > .idp-needsmini"), words = row(".idp-who > .idp-words");
  assert.ok(ring < needs && needs < words, `${ring} ${needs} ${words}`);
  // a wide window: the ring card in the header's right column, beside the name
  assert.match(css, /\.idp-who \{ display: grid; grid-template-columns: minmax\(0, 1fr\) 552px;/);
  assert.match(css, /\.idp-who > \.idp-ring \{ grid-column: 2; grid-row: 2; \}/);
  // the figures stay in the ring card's markup, after the ring and its caption
  const who = all(view(state()).main, "section#idp-who")[0];
  assert.equal(all(all(who, "div.idp-ring")[0], "dl.idp-facts").length, 1);
  const box = all(who, "div.idp-who")[0];
  assert.deepEqual(box.children.map((c) => String(c.getAttribute("class")).split(" ").find((k) => /^idp-(banner|head|ring|needsmini|words)$/.test(k))), ["idp-banner", "idp-head", "idp-ring", "idp-needsmini"]);
});

test("short wallet addresses stay on one line; the closed phone fold is one row", () => {
  const main = view(state()).main;
  const item = all(all(main, "section#idp-needs")[0], "li")[0];
  assert.deepEqual(all(item, "span.idp-nobr").map(textOf), ["0x3c9e…71d4"]);
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  assert.match(css, /\.idp-nobr \{ white-space: nowrap; \}/);
  // each action on one line, beside its item
  assert.match(css, /\.idp-needsmini li \.btn \{ width: auto; white-space: nowrap; \}/);
  // closed, the details card is its summary row: no rule under it, no space below
  const phone = css.slice(css.indexOf("details.idp-dfold > summary { display: flex;"));
  assert.doesNotMatch(phone.slice(0, phone.indexOf("}")), /border-bottom/);
  assert.match(css, /details\.idp-dfold\[open\] > summary \{ border-bottom: 1px solid var\(--line\); \}/);
  assert.match(css, /details\.idp-dfold\.card:not\(\[open\]\) \{ padding-bottom: 0; \}/);
});

test("Coming soon: each item once, under the last section that names it", () => {
  X.useSections({ collection: { SECTION: { id: "collection", title: "Collected and created" }, reads: () => [], render: () => X.coming("Memes and other Ethereum NFTs: wallet by wallet and the full gallery") },
    wallets: { SECTION: { id: "wallets", title: "Wallets and money" }, reads: () => [], render: () => X.coming("Memes and other Ethereum NFTs: wallet by wallet and the full gallery") } });
  try {
    const soon = textOf(all(view(state()).main, "section#idp-soon")[0]);
    assert.equal(soon.split("Memes and other Ethereum NFTs").length, 2, soon);
    assert.match(soon, /Memes and other Ethereum NFTs: wallet by wallet and the full gallery Collected/);
  } finally { X.useSections({ wallets: null, collection: null }); }
});

test("the handle links open in order inside the owner's disclosure", () => {
  const acts = all(view(state()).main, "div.idp-acts")[0];
  const manage = all(acts, "details.idp-manage")[0];
  assert.equal(manage.hasAttribute("open"), false);
  assert.equal(textOf(manage.children[0]), "Manage handle");
  const links = all(manage, "a");
  assert.deepEqual(links.map((a) => a.getAttribute("href")), ["/identity/handle", "/identity/handle/release"]);
  assert.ok(links[1].classList.contains("idp-quiet"));
  assert.equal(all(view(state({ admin: false })).main, "details.idp-manage").length, 0);
  assert.equal(all(view(state({ path: `/identity/${F.OTHER}` })).main, "details.idp-manage").length, 0);
});

test("on a phone the first screen is shorter above the box: smaller banner and picture, tighter head", () => {
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  const last = css.slice(css.indexOf("/* On a phone the first screen holds the name"));
  assert.match(last, /\.idp-banner \{ height: 72px; \}/);
  assert.match(last, /\.idp-pfp \{ width: 72px; height: 72px; \}/);
  assert.match(last, /\.idp > \.idp-who:first-child \{ margin-top: -24px; \}/);
});

test("Coming soon on a phone: each row's section name under its item", () => {
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  assert.match(css, /ul\.idp-soonlist li \{ flex-direction: column; align-items: flex-start; \}/);
});

test("Give REP or NIC sits under Given to others; Rate {handle} in the same place", () => {
  const sec = all(view(state()).main, "section#idp-standing")[0];
  const given = all(sec, "div.idp-givens")[0];
  assert.equal(all(given, "a").filter((a) => textOf(a) === "Give REP or NIC").length, 1);
  assert.equal(all(all(sec, "div.idp-repcats")[0], "a").filter((a) => textOf(a) === "Give REP or NIC").length, 0);
});

test("the TDH figure's change on its day, in 6529.io's words, from the node's TDH read of that day", () => {
  const main = view(state()).main;
  const who = all(main, "section#idp-who")[0];
  assert.equal(textOf(all(who, "small.idp-tdhchange")[0]), "+61,420 on Thu 10 Dec");
  // no "as of {day}" on the page any more
  assert.doesNotMatch(textOf(main), /as of /);
  assert.equal(all(who, "[title^='as of']").length, 0);
  // the read is of the figure's own day
  const ID = "/api/v1/chain/id";
  const url = `${ID}/identities/${F.P}/tdh?day=${F.TDH_DAY}&at=head`;
  assert.ok(WHO.reads({ identity: F.MINE, principalId: F.P, mine: true }, {}).some((r) => r.key === "tdh" && r.url === url));
  // a fall, no change, another day's answer, no day before, a read that failed
  const lv = F.MINE.level;
  const a = (d) => ({ read: {}, data: { principalId: F.P, day: F.TDH_DAY, tdh: "91204330", previousDay: F.TDH_DAY - 1, previousTdh: "91142910", change: "61420", ...d } });
  assert.equal(WHO.tdhChange(lv, a({})), "+61,420 on Thu 10 Dec");
  assert.equal(WHO.tdhChange(lv, a({ change: "-1500" })), "−1,500 on Thu 10 Dec");
  assert.equal(WHO.tdhChange(lv, a({ change: "0" })), "+0 on Thu 10 Dec");
  assert.equal(WHO.tdhChange(lv, a({ day: F.TDH_DAY - 1 })), null);
  assert.equal(WHO.tdhChange(lv, a({ change: null, previousDay: null, previousTdh: null })), null);
  assert.equal(WHO.tdhChange(lv, { error: "Not on this validator.", status: 404 }), null);
  assert.equal(WHO.tdhChange(lv, undefined), null);
  // with no change to say, the figure stands alone
  const none = all(view(state({ routes: { [url]: { __status: 404, body: {} } } })).main, "section#idp-who")[0];
  assert.equal(textOf(all(none, "div.idp-hstat")[0]), "TDH 91,204,330");
});

test("the tabs: 6529.io's names under the header, each to its part of the page; nothing leaves the page", async () => {
  const SH = await import("./idpageshots.mjs");
  X.useSections({ wallets: await import("../assets/idwallets.js"), validators: await import("../assets/idvalidators.js"), collection: await import("../assets/idcollection.js"), control: await import("../assets/idcontrol.js"), history: await import("../assets/idhistory.js") });
  try {
    const page = (o = {}) => {
      const S = state({ routes: SH.ROUTES, ...o });
      S.session = { ...SH.SESSION, ...S.session };
      for (const [url, v] of Object.entries(SH.ROUTES)) if (v && typeof v.error === "string" && typeof v.status === "number" && !("read" in v)) S.idp.answers[url] = v;
      return view(S).main;
    };
    const main = page();
    const tabs = all(main, "nav.idp-tabs")[0];
    const links = all(tabs, "a").map((a) => [textOf(a), a.getAttribute("href")]);
    assert.deepEqual(links, [["Identity", "#idp-identity"], ["Wallets", "#idp-wallets"], ["Validators", "#idp-validators"], ["Collected", "#idp-collection"], ["Proxy", "#idp-proxy"], ["Control", "#idp-control"], ["History", "#idp-history"]]);
    // the arrow that says more tabs are past the row's edge
    assert.equal(all(main, "span.idp-tabsmore").length, 1);
    // each tab's part is on the page; Proxy inside Control and safety
    for (const [, href] of links) assert.equal(all(main, href).length, 1, href);
    assert.equal(all(all(main, "section#idp-control")[0], "#idp-proxy").length, 1);
    // Proxy opens Who can act for you: delegations, managers and proxy TDH
    assert.match(textOf(all(main, "#idp-proxy")[0]), /^Who can act for you Delegations .* Proxy TDH /);
    // each Coming soon row names its tab
    const soonTabs = all(all(main, "section#idp-soon")[0], "span.idp-soons").map(textOf);
    for (const s of soonTabs) assert.ok(["Identity", "Wallets", "Validators", "Collected", "Control", "History"].includes(s), s);
    // each heading starts with its tab's word
    assert.equal(textOf(all(main, "h2#idp-collection-h")[0]), "Collected and created");
    assert.match(textOf(all(main, "h2#idp-wallets-h")[0]), /^Wallets /);
    assert.match(textOf(all(main, "h2#idp-control-h")[0]), /^Control /);
    // the tabs come right after the header, before every other part
    const kids = main.children[0].children.map((c) => (c.classList.contains("idp-tabsbox") ? "tabs" : c.id));
    assert.deepEqual(kids.slice(0, 3), ["idp-who", "tabs", "idp-identity"]);
    // every section the page had is still on it, Coming soon at the end
    assert.deepEqual(sections(main), ["who", "identity", "standing", "wallets", "validators", "collection", "control", "history", "soon"]);
    assert.equal(all(main, "section#idp-needs").length, all(view(state()).main, "section#idp-needs").length);
    // another identity's page: Control where its part is on the page (its
    // merges), and Proxy: the proxy TDH it granted and holds, read only
    const other = page({ path: `/identity/${F.OTHER}` });
    const names = all(all(other, "nav.idp-tabs")[0], "a").map(textOf);
    assert.equal(all(other, "section#idp-control").length, 1);
    assert.ok(names.includes("Control"));
    assert.ok(names.includes("Proxy"));
    assert.match(textOf(all(other, "#idp-proxy")[0]), /^Proxy TDH quietharbor granted None\. Proxy TDH quietharbor holds None\./);
    // with no details there, Identity opens Standing
    assert.equal(all(other, "#idp-identity").length, 0);
    assert.equal(all(all(other, "nav.idp-tabs")[0], "a")[0].getAttribute("href"), "#idp-standing");
    for (const n of names) assert.ok(["Identity", "Wallets", "Validators", "Collected", "Proxy", "Control", "History"].includes(n), n);
    for (const a of all(all(other, "nav.idp-tabs")[0], "a")) assert.equal(all(other, a.getAttribute("href")).length, 1, a.getAttribute("href"));
  } finally { X.useSections({ wallets: null, validators: null, collection: null, control: null, history: null }); }
  // the tabs stay under the top bar; on a phone they scroll in their own row
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  assert.match(css, /\.idp-tabsbox \{ position: sticky; top: 65px;/);
  assert.match(css, /nav\.idp-tabs \{[^}]*overflow-x: auto;/);
  // on a phone, while tabs are past the row's right edge: a fade and an arrow
  assert.match(css, /\.idp-tabsbox\.more > \.idp-tabsmore \{ display: flex; \}/);
  assert.match(css, /\.idp-tabsmore \{ display: none;[^}]*background: linear-gradient/);
  assert.match(css, /nav\.idp-tabs ul \{ display: flex;[^}]*width: max-content; \}/);
});

test("the header in 6529.io's order: name, the level circle beside it, classification, then TDH, NIC, REP", () => {
  const who = all(view(state()).main, "section#idp-who")[0];
  const h1 = all(who, "h1")[0];
  const lv = all(h1, "span.idp-levelc")[0];
  assert.equal(textOf(lv), "Level 134");
  assert.ok(lv.classList.contains("lv80"));
  const head = all(who, "div.idp-name")[0];
  const order = head.children.map((c) => (c.classList.contains("idp-nameline") ? "name" : c.classList.contains("idp-class") ? "class" : c.classList.contains("idp-statrow") ? "stats" : c.classList.contains("idp-bio") ? "bio" : c.classList.contains("idp-meta") ? "meta" : c.classList.contains("idp-acts") ? "acts" : c.classList.contains("idp-needsjump") ? "needs" : c.tagName));
  // last, on a phone only, how many things need you
  assert.deepEqual(order, ["name", "class", "stats", "bio", "meta", "acts", "needs"]);
  // under the name, one line in 6529.io's order: its classification, "On
  // the chain since", "Validator on record since" (the earliest day the chain named
  // one of its keys); the website stays where it was, under About
  const sub = all(head, "p.idp-class")[0];
  assert.equal(textOf(sub), "Pseudonym • On the chain since 1 Nov 2026 • Validator on record since 1 Nov 2026");
  assert.deepEqual(all(sub, "span.idp-cls, span.idp-since, span.idp-vsince").map((x) => x.className.split(" ")[0]), ["idp-cls", "idp-since", "idp-vsince"]);
  assert.deepEqual(all(sub, "span.idp-dot").map((x) => [textOf(x), x.getAttribute("aria-hidden")]), [[WHO.SUBLINE_DOT, "true"], [WHO.SUBLINE_DOT, "true"]]);
  // a wrapped line never ends with a dot: each dot goes with the item after
  // it, and the line clips the one that would start a line
  assert.deepEqual(sub.children.map((c) => c.className.split(" ")[0]), ["idp-cls", "idp-subw", "idp-subw"]);
  for (const w of all(sub, "span.idp-subw")) assert.equal(w.children[0].className, "idp-dot");
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  assert.match(css, /\.idp-sub \{ display: flex; flex-wrap: wrap;[^}]*overflow: hidden;/);
  assert.match(css, /\.idp-subw > \.idp-dot \{ position: absolute; left: -12px;/);
  // the day's change breaks before "on", never inside the day
  assert.deepEqual(all(all(who, "small.idp-tdhchange")[0], "span.idp-nobr").map(textOf), ["+61,420", "on Thu 10 Dec"]);
  assert.deepEqual(all(all(head, "p.idp-meta")[0], "span.idp-since, span.idp-site").map((x) => x.className), ["idp-site"]);
  assert.deepEqual(all(who, "div.idp-hstat").map((d) => d.getAttribute("data-stat")), ["tdh", "nic", "rep"]);
  // xTDH is off the page: header, Coming soon and tabs
  assert.doesNotMatch(textOf(view(state()).main), /xTDH/);
});

test("the ring card: what the wallets hold together, the figure Wallets and money gives", () => {
  const S = state({ routes: { [`/api/v1/chain/account/${F.P}`]: { account: F.P, holdings: { total: "15680500000000000000000", identity: "0", wallets: (F.MINE.wallets || []).map((w, i) => ({ address: w, amount: ["12480500000000000000000", "3200000000000000000000", "0"][i] || "0" })) } } } });
  const who = all(view(S).main, "section#idp-who")[0];
  assert.match(textOf(all(who, "dl.idp-facts")[0]), /^Wallets 15,680\.50 \$fake6529 across 3 wallets$/);
  // of the chain's most where the node gives it (GET ops maxWalletsPerIdentity, 4 to 16 as the rule set sets it)
  for (const cap of [16, 4]) {
    S.idv.ops = { ...S.idv.ops, maxWalletsPerIdentity: cap };
    assert.match(textOf(all(all(view(S).main, "section#idp-who")[0], "dl.idp-facts")[0]), new RegExp(`^Wallets 15,680\\.50 \\$fake6529 across 3 of up to ${cap} wallets$`));
  }
});

test("the chain link stays outside the disclosure and wraps without a separator", () => {
  const acts = all(view(state()).main, "div.idp-acts")[0];
  assert.deepEqual(acts.children.map((c) => c.tagName), ["DETAILS", "A"]);
  assert.equal(textOf(acts.children[1]), "Its page on Chain");
  assert.doesNotMatch(textOf(acts), /·/);
});

test("on a phone four whole tab names fit before the arrow: little side padding, no gaps", () => {
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  const phone = css.slice(css.indexOf("/* The tabs under the header"));
  assert.match(phone, /  nav\.idp-tabs a \{ padding: 0 7px; \}\n  nav\.idp-tabs ul \{ gap: 0; \}\n  \.idp-tabsmore \{ width: 32px; \}/);
  // no rule left for the TDH figure's old "as of" day
  assert.doesNotMatch(css, /idp-tdhday|idp-tdhlast/);
});

test("the page's tabs are its own parts, never a second list of the app's tabs (tests/nav.rs)", async () => {
  const { readdirSync } = await import("node:fs");
  const NAV = await import("../assets/nav.js");
  const dir = new URL("../assets/", import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".js") && n !== "nav.js")) {
    const js = readFileSync(new URL(f, dir), "utf8");
    for (const tab of NAV.TABS) assert.ok(!js.includes(`"${tab.key}", "${tab.label}"`), `${f} writes the tab ${tab.label}`);
  }
  // keyed by the anchors they open
  for (const [anchor] of X.TABS) assert.match(anchor, /^idp-[a-z]+$/);
});

test("a sign-up in progress is the node's: saved from the browser it shows in the app's window, and the reverse", async () => {
  const API = await import("../assets/wallet-api.js");
  const PEND = "0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e";
  const started = new Date(2026, 11, 6, 15).getTime(); // Wallet notices show the local date.
  const node = { wallets: null };
  const was = globalThis.fetch;
  // the node: POST /api/v1/ui keeps the record and answers it back
  globalThis.fetch = async (_p, x = {}) => { node.wallets = JSON.parse(x.body).wallets; return { ok: true, status: 200, json: async () => ({ wallets: node.wallets }) }; };
  const notice = (S) => all(all(view(S).main, "section#idp-needs")[0], "li").filter((li) => li.getAttribute("data-need") === `signup:${PEND}`).map(textOf);
  try {
    for (const [from, to] of [["browser", "app"], ["app", "browser"]]) {
      // one window starts a wallet: kept in its own storage and the node's record
      window.localStorage.clear();
      const one = state();
      one.session = { ...one.session, app: from === "app" };
      await API.saveMemory(one, { wallets: [], pending: { address: PEND, startedMs: started } });
      assert.deepEqual(node.wallets.pending, { address: PEND, startedMs: started }, `${from}: the node keeps it`);
      // the other window: its own storage empty, the node's record read back
      window.localStorage.clear();
      const two = state();
      two.session = { ...two.session, app: to === "app", wallets: node.wallets };
      two.wlPend = { [PEND]: { rules: false, identity: false } };
      // the line everywhere; Finish only where the passkey is (not this window)
      assert.deepEqual(notice(two), ["You started a wallet on Sun 6 Dec in another window"], `${to} sees what ${from} started`);
      // done there: null, and gone from both
      await API.saveMemory(two, { ...API.loadMemory(two), pending: null });
      assert.equal(node.wallets.pending, null);
      const three = state();
      three.session = { ...three.session, wallets: node.wallets };
      three.wlPend = { [PEND]: { rules: false, identity: false } };
      assert.deepEqual(notice(three), []);
    }
  } finally { globalThis.fetch = was; window.localStorage.clear(); }
});

test("Finish the wallet only where this browser holds the wallet's passkey", () => {
  const PEND = "0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e";
  const started = new Date(2026, 11, 6, 15).getTime();
  const notice = (S) => all(all(view(S).main, "section#idp-needs")[0], "li").filter((li) => li.getAttribute("data-need") === `signup:${PEND}`);
  try {
    // this browser made it: its passkey is here
    window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [{ address: PEND, handle: null, signers: [{ keyType: 6, keyAddress: PEND, label: "This computer", credentialId: "0a0b", x: "0x1f", y: "0x2e", rpId: "localhost" }] }], pending: { address: PEND, startedMs: started } }));
    const nothingYet = (S) => { S.wlPend = { [PEND]: { rules: false, identity: false } }; return S; };
    // the chain not read yet: no line, for a moment
    assert.equal(notice(state()).length, 0);
    const here = notice(nothingYet(state()));
    assert.deepEqual(here.map(textOf), ["You started a wallet on Sun 6 Dec Finish the wallet"]);
    assert.equal(all(here[0], "a")[0].getAttribute("href"), "/wallet/new");
    // another window of the node: the line, and no Finish
    window.localStorage.clear();
    const S = nothingYet(state());
    S.session = { ...S.session, wallets: { wallets: [{ address: PEND, handle: null, signers: [] }], pending: { address: PEND, startedMs: started } } };
    const there = notice(S);
    assert.deepEqual(there.map(textOf), ["You started a wallet on Sun 6 Dec in another window"]);
    assert.equal(all(there[0], "a").length, 0);
  } finally { window.localStorage.clear(); }
});

function scoreProfile(tdh, rep, level) {
  const raw = (BigInt(tdh) + BigInt(rep)).toString();
  return { ...F.MINE, rep: { total: rep, raters: 3 },
    level: { tdh, rep, raw, level, tdhDay: F.TDH_DAY } };
}

test("the bar divides the entire score, while the gap measures the next level", () => {
  const mine = scoreProfile("1088504", "277050", 60);
  const model = ST.levelParts(mine);
  assert.equal(model.need, 134446n);
  assert.equal(model.split.tdh, "79.7%");
  assert.equal(model.split.rep, "20.3%");
  const S = state({ mine });
  const card = all(view(S).main, "div.idp-next")[0];
  assert.match(textOf(card), /Level 60 1,365,554 TDH \+ Rep 1,088,504 TDH 79\.7% 277,050 Rep 20\.3% 134,446 to Level 61/);
  const plot = all(card, "div.idp-plot")[0];
  const green = () => Number(all(plot, "rect.idp-mint")[0].getAttribute("height"));
  const purple = () => Number(all(plot, "rect.idp-violet")[0].getAttribute("height"));
  assert.ok(Math.abs(green() / (green() + purple()) - 1088504 / 1365554) < 1e-10);
  assert.ok(Math.abs(green() + purple() - 39) < 1e-10);
  const buttons = all(card, "button");
  const slider = all(card, "input")[0];
  assert.equal(slider.getAttribute("aria-valuetext"), "Level 61, 250,000 more, 1,500,000 total");
  buttons.find(b => textOf(b) === "Total").click();
  assert.deepEqual(all(plot, "text").map(textOf), ["550K", "1.37M", "3.75M", "7.5M"]);
  assert.ok(Math.abs(green() + purple() - 78 * 1365554 / Number(ST.minScore(80))) < 1e-10);
  buttons.find(b => b.getAttribute("aria-label") === "Next level").click();
  assert.equal(slider.value, "62");
  assert.equal(all(view(S).main, "div.idp-next")[0].querySelector("input").value, "62");
  buttons.find(b => textOf(b) === "Reset").click();
  assert.equal(slider.value, "61");
  slider.value = "1910";
  slider.listeners.input[0]({ currentTarget: slider });
  assert.equal(buttons.find(b => b.getAttribute("aria-label") === "Next level").disabled, true);
  assert.match(slider.getAttribute("aria-valuetext"), /^Level 1910,/);
  assert.equal(all(card, "[style]").length, 0);
  assert.equal(all(card, "a").length, 0);
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  for (const cls of [".idp-mint", ".idp-violet"]) {
    assert.ok(css.includes(':root[data-theme="light"] .idp-next ' + cls));
  }
});

test("zero, deductions, tiny shares and exact scores past the safe number range", () => {
  for (const [tdh, rep, level, need] of [["0", "0", 0, 25n], ["15", "-30", 0, 40n], ["30", "-5", 1, 25n]]) {
    const mine = scoreProfile(tdh, rep, level);
    assert.equal(ST.levelParts(mine).need, need);
    assert.equal(ST.levelParts(mine).split, null);
    assert.equal(all(view(state({ mine })).main, "svg.idp-parts").length, 0);
  }
  assert.equal(ST.levelParts(scoreProfile("0", "25", 1)).split.rep, "100.0%");
  const tiny = ST.levelParts(scoreProfile("1", "1249999", 60)).split;
  assert.deepEqual([tiny.tdh, tiny.rep], ["<0.1%", ">99.9%"]);
  for (const level of [100, 101, 602, 603, 1910]) {
    const min = ST.minScore(level);
    const model = ST.levelParts(scoreProfile(min.toString(), "0", level));
    assert.equal(model.need, level < 1910 ? ST.minScore(level + 1) - min : null);
  }
  const max = (1n << 127n) - 1n;
  assert.equal(ST.levelParts(scoreProfile(max.toString(), "0", 1910)).raw, max);
  assert.equal(ST.levelParts(scoreProfile(max.toString(), "1", 1910)), null);
});

test("a conflicting read hides the chart without replacing the assigned level", async () => {
  const mine = scoreProfile("1088504", "277050", 60);
  for (const change of [{ raw: "1365555" }, { rep: "999" }, { tdh: 1088504 }, { tdh: "-1" },
    { tdhDay: null }, { stale: true }, { level: 59 }, { level: 999999999 }]) {
    assert.equal(ST.levelParts({ ...mine, level: { ...mine.level, ...change } }), null);
  }
  assert.equal(ST.levelParts({ ...mine, rep: { total: "1" } }), null);
  assert.equal(ST.levelParts({ ...mine, nic: { total: "777" } }).raw, 1365554n);
  const S = state({ mine });
  const { identityReads } = await import("../assets/identity.js");
  let fail, recover;
  identityReads(S, (key, url, period, apply, onError) => {
    if (key === "id:mine") { fail = onError; recover = apply; }
  });
  fail({ status: 503 });
  assert.equal(all(view(S).main, "div.idp-next").length, 0);
  assert.match(words(S), /Level 60/);
  recover({ read: { stale: true }, data: mine });
  assert.equal(all(view(S).main, "div.idp-next").length, 0);
  recover({ read: { at: "head" }, data: mine });
  assert.equal(all(view(S).main, "div.idp-next").length, 1);
  S.idv.mineFor = F.OTHER_W1;
  assert.equal(all(view(S).main, "div.idp-next").length, 0);
});

for (const [kind, address, suffix] of [
  ["wallet", F.OTHER_W1, "by-wallet/" + F.OTHER_W1],
  ["principal", F.OTHER, F.OTHER],
]) {
  test("a stale " + kind + " lookup keeps the assigned level and hides the score until refreshed", () => {
    const S = state({ path: "/identity/" + address });
    const url = "/api/v1/chain/id/identities/" + suffix + "?at=head";
    const fresh = S.idp.answers[url];
    assert.equal(all(view(S).main, "div.idp-next").length, 1);
    S.idp.answers[url] = { ...fresh, read: { ...fresh.read, stale: true } };
    assert.equal(all(view(S).main, "div.idp-next").length, 0);
    assert.match(words(S), /Level 61/);
    S.idp.answers[url] = fresh;
    assert.equal(all(view(S).main, "div.idp-next").length, 1);
  });
}
