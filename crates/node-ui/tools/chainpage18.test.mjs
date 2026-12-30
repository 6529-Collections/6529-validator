// rc.18, Chain (assets/chainpage.js; 14 Nov 2026: "why is the chain
// hidden down here, shouldn't this be top level menu"): this validator's
// work on the 6529 chain at a glance, in every chain story the fake node
// tells (tools/fakechain.json, src/fake/chain.rs), its own turns drawn on
// the last three epochs' slots, and no word "roster" anywhere a holder
// reads. Also the routes that carry the new menu: /chain, /account and
// /awards, and Back from the pages under them.
//
//   node --test crates/node-ui/tools/chainpage18.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const P = await import("../assets/chainpage.js");
const Q = await import("../assets/chainauth.js");
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const F = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");

// The page's state for one of the fake's chain stories, as app.js reads it.
function story(name, o = {}) {
  const f = F.stories[name];
  return {
    chain: f.chain, awards: f.awards || null, chainMe: f.me || null, chainAuth: f.auth ? f.auth.holder : null,
    status: { keys: [{ key: { pubkey: f.me && f.me.keys[0] ? f.me.keys[0].pubkey : null }, granted_for: F.account }] },
    now: () => Math.floor(f.now / 1000), ...o,
  };
}
const page = (S) => P.chainPage(S, { rerender() {} });
const text = (S) => textOf(page(S).main);
const hero = (S) => all(page(S).main, "section.hero")[0];
const links = (S) => all(page(S).main, "a").map((a) => [textOf(a), a.getAttribute("href")]);

test("Chain is its own tab: the view's place, name and title", () => {
  const v = page(story("awardsblocks"));
  assert.equal(v.top.on, "chain");
  assert.equal(v.tab, "chain");
  assert.equal(v.title, "Chain");
  // app.js routes it, reads the chain for it, and redraws it as the chain moves
  assert.match(APP, /import \{ chainPage, isChainPath, chainBlockReads, keepsQuery, opensPage \} from "\.\/chainpage\.js";/);
  assert.match(APP, /if \(isChainPath\(p\)\) return chainPage\(S, A\);/);
  assert.match(APP, /keysPath = S\.path === "\/keys\/chain" \|\| S\.path === "\/keys" \|\| isChainPath\(S\.path\);/);
  assert.match(APP, /if \(node && isChainPath\(S\.path\)\) chainBlockReads\(S, get\);/);
  // rc.19: the explorer's pages under Chain redraw the same way, and with their query
  assert.match(APP, /const chainNow = isChainPath\(S\.path\) \|\| isExplorerPath\(S\.path\) \? \{ c: S\.chain, a: S\.awards, v: S\.chainAuth, b: S\.chainSeq, q: S\.search \} : null;/);
  assert.match(APP, /S\.releasesKey, S\.netSeq, chainNow, minute\], volatile\);/);
});

test("Account is today's Awards page under the menu's name; /awards still opens it", () => {
  assert.match(APP, /if \(p === "\/account" \|\| p === "\/awards"\) return accountPage\(S, A\);/);
  assert.match(APP, /const awardsPath = \(S\.path\.startsWith\("\/awards"\) && !netPath\) \|\| S\.path === "\/account"/);
  // no Back on a tab, nor on Account's old address; Send goes back to
  // Transactions, where it lives (29 Nov), a transfer to Account, the
  // network's awards to Chain
  for (const p of ["/chain", "/account", "/awards", "/transactions"]) assert.equal(L.backParent(p), null, p);
  assert.equal(L.backParent("/awards/send"), "/transactions");
  assert.equal(L.backParent("/awards/send/0xabc"), "/account");
  assert.equal(L.backParent("/awards/network"), "/chain");
  assert.equal(L.backParent("/awards/network/20798"), "/chain");
  assert.equal(L.backParent("/certificate"), null, "the Certificate, Today's now, keeps no Back");
});

test("a validator that makes blocks: today's blocks and votes are the headline", () => {
  const S = story("awardsblocks");
  const t = text(S);
  const a = F.stories.awardsblocks.awards.today;
  // whose, and the node's own counts for today, which its blocks table counts too
  assert.match(t, new RegExp(`^The 6529 chain Following Your validator made ${a.blocks.toLocaleString("en-US")} blocks and cast ${a.votes.toLocaleString("en-US")} votes today\\.`));
  assert.match(t, /Validating since Fri 20 Nov\. It makes blocks and votes, and earns \$fake6529\./);
  assert.match(t, /Nothing to do\./);
  // the tag in the green of what holds
  assert.equal(all(hero(S), "span.tag.final").length, 1);
  // to Account by its neutral button, and to the network's awards
  const L1 = links(S);
  assert.ok(L1.some(([w, h]) => w === "Balance" && h === "/account"), "Balance, by the tab's own name");
  assert.ok(L1.some(([w, h]) => w === "Network awards" && h === "/awards/network"));
  assert.ok(all(hero(S), "a.btn-ghost").some((a) => textOf(a) === "Balance"), "a neutral button, never a call to send");
  assert.doesNotMatch(t, /Send/);
});

test("the graphic: the last four epochs' slots, final, not final yet and to come, with this validator's turns", () => {
  const S = story("awardsblocks");
  const c = S.chain;
  const w = P.slotWindow(c, "live");
  assert.equal(w.slots.length, 4 * c.epoch_slots, "four epochs of slots: own_turns' three and one more, for the final ones");
  assert.equal(w.from % c.epoch_slots, 0);
  assert.equal(w.minutes, 16);
  assert.ok(w.slots.filter((x) => x.kind === "final").length >= 4, "final blocks in view, about two epochs and a half behind the newest");
  assert.ok(w.from <= c.head.slot && c.head.slot <= w.to);
  // rc.26: safe up to the safe block, between final and not final yet
  const safe = c.safe ? c.safe.slot : c.finalized.slot;
  for (const x of w.slots) assert.equal(x.kind, x.slot <= c.finalized.slot ? "final" : x.slot <= safe ? "safe" : x.slot <= c.head.slot ? "open" : "ahead", String(x.slot));
  // each own turn on its slot, by its outcome
  assert.deepEqual(w.slots.filter((x) => x.turn).map((x) => [x.slot, x.turn.outcome]), c.own_turns.map((t) => [t.slot, t.outcome]));
  const fig = all(page(S).main, "figure.chfig")[0];
  const ft = textOf(fig);
  assert.match(ft, /^The last 16 minutes A slot every 30 seconds/);
  // drawn at three widths, so its words stay at 12 px or more
  assert.deepEqual(all(fig, "svg.chstrip").map((x) => x.getAttribute("class")), ["chstrip fig-w", "chstrip fig-m", "chstrip fig-n"]);
  assert.match(CSS, /@media \(max-width: 1180px\) \{\n  \.chhero \{[^}]*\}\n  \.chblocks \.na-brow \{[^}]*\}\n  \.chblocks \.chkeyc \{ display: none; \}\n  \/\* the drawing for this width, so the figure's words stay at 12 px or more \*\/\n  svg\.chstrip\.fig-w, svg\.chstart\.fig-w \{ display: none; \}\n  svg\.chstrip\.fig-m, svg\.chstart\.fig-m \{ display: block; \}/);
  const svg = all(fig, "svg.chstrip")[0];
  assert.equal(all(svg, "rect.ch-slot").length, 32);
  // the fake's turns are the slots its blocks table gives this account's keys
  const n = (o) => c.own_turns.filter((t) => t.outcome === o).length;
  assert.ok(n("made") >= 1 && n("checking") >= 1 && n("to_come") >= 1, JSON.stringify(c.own_turns));
  assert.equal(all(svg, "rect.ch-slot.mine.made").length, n("made"));
  assert.equal(all(svg, "rect.ch-slot.mine.checking").length, n("checking"));
  assert.equal(all(svg, "rect.ch-slot.mine.tocome").length, n("to_come"));
  assert.match(svg.getAttribute("aria-label"), /^The last 16 minutes of the chain, 32 slots: \d+ final, (\d+ safe, )?\d+ not final yet\. Your turns: (your block|your block, not checked yet|your turn to come)(, (your block|your block, not checked yet|your turn to come))*\.$/);
  assert.match(ft, /Now/);
  assert.match(ft, /Final/);
  assert.match(ft, /Not final yet/);
  assert.match(ft, /Your block Your block, not checked yet Your turn to come/, "the legend, in the order the turns come");
  // the two numbers: the newest block and how far the final one trails it
  assert.match(ft, /Newest block 57,861 \d\d:\d\d UTC Final block 57,845 9 min behind/);
  assert.match(ft, /In each slot one validator, drawn by weight, makes the block, and the others vote on it\./);
});

test("every own-turn outcome the node names has its words and its mark; only a key elsewhere is rose", () => {
  // node-api TurnOutcome, and `unknown` for one a later release adds
  for (const o of ["to_come", "checking", "made", "missed", "not_counted", "second_computer", "unknown"]) assert.ok(P.TURN[o] && P.TURN[o].word && P.TURN[o].cls, o);
  for (const cls of new Set(Object.values(P.TURN).map((x) => x.cls))) {
    assert.match(CSS, new RegExp(`\\.ch-slot\\.mine\\.${cls} \\{`), cls);
    assert.match(CSS, new RegExp(`\\.chlegend \\.chsw\\.${cls} \\{`), cls);
  }
  assert.match(CSS, /\.ch-slot\.mine\.elsewhere \{ fill: var\(--fails\); stroke: var\(--fails\); \}/);
  assert.doesNotMatch(CSS.slice(CSS.indexOf(".ch-slot.mine.missed"), CSS.indexOf(".ch-slot.mine.elsewhere")), /--fails/, "a missed turn asks nothing of the holder");
  // a missed turn on the strip, with its cross
  const S = story("awardsblocks");
  S.chain = { ...S.chain, own_turns: [{ ...S.chain.own_turns[0], outcome: "missed", block: null, why: "it was too late to send by the slot's send time" }] };
  const svg = all(all(page(S).main, "figure.chfig")[0], "svg.chstrip")[0];
  assert.equal(all(svg, "rect.ch-slot.mine.missed").length, 1);
  assert.equal(all(svg, "path.ch-x").length, 1);
  assert.match(text(S), /Your turn, no block/);
});

// A home's status as the pages read it: Tor its way out.
const HOME_TOR = { mode: "home", tor: { use: "READY" } };
const tor = (name, net) => story(name, { status: { ...story(name).status, ...HOME_TOR, ...(net ? { net } : {}) } });

test("a home over Tor makes blocks in its turns as every validator does (W10): its blocks and votes are the headline, and Blocks over Tor folds under the strip", () => {
  const S = tor("awards");
  const t = text(S);
  const a = F.stories.awards.awards.today;
  assert.equal(S.chain.proposes, true, "a home over Tor proposes since rc.18 (node-api ChainView.proposes)");
  assert.equal(S.chain.proposes_why, null);
  // its own blocks, as the table below counts them (tests/fake_chain.rs)
  assert.ok(a.blocks > 0, "over Tor it makes blocks too");
  assert.match(t, new RegExp(`^The 6529 chain Following Your validator made ${a.blocks.toLocaleString("en-US")} blocks? and cast ${a.votes.toLocaleString("en-US")} votes today\.`));
  assert.ok(all(page(S).main, "rect.ch-slot.mine").length > 0, "its turns on the strip");
  assert.match(t, /Validating since Fri 20 Nov\. It makes blocks and votes, and earns \$fake6529\. Nothing to do\. The last/, "the hero's words end at Nothing to do");
  assert.doesNotMatch(t, /makes no blocks, for now|Why not blocks|only votes until|Earlier releases/, "no votes-only words, and no release-note talk");
  // the fold: under the strip's caption, two short sentences and Help's link
  const fig = all(page(S).main, "figure.chfig")[0];
  const folds = all(fig, "div.chfolds")[0];
  assert.ok(folds, "under the strip");
  const box = all(folds, "details.how").find((d) => /Blocks over Tor/.test(textOf(d)));
  assert.ok(box);
  assert.equal(textOf(all(box, "summary")[0]), "Blocks over Tor");
  assert.ok(textOf(box).includes(P.TOR_BLOCKS));
  assert.equal(P.TOR_BLOCKS, "Over Tor your validator votes and makes blocks, as every validator does. Other validators see the identity but not where it runs.");
  assert.ok(all(box, "a").some((x) => x.getAttribute("href") === "/help/privacy#tor"), "Help's answer on what Tor hides");
  assert.equal(all(all(page(S).main, "section.hero")[0], "div.htext")[0].querySelectorAll("details").length, 0, "nothing folded in the hero's words");
  // its toggle in the link colour, with a chevron: every fold's one
  // disclosure style (2 Dec)
  assert.match(CSS, /\ndetails\.how summary \{[^}]*font-weight: 600;[^}]*color: var\(--you-ink\);/);
  assert.match(CSS, /\ndetails\.how > summary::after, [^{]*\{[^}]*transform: rotate\(45deg\);/);
  assert.match(CSS, /\ndetails\.how\[open\] > summary::after, [^{]*\{[^}]*rotate\(-135deg\)/);
  assert.doesNotMatch(CSS, /\.chfolds details\.how > summary/);
  // a story with blocks made, over Tor: its turns drawn, its blocks counted
  const B = tor("awardsblocks");
  assert.match(text(B), /^The 6529 chain Following Your validator made [1-9][\d,]* blocks? and cast [\d,]+ votes today\./);
  assert.ok(all(page(B).main, "rect.ch-slot.mine").length > 0, "its turns on the strip");
  assert.match(text(B), /Blocks over Tor/);
});

test("Blocks over Tor claims only what every one of TOR_SEES, its Bootstrap and its hidden form say; off Tor, no word about it", () => {
  // the fold's second sentence ends each of views.js's three, so it is as
  // true in each; what someone watching can learn is Help's (explain.test.mjs)
  const others = P.TOR_BLOCKS.split(". ")[1];
  assert.equal(others, "Other validators see the identity but not where it runs.");
  for (const w of [V.TOR_SEES, V.TOR_SEES_BOOTSTRAP, V.TOR_SEES_HIDDEN]) assert.ok(w.endsWith(` ${others}`), w);
  // the same two sentences on a Bootstrap and with Hide which blocks are mine on
  for (const net of [{ bootstrap_service: true }, { hide_block_turns: true }, { bootstrap_service: true, hide_block_turns: true }]) {
    const t = text(tor("awardsblocks", net));
    assert.ok(t.includes(P.TOR_BLOCKS), JSON.stringify(net));
    assert.doesNotMatch(t, /from padding|they can tell which account/, JSON.stringify(net));
  }
  // off Tor, or in a data center: no word about Tor
  for (const st of [undefined, { mode: "rack", tor: { use: "OFF" } }, { mode: "home", tor: { use: "OFF_HERE" } }]) {
    const S = story("awardsblocks");
    if (st) S.status = { ...S.status, ...st };
    assert.doesNotMatch(text(S), /Blocks over Tor|over Tor/, JSON.stringify(st));
  }
});

test("an empty view only describes what this computer shows", () => {
  const S = story("awardslinear");
  S.chain = { ...S.chain, proposes: true, own_turns: [], own_turns_day: null };
  const t = text(S);
  assert.match(t, /This computer shows no turns for you here/);
  assert.doesNotMatch(t, /No turn of yours lately/);
});

test("the full list and recent voters can both supply a block maker", () => {
  const t = text(story("awardslinear"));
  assert.match(t, /Voting doesn't guarantee a turn/);
  assert.match(t, /One slot every four epochs always uses the full list/);
  assert.match(t, /recent voters when they hold over half the weight/);
  assert.match(t, /Otherwise they use the full validator list/);
  assert.doesNotMatch(t, /gets no blocks/);
});

test("from rule version 3, who makes blocks, folded under the strip", () => {
  const t = text(story("awardslinear"));
  assert.ok(all(all(page(story("awardslinear")).main, "div.chfolds")[0], "details.how").some((d) => /Who makes blocks/.test(textOf(d))));
  assert.equal(F.stories.awardslinear.chain.rule_version, 3);
  assert.match(t, /Who makes blocks/);
  assert.ok(t.includes(P.WINDOW_WORDS));
  assert.doesNotMatch(text(story("awardsblocks")), /Who makes blocks/, "not before rule version 3");
});

test("not validating: since when, its last vote, and how it comes back; the chain still drawn", () => {
  const S = story("awardsaway");
  const t = text(S);
  assert.match(t, /^The 6529 chain Following Not validating since Tue 17 Nov\. It stopped voting on Mon 9 Nov, so after 7 days without a vote it left the chain's validators\. It rejoins (the chain with the next update|by itself once it's up to date)\./);
  // nothing to do, in grey: no green mark under "Not validating"
  assert.equal(all(page(S).main, "p.nothing.calm").length, 1);
  assert.match(t, /Nothing to do\. The update installs by itself\./);
  assert.match(t, /It has no turns while it isn't validating\./);
  assert.ok(links(S).some(([w, h]) => w === "See why" && h === "/keys/chain"));
  // the same Account button in every state
  assert.ok(all(page(S).main, "a.btn-ghost").some((a) => textOf(a) === "Balance" && a.getAttribute("href") === "/account"));
  assert.equal(all(page(S).main, "rect.ch-slot.mine").length, 0);
});

test("stopped: update to follow the chain, where this release stops", () => {
  const S = story("awardsstopped");
  const t = text(S);
  assert.match(t, /^The 6529 chain Stopped Update to follow the chain\. The chain's rules changed, and this release can't follow its blocks\./);
  assert.equal(all(hero(S), "span.tag.urgent").length, 1, "the holder must act");
  assert.ok(links(S).some(([w, h]) => w === "See the update" && h === "/update"));
  const fig = all(page(S).main, "figure.chfig")[0];
  assert.match(textOf(fig), /^Where this release stops/);
  assert.match(textOf(fig), /Stops here/);
  assert.match(textOf(fig), /Can't follow/);
  assert.ok(all(fig, "rect.ch-slot.blocked").length >= S.chain.epoch_slots, "an epoch it can't follow");
  // no final block it can't vouch for
  assert.doesNotMatch(textOf(fig), /Final block/);
});

test("no peers, catching up, off, before the start and no chain at all", () => {
  const alone = text(story("awardsalone"));
  assert.match(alone, /^The 6529 chain No peers No other validator is connected\. This computer can't hear new blocks or send its votes\. Its newest block is from \d\d:\d\d UTC\./);
  assert.match(alone, /Check that it's online and connected to other validators, on Network\./);
  assert.match(alone, /The last blocks heard/);
  assert.match(alone, /Last heard/);
  assert.match(alone, /Not heard/);
  const catching = text(story("awardscatch"));
  assert.match(catching, /^The 6529 chain Catching up Catching up with the chain\. This computer is fetching blocks it lacks, about 3 minutes left\. It makes no blocks and casts no votes until it has them\./);
  assert.match(catching, /Block \d[\d,]* of about \d[\d,]*/);
  // Its store set aside at this start: the refetch's words, until it is live.
  const words = "Your validator was off for more than 6 days, so it is fetching the chain again.";
  const refetching = story("awardscatch");
  refetching.chain = { ...refetching.chain, refetch: { why: "off_long", words, since: 0 } };
  assert.match(text(refetching), /^The 6529 chain Catching up Fetching the chain again\. Your validator was off for more than 6 days, so it is fetching the chain again\. It makes no blocks and casts no votes until it has it, about 3 minutes left\./);
  assert.match(text(story("awardsoff")), /^The 6529 chain Off The chain isn't running here\. It's turned off in config\.toml\. Daily TDH signing goes on\./);
  assert.match(text(story("awardsofferror")), /It stopped after an error\./);
  const soon = text(story("awardssoon"));
  assert.match(soon, /^The 6529 chain Not started The 6529 chain starts \w{3} \d+ \w{3} at 11:00 UTC\./);
  assert.match(soon, /Until the chain starts/);
  assert.match(soon, /4 days/);
  assert.match(soon, /This page shows your validator's blocks and votes once the chain runs\./);
  assert.match(text({ chain: null }), /The 6529 chain isn't here yet\. This release of the validator doesn't run the chain\. An update brings it\./);
  assert.match(text({ chain: undefined }), /Reading the 6529 chain…/);
});

test("no story says roster", () => {
  for (const name of Object.keys(F.stories)) {
    const S = story(name);
    if (F.stories[name].chain === undefined) continue;
    assert.doesNotMatch(text(S), /roster/i, name);
    const card = Q.chainKeysCard(S);
    if (card) assert.doesNotMatch(textOf(card), /roster/i, name);
  }
});

test("the page's graphic, buttons and words: the hero's places on a wide screen and a phone", () => {
  // words at the left, the graphic at the right, the buttons under the
  // words; on a phone the graphic before the buttons, on the first screen
  assert.match(CSS, /\.chhero \{ grid-template-columns: minmax\(0, 1fr\) 560px; grid-template-areas: "text fig" "acts fig";/);
  assert.match(CSS, /\.chhero, \.chhero\.nofig \{ grid-template-columns: minmax\(0, 1fr\); grid-template-areas: "text" "fig" "acts"; \}\n  \.chhero > \.htext \{ display: block; \}/);
  const S = story("awardsblocks");
  const h = hero(S);
  assert.deepEqual([...h.children].map((x) => x.getAttribute("class")), ["htext", "figure chfig hfig", "btns chacts"]);
  // no style attributes: CSP
  assert.equal(all(page(S).main, "[style]").length, 0);
});

// ---------------------------------------------------------------- the day's blocks
// 14 Nov 2026: "the chain page is the natural page for the block by
// block table". The network awards fixture's day of blocks (netawards.json,
// from the fake node), served a window at a time as the node does.
const NF = JSON.parse(readFileSync(new URL("./netawards.json", import.meta.url), "utf8"));
const NA = await import("../assets/netawards.js");
const DAY = 20798, ROWS = NF.blocks[DAY].rows;
function blocksState(path = `/chain/day/${DAY}`, later = 0) {
  const last = { ...ROWS[ROWS.length - 1] };
  last.slot += later; last.time += later * 30000;
  // the fixture's day as today, its newest row the head
  const S = { path, chain: { ...NF.chain, start_day: NF.chain.start_day, head: { height: last.height, slot: last.slot, time: last.time } }, awards: NF.awards };
  const asked = [];
  const get = (name, url, ms, ok) => {
    asked.push(url);
    const u = new URL(url, "http://x"), after = u.searchParams.get("after_slot"), limit = Number(u.searchParams.get("limit"));
    const rows = ROWS.filter((r) => after == null || r.slot > Number(after)).slice(0, limit);
    if (/\/days\?/.test(url)) return ok({ days: [] });
    ok({ ...NF.blocks[DAY], rows, next_after_slot: null });
  };
  P.chainBlockReads(S, get);
  return { S, asked };
}

test("a day's blocks: their page, the links the explorer fills, and the windows read", () => {
  assert.equal(P.chainDayPath(20798), "/chain/day/20798");
  assert.equal(P.dayOfChainPath("/chain/day/20798"), 20798);
  for (const p of ["/chain", "/chain/day/20798"]) assert.ok(P.isChainPath(p), p);
  for (const p of ["/chain/day/", "/chain/day/x", "/chain/20798", "/chains"]) assert.ok(!P.isChainPath(p), p);
  // rc.18 shipped no link that led nowhere; rc.19's explorer fills these
  // (explorer19.test.mjs)
  assert.equal(P.blockHref(57861), "/chain/block/57861");
  assert.equal(P.accountHref("0x7a3f7a3f7a3f7a3f7a3f7a3f7a3f7a3f7a3f7a3f"), "/chain/account/0x7a3f7a3f7a3f7a3f7a3f7a3f7a3f7a3f7a3f7a3f");
  // newest first, a window of 20 slots at a time, aligned to the day's first slot
  const { S, asked } = blocksState();
  const c = S.chain, { first, last } = P.daySlots(c, DAY);
  assert.equal(last, ROWS[ROWS.length - 1].slot);
  assert.equal((first * c.slot_ms) % 86400000, 0, "the day's first slot starts at midnight");
  const w = P.windows(c, DAY, 2);
  assert.deepEqual(w.map((x) => x.j), [1, 0]);
  assert.equal(w[0].lo, first + P.WINDOW);
  assert.deepEqual(asked, ["/api/v1/awards/network/days?limit=64", P.blocksUrl(DAY, w[0].lo), P.blocksUrl(DAY, w[1].lo)], "the network's days, for where the records start, and two windows");
  assert.equal(P.blocksUrl(DAY, 80659), "/api/v1/awards/network/day/20798/blocks?limit=20&after_slot=80658");
  // Back from a day's blocks goes to Chain; the server serves the page
  assert.equal(L.backParent("/chain/day/20798"), "/chain");
  const routes = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");
  assert.match(routes, /if let Some\(d\) = path\.strip_prefix\("\/chain\/day\/"\) \{\n        return !d\.is_empty\(\) && d\.len\(\) <= 9 && d\.bytes\(\)\.all\(\|b\| b\.is_ascii_digit\(\)\);/);
});

test("the table: newest first, who made each block, its votes and yours, and no amount", () => {
  const { S } = blocksState();
  const sec = P.blocksSection(S, { rerender() {}, refresh() {} });
  assert.equal(sec.getAttribute("id"), "blocks");
  // "Blocks" at the left, the day picker at the right, room for a search before it
  const head = all(sec, ".chblocks-head")[0];
  assert.equal(textOf(all(head, "h2")[0]), "Blocks");
  assert.equal(all(all(head, ".chblocks-tools")[0], ".chday").length, 1);
  assert.equal(all(all(head, ".chblocks-tools")[0], ".exsearch").length, 1, "rc.19: the explorer's search before it");
  assert.match(textOf(sec), /^Blocks Enter Fri 11 Dec · today 1,755 blocks so far/);
  const rows = all(sec, "details.na-blk");
  assert.equal(rows.length, ROWS.length, "both windows' rows");
  // every slot in step: a quiet "No block" for each slot with none
  const { first, last } = P.daySlots(S.chain, DAY);
  assert.equal(all(sec, ".chempty").length, last - first + 1 - ROWS.length);
  // its time, and on a phone (no time column there) beside "No block"
  assert.match(textOf(all(sec, ".chempty")[0]), /^(\d\d:\d\d:\d\d) \1 · No block$/);
  // the table spans the page: each block's key and its stage (rc.26: Final, Safe or Not final yet)
  assert.match(textOf(all(sec, ".na-lhead")[0]), /^Block Time UTC Made by your vote is in it your vote Key Stage Votes$/);
  assert.match(textOf(rows[0]), /^[\d,]+ \d\d:\d\d:\d\d .* [0-9a-f]{8} (Final|Safe|Not final yet) \d+/);
  const heights = rows.map((r) => Number(textOf(all(r, ".na-h")[0]).replace(/,/g, "")));
  assert.deepEqual(heights, ROWS.map((r) => r.height).reverse(), "newest first");
  // rc.19: the block and the accounts link to the explorer's pages
  const summary = all(rows[0], "summary")[0];
  assert.ok(all(summary, "a").length >= 2);
  assert.ok(all(summary, "a").every((a) => /^\/chain\/(block|account)\//.test(a.getAttribute("href"))));
  // yours: a block you made is marked, a block with your vote has the dot
  const me = (x) => String(x || "").toLowerCase() === NF.awards.account.toLowerCase();
  const made = ROWS.filter((r) => me(r.proposer.account)).length, voted = ROWS.filter((r) => r.votes.some((v) => me(v.account))).length;
  assert.equal(all(sec, "details.na-blk.me").length, made);
  assert.equal(all(sec, ".na-yv").filter((x) => !x.classList.contains("off")).length, voted + (voted ? 1 : 0), "each block with your vote, and the key under the list");
  if (voted) assert.match(textOf(sec), /your vote is in it/);
  // opened: the voters by the slot each was for, heaviest first
  const r0 = rows[0], row = ROWS[ROWS.length - 1];
  assert.match(textOf(r0), new RegExp(`Made at \\d\\d:\\d\\d:\\d\\d UTC by`));
  // the meta on lines of their own, and each vote's weight in TDH
  assert.match(textOf(all(r0, "p.chmeta")[0]), /^Key [0-9a-f]{8}( · (Safe|Not final yet))?$|^(Safe|Not final yet)$/);
  if (row.votes.length) {
    assert.match(textOf(r0), /Votes on the \d\d:\d\d:\d\d block, heaviest first/);
    assert.match(textOf(all(r0, "li")[0]), /[\d,]+ TDH$/);
  }
  // the accessible name: a short account, the votes that count
  assert.match(all(r0, "summary")[0].getAttribute("aria-label"), /^Block [\d,]+, \d\d:\d\d:\d\d UTC, made by (you|0x[0-9a-f]{4}…[0-9a-f]{4}), \d+ votes?/);
  if (row.votes.length) {
    const ws = all(r0, "li").map((li) => Number(textOf(all(li, "span.dim").pop()).replace(/,/g, "")));
    assert.deepEqual(ws, ws.slice().sort((a, b) => b - a), "heaviest first");
  }
  assert.doesNotMatch(textOf(sec), /\$fake6529|earned|paid|\d\.\d\d\b/i, "the chain pays per key per day: no amount on a block");
});

test("the day picker: back to the chain's first day, forward to today, which is /chain", () => {
  const { S } = blocksState();
  const picker = all(P.blocksSection(S, null), ".chday")[0];
  const links = all(picker, "a").map((a) => [a.getAttribute("aria-label"), a.getAttribute("href")]);
  assert.deepEqual(links, [["The day before", "/chain/day/20797#blocks"]], "today has no day after");
  // an earlier day: both ways, today's as /chain
  S.path = "/chain/day/20797";
  S.chainBlocks = null;
  const y = all(P.blocksSection(S, null), ".chday")[0];
  assert.deepEqual(all(y, "a").map((a) => a.getAttribute("href")), ["/chain/day/20796#blocks", "/chain#blocks"]);
  assert.match(textOf(y), /^Thu 10 Dec$/);
  // the chain's first day has no day before; a day before it reads as the first
  S.path = `/chain/day/${NF.chain.start_day - 5}`;
  assert.equal(P.shownChainDay(S), NF.chain.start_day);
  assert.deepEqual(all(all(P.blocksSection(S, null), ".chday")[0], "a").map((a) => a.getAttribute("aria-label")), ["The day after"]);
});

test("Show more blocks: two more windows, read at once", () => {
  // the fixture's rows are the day's first slots: half an hour on, its
  // newest two windows hold none of them, and older ones do
  const { S } = blocksState(`/chain/day/${DAY}`, 60);
  let refreshed = 0;
  const sec = P.blocksSection(S, { refresh() { refreshed++; }, rerender() {} });
  const b = all(sec, "button.showall")[0];
  assert.ok(b, "older windows to show");
  const w2 = P.windows(S.chain, DAY, 2), { last } = P.daySlots(S.chain, DAY);
  assert.equal(all(sec, ".chempty").length, last - w2[1].lo + 1, "every slot of the two newest windows, none with a block");
  b.click();
  assert.equal(S.chainBlocks.n, 4);
  assert.equal(refreshed, 1);
});

test("network awards: the day's blocks are one line to Chain", () => {
  const src = readFileSync(new URL("../assets/netawards.js", import.meta.url), "utf8");
  assert.match(src, /h\("p\.na-blocklink", h\("a", \{ href: `\/chain\/day\/\$\{v\.day\}#blocks`, "data-nav": "" \}, tr\("This day's blocks"\), icon\("arrow", "gi"\)\)\)/);
  assert.doesNotMatch(src, /netBlocks|moreBlocks|function blockRow/, "no second list of blocks");
  assert.equal(typeof NA.moreBlocks, "undefined");
});

// ---------------------------------------------------------------- the code review's Lows (15 Nov 2026)
test("the lease named as the cause only where the days fit it; a rejoin with no vote says what to check", () => {
  const S = story("awardsaway");
  const R = S.awards.roster;
  assert.ok(R.left_day - R.last_vote_day >= 8, "the fake's away story fits the lease");
  assert.match(text(S), /It stopped voting on Mon 9 Nov, so after 7 days without a vote it left the chain's validators\./);
  // left sooner than the lease allows (an exclusion, its keys dropped): the last vote alone
  const early = story("awardsaway");
  early.awards = { ...early.awards, roster: { ...R, last_vote_day: R.left_day - 3 } };
  assert.match(text(early), /Not validating since Tue 17 Nov\. Its last vote was on Sat 14 Nov\. /);
  assert.doesNotMatch(text(early), /after 7 days/);
  // the next release: rejoined, and none of its votes reached the chain
  Q.setChainSigning(true);
  try {
    const re = story("awardsaway");
    re.awards = { ...re.awards, roster: { ...R, rejoined_day: R.left_day + 2, last_vote_day: R.last_vote_day } };
    const t = text(re);
    assert.match(t, /Check that it's online and connected to other validators, on Network\./);
    assert.doesNotMatch(t, /Nothing to do/);
    assert.match(t, /It rejoins by itself once it's up to date\./);
  } finally { Q.setChainSigning(false); }
});

// The join rules (chainauth.js selfJoin, rule version 2 on $fake6529): the
// node's own key rejoins by itself, so the Chain page says the
// fixed sentence with no wallet signing; a key that can't rejoin by
// itself, and one back in line, have their own words, with no "roster".
test("not validating under the join rules: it rejoins by itself, can't, or is back in line", () => {
  const away = (chain, roster) => {
    const S = story("awardsaway");
    S.chain = { ...S.chain, ...chain };
    if (roster) S.awards = { ...S.awards, roster: { ...S.awards.roster, ...roster } };
    return S;
  };
  const OPEN = { rule_version: 2 };
  let t = text(away(OPEN));
  assert.match(t, /Not validating since Tue 17 Nov\. It stopped voting on Mon 9 Nov, so after 7 days without a vote it left the chain's validators\. It rejoins by itself once it's up to date\./);
  // said once, in the form true now: this computer follows the chain, so
  // it is online; the status line is just Nothing to do (the merge review)
  assert.match(t, /It rejoins by itself once it's up to date\. Nothing to do\. The last/);
  assert.doesNotMatch(t, /back online|votes again once it's online/);
  // the wallet's own signing on: the same
  Q.setChainSigning(true);
  try {
    const signed = text(away({}));
    assert.match(signed, /It rejoins by itself once it's up to date\. Nothing to do\. The last/);
    assert.doesNotMatch(signed, /back online|votes again once it's online/);
  } finally { Q.setChainSigning(false); }
  assert.doesNotMatch(t, /next update|roster/);
  // the rules' day still to come: from that day
  const today = Math.floor(story("awardsaway").chain.head.time / 86400000);
  const SOON = { pending: [{ rule_version: 2, day: today + 2, date: "", slot: 0, time: (today + 2) * 86400000 }] };
  assert.ok(text(away(SOON)).includes(`it left the chain's validators. From ${L.dayDate(today + 2)} it rejoins by itself once it's up to date.`));
  // no vote counted since it joined: it can't rejoin by itself
  const stuck = away(OPEN, { listed: false, voted_since_joined: false });
  t = text(stuck);
  assert.match(t, /None of its votes reached the chain since it joined, so it can't rejoin by itself\. Once it's online and connected to other validators, authorize it again on Keys\./);
  assert.match(t, /Check that it's online and connected to other validators, on Network\./);
  assert.doesNotMatch(t, /rejoins by itself|Nothing to do/);
  assert.ok(links(stuck).some(([w, h]) => w === "Open Network" && h === "/network"));
  assert.ok(links(stuck).some(([w, h]) => w === "Open Keys" && h === "/keys"));
  // back on the chain's list, no vote yet: in line for the next day's validators
  t = text(away(OPEN, { listed: true, voted_since_joined: false }));
  assert.match(t, /It is back in line to validate\. The chain fixes each day's validators at 22:00 UTC the day before\./);
  assert.match(t, /Nothing to do\./);
  assert.doesNotMatch(t, /can't rejoin|authorize it again|roster/);
  // a node before the fields, or a vote since: as before
  assert.match(text(away(OPEN, { voted_since_joined: true, listed: false })), /It rejoins by itself once it's up to date\./);
  // $6529, or rule version 1 alone: with the next update
  assert.match(text(away({ ...OPEN, currency: { ...story("awardsaway").chain.currency, test: false } })), /It rejoins the chain with the next update\./);
});

test("an account's several validators: the headline says so", () => {
  const S = story("awardsblocks");
  assert.match(text(S), /^The 6529 chain Following Your validator made /);
  S.awards = { ...S.awards, keys: [...S.awards.keys, { code: "1c07e9b4", name: null, share: "0.5000" }] };
  const t = text(S);
  assert.match(t, /^The 6529 chain Following Your validators made [\d,]+ blocks and cast [\d,]+ votes today\./);
  assert.match(t, /They make blocks and vote, and earn \$fake6529\./);
  // a replaced key on this one computer is still one validator
  S.awards = { ...S.awards, keys: [S.awards.keys[0], { ...S.awards.keys[0], code: "00000001" }] };
  assert.match(text(S), /^The 6529 chain Following Your validator made /);
});

test("a day's slots start at its first slot at or after midnight, wherever the chain's slots fall", () => {
  // slots 30 s apart, the newest at 14:32:10, so they start at :10 and :40
  const head = { slot: 100000, time: 20798 * 86400000 + (14 * 3600 + 32 * 60 + 10) * 1000 };
  const c = { head, slot_ms: 30000 };
  const { first, last } = P.daySlots(c, 20798);
  const start = (sl) => head.time + (sl - head.slot) * 30000;
  assert.ok(start(first) >= 20798 * 86400000 && start(first - 1) < 20798 * 86400000, "the first slot starting at or after midnight");
  assert.equal(last, head.slot, "today's last so far is the newest");
  const y = P.daySlots(c, 20797);
  assert.equal(y.last, first - 1, "the day before ends where this one starts");
  // an empty slot's row is no list item of a list that has none
  const src = readFileSync(new URL("../assets/chainpage.js", import.meta.url), "utf8");
  assert.doesNotMatch(src, /role: "listitem"/);
});
