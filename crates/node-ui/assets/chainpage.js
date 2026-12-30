import { tr } from "./language.js";
// Chain (rc.18; 14 Nov 2026: "why is the chain hidden down here,
// shouldn't this be top level menu"): this validator's work on the 6529
// chain at a glance. Whether this computer follows the chain, the blocks
// it made and the votes it cast today, its own turns to make a block, and
// how far the final blocks trail the newest one. One graphic explains the
// state: the slots of the last four epochs, final, not final yet and to
// come, with this validator's turns marked. Every figure is the node's
// (GET /api/v1/chain, /awards, /chain/authorization); the money is
// Account's, and the whole network's awards are /awards/network. Under it,
// the day's blocks, block by block (/chain/day/{d} for another day).

import { h, s, icon, btn, howBox, nothingToDo, dayDate, here, fmt, plural, short } from "./lib.js";
import { stripes } from "./picture.js";
import { chainStanding, chainSigning, selfJoin, joinRules, tdhApplied, notVotingNext, rejoinsLine, cantRejoin, inLine, IN_LINE, startsAt, checkNetwork, waitLine, updatesThemselves, rejoinNoVote, seatElsewhere } from "./chainauth.js";
import { torIsTheWay, dailyGoesOn, signsNoMore, horizonStep } from "./views.js";
import { blockHref, accountHref, searchBox, queryOf } from "./explorer.js";
import { dayLine } from "./dayline.js";
import { BALANCE_TAB } from "./nav.js";

// Primary turns use recent votes, the full list at regular intervals,
// and the full list when recent voters hold too little weight.
export const WINDOW_WORDS = "Voting doesn't guarantee a turn. Weighted draws use recent voters when they hold over half the weight. Otherwise they use the full validator list. One slot every four epochs always uses the full list.";

// At home over Tor a validator makes blocks in its turns, as every
// validator does, and did in rc.16 and rc.17, which said it only voted
// (13 Nov; W10). Two short sentences: the second is the one every one of views.js's TOR_SEES,
// TOR_SEES_BOOTSTRAP and TOR_SEES_HIDDEN ends with, so it is as true in
// each; what someone watching the connection can learn, and Hide which
// blocks are mine, are Help's answer on what Tor hides, one link away.
export const TOR_BLOCKS = "Over Tor your validator votes and makes blocks, as every validator does. Other validators see the identity but not where it runs.";
function torBox(S) {
  if (!torIsTheWay(S.status)) return null;
  return howBox(TOR_BLOCKS, "privacy", "tor", tr("Blocks over Tor"));
}

// The chain's lease at launch (CHAIN-SPEC 8.1, leaseMs): the days an
// account stays on the list of validators with no vote of its keys. The
// node's views don't give it yet.
const LEASE_DAYS = 7;

// Account, the same neutral button wherever the page offers it.
const accountBtn = () => btn(BALANCE_TAB, { href: "/account", cls: "btn-ghost", icon: "coins" });
// A line that asks nothing and isn't news: grey, with no green mark.
const calmLine = (t) => h("p.nothing.calm", icon("clock", "g"), h("span", t));
// A time the page heard something: its time, and its day when that isn't
// today by this validator's clock.
const whenSeen = (S, ms) => (S.now && Math.floor(ms / DAY_MS) !== Math.floor(S.now() / 86400) ? `${dayDate(Math.floor(ms / DAY_MS))} at ${here(sec(ms))}` : here(sec(ms)));

const n = (x) => Number(x).toLocaleString("en-US");
const count = (k, one, many) => `${n(k)} ${k === 1 ? one : many}`;
const sec = (ms) => Math.floor(ms / 1000);
const minutes = (ms) => Math.max(1, Math.round(ms / 60000));
const DAY_MS = 86400000;

// The words for each own turn's outcome (node-api TurnOutcome), the swatch
// that marks it, and whether the holder must act: only a block by this
// key that this computer didn't make (the key may sign on a second
// computer).
export const TURN = {
  made: { cls: "made", word: "Your block" },
  checking: { cls: "checking", word: "Your block, not checked yet" },
  to_come: { cls: "tocome", word: "Your turn to come" },
  missed: { cls: "missed", word: "Your turn, no block" },
  not_counted: { cls: "nc", word: "Your turn, not counted" },
  second_computer: { cls: "elsewhere", word: "Your key, from another computer" },
  unknown: { cls: "nc", word: "Your turn" },
};
const turnOf = (t) => TURN[t.outcome] || TURN.unknown;

// What this computer's chain is doing, as the eyebrow's tag says it.
const TAGS = {
  live: ["Following", "final"], no_peers: ["No peers", ""], stalled: ["Not final", ""], catching_up: ["Catching up", ""],
  stopped: ["Stopped", "urgent"], off: ["Off", ""], before_start: ["Not started", ""],
};

// Validating today: on the chain's list of validators for the day
// (GET /awards `roster.on`), or by its authorization's own state.
// The account's seat on another computer's key (chainauth.js chainSeat):
// this computer isn't validating, whatever the account's view says.
export function validating(S) {
  const c = S.chain, a = S.awards, V = S.chainAuth;
  if (!c || c.state === "before_start") return false;
  if (a && a.role !== "watcher" && a.roster && a.roster.on) return true;
  return !!(V && V.state === "in_roster") && !seatElsewhere(S, V);
}

export function chainPage(S, A) {
  const c = S.chain;
  const top = { on: "chain" };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "chain", title: tr("Chain") });
  if (c === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (c === null) return wrap(hero(S, { h1: tr("The 6529 chain isn't here yet."), lede: tr("This release of the validator doesn't run the chain. An update brings it."), acts: [btn(tr("See updates"), { href: "/update", cls: "btn-ghost" })] }));
  // the day's blocks, wherever the chain has blocks to list
  const listed = !!c.head && !["before_start", "off"].includes(c.state);
  return wrap(hero(S, answer(S)), listed ? blocksSection(S, A) : null);
}

// The headline, the lede, the line under them, the buttons and the graphic,
// by the chain's state and this validator's place on it.
function answer(S) {
  const c = S.chain, a = S.awards;
  const cur = c.currency.symbol;
  const W = chainStanding(S);
  // Account: the tab's own name, one neutral button in every state
  const links = [accountBtn(), c.state !== "before_start" ? btn(tr("Network awards"), { href: "/awards/network", cls: "btn-quiet", arrow: true }) : null];
  const hd = c.head, fin = c.finalized;
  switch (c.state) {
    case "before_start":
      return { h1: startsAt(c) ? tr`The 6529 chain starts ${startsAt(c)}.` : tr("The 6529 chain hasn't started yet."), lede: W ? W.words : "", line: waitLine(S), fig: startFigure(S) };
    case "catching_up": {
      const k = c.catch_up || {};
      const m = k.seconds_left != null ? minutes(k.seconds_left * 1000) : null;
      const left = m ? `, about ${m} ${m === 1 ? "minute" : "minutes"} left` : "";
      // Its store set aside at this start (GET /chain `refetch`): the
      // chain fetched again, said until it is live.
      if (c.refetch) return { h1: tr("Fetching the chain again."), lede: tr`${c.refetch.words} It makes no blocks and casts no votes until it has it${left}.`, line: nothingToDo(), acts: links, fig: catchFigure(S) };
      return { h1: tr("Catching up with the chain."), lede: tr`This computer is fetching blocks it lacks${left}. It makes no blocks and casts no votes until it has them.`, line: nothingToDo(), acts: links, fig: catchFigure(S) };
    }
    case "stopped":
      return { h1: tr("Update to follow the chain."), lede: tr`The chain's rules changed, and this release can't follow its blocks. Until you update, your validator makes no blocks and casts no votes. ${dailyGoesOn(S)}`, acts: [btn(tr("See the update"), { href: "/update" }), links[0]], fig: hd ? stripFigure(S, "stopped") : null };
    case "off":
      return { h1: tr("The chain isn't running here."), lede: `${c.reason === "config" ? "It's turned off in config.toml." : tr("It stopped after an error.")} ${dailyGoesOn(S)}`, acts: [links[0]] };
    case "no_peers":
      return { h1: tr("No other validator is connected."), lede: tr`This computer can't hear new blocks or send its votes.${hd ? tr` Its newest block is from ${whenSeen(S, hd.time)}.` : ""}`, line: checkNetwork(), acts: [btn(tr("Open Network"), { href: "/network" }), links[0]], fig: hd ? stripFigure(S, "no_peers") : null };
    case "stalled": {
      const since = fin ? minutes(hd.time - fin.time) : null;
      return { h1: since ? tr`No block has become final for ${since} minutes.` : tr("No block has become final yet."), lede: tr`Blocks are still made, but too few votes reach the chain to make them final. It usually takes ${minutes(c.final_after_ms)} minutes. ${signsNoMore(S) ? tr`This release no longer reads Ethereum. ${horizonStep(S)}` : tr("Your validator keeps voting.")}`, line: signsNoMore(S) ? null : nothingToDo(), acts: links, fig: hd ? stripFigure(S, "stalled") : null };
    }
    default:
      break;
  }
  // live, and this validator not on the day's list of validators: since
  // when and how it comes back, from its own run (GET /awards `roster`)
  if (!validating(S)) {
    const R = a && a.roster, V = S.chainAuth;
    const left = R && R.left_day != null ? R.left_day : V && V.left_day != null ? V.left_day : null;
    // the seat on another computer's key: the standing's line says how
    // this computer takes it over, lapsed or not
    const lapsed = !!W && W.state === "left_roster" && !W.elsewhere;
    // back by itself: with the wallet's own signing, or under the join
    // rules (chainauth.js selfJoin), in words that are true
    // now (this computer follows the chain here: "once it's up to date");
    // else with the next update
    const self = chainSigning() || !!selfJoin(S);
    // the roster's facts under the join rules, TDH day or not (joinRules)
    const rules = chainSigning() || !!joinRules(S);
    const back = self ? rejoinsLine(S, false) : "It rejoins the chain with the next update.";
    // no vote counted since it last joined: its own key can't bring it
    // back, a new daily authorization does; back in line, no vote yet:
    // the next day's validators take it (the roster run's listed and
    // voted_since_joined)
    const stuck = lapsed && rules && cantRejoin(R) && !rejoinNoVote(R);
    const waits = lapsed && rules && inLine(R);
    const soon = !!W && ["collected", "in_block", "sent"].includes(W.state);
    // the lease (CHAIN-SPEC 8.1): an account leaves the day's list once
    // LEASE_DAYS pass with no vote of its keys reaching the chain, from day
    // V + 8 after a last vote on day V (V + 9 after the day's fix). Named as
    // the cause only where the days fit it; else the last vote alone.
    const lv = R && R.last_vote_day != null ? R.last_vote_day : null;
    const why = lv == null ? "" : left != null && left - lv >= LEASE_DAYS + 1 ? tr`It stopped voting on ${dayDate(lv)}, so after ${LEASE_DAYS} days without a vote it left the chain's validators. ` : tr`Its last vote was on ${dayDate(lv)}. `;
    return { h1: lapsed && left != null ? tr`Not validating since ${dayDate(left)}.` : soon ? tr("Not validating yet.") : tr("Not validating."),
      lede: stuck ? `${why}None of its votes reached the chain since it joined, so it can't rejoin by itself.${tdhApplied(S) ? ` ${notVotingNext(S)}` : ""}`
        : waits ? `${why}${IN_LINE}`
        : lapsed ? `${why}${back}` : W ? W.words : "",
      // nothing for the holder to do: said in grey, not the green of what holds
      // a rejoin whose votes never reached the chain, or one that can't
      // rejoin by itself: what to check, as Account says it
      line: lapsed && rules && (rejoinNoVote(R) || stuck) ? checkNetwork()
        : waits ? calmLine("Nothing to do.")
        : lapsed ? (self ? calmLine("Nothing to do.") : updatesThemselves(S) ? calmLine("Nothing to do. The update installs by itself.") : waitLine(S)) : null,
      acts: stuck ? [btn(tr("Open Network"), { href: "/network" }), tdhApplied(S) ? btn(tr("Open Keys"), { href: "/keys", cls: "btn-ghost", icon: "key" }) : null, accountBtn()]
        : [W && W.link ? btn(W.link === "Details" ? tr("See why") : W.link, { href: "/keys/chain", cls: "btn-ghost" }) : null, accountBtn()], fig: hd ? stripFigure(S, "watch") : null };
  }
  const t = a && a.today;
  const blocks = t ? t.blocks : 0, votes = t ? t.votes : 0;
  // the numbers are the headline: whose, and today's blocks and votes
  // (GET /awards `today`, what the table below counts); its votes alone
  // only where this computer proposes nothing (GET /chain `proposes`: no
  // keys, or no duties wired; a home over Tor proposes since rc.18)
  // one validator, or the account's several (its keys on more than one
  // computer: each named one, and each on another computer)
  const keys = (a && a.keys) || [];
  const several = new Set(keys.filter((k) => k.name).map((k) => k.name)).size + keys.filter((k) => !k.name).length > 1;
  const who = several ? "Your validators" : "Your validator";
  const h1 = !t ? tr("Following the 6529 chain.") : c.proposes ? tr`${who} made ${count(blocks, "block", "blocks")} and cast ${count(votes, "vote", "votes")} today.` : tr`${who} cast ${count(votes, "vote", "votes")} today.`;
  const does = several ? (c.proposes ? tr`They make blocks and vote, and earn ${cur}.` : tr`They vote and earn ${cur}.`) : W && W.does ? W.does : c.proposes ? tr`It makes blocks and votes, and earns ${cur}.` : tr`It votes and earns ${cur}.`;
  const lede = [W ? W.words : tr("Validating on the 6529 chain."), " ", does];
  // folded under the strip, so the hero's words stay short and a phone
  // keeps the strip on its first screen:
  // blocks over Tor at home, and from rule version 3 who makes blocks
  const how = [torBox(S), c.rule_version >= 3 ? howBox(WINDOW_WORDS, null, null, tr("Who makes blocks")) : null].filter(Boolean);
  return { h1, lede, line: nothingToDo(), acts: links, fig: hd ? stripFigure(S, "live", how) : null };
}

// The words at the left, the graphic at the right, and the buttons under
// the words; on a phone the graphic comes before the buttons, so it shows
// on the first screen.
function hero(S, o) {
  const c = S.chain;
  const tag = c ? TAGS[c.state] : null;
  const eyebrow = h("div.eyebrow1.mb12", h("span.label", tr("The 6529 chain")), tag ? h("span", { class: `tag${tag[1] ? " " + tag[1] : ""}` }, tag[0]) : null);
  const text = h("div.htext", eyebrow, h("div", { "data-answer": "" }, h("h1.h1", o.h1), o.lede ? h("p.lede", o.lede) : null,
    o.line ? h("div.hbody", o.line) : null));
  const acts = o.acts && o.acts.some(Boolean) ? h("div.btns.chacts", o.acts) : null;
  return h("section", { class: `hero chhero${o.fig ? "" : " nofig"}` }, text, o.fig || null, acts);
}

// ---------------------------------------------------------------- the slots
// The slots of the last four epochs: the epoch of the newest block and
// the two before, as GET /chain's `own_turns` covers them, and one more,
// since the final blocks trail the newest by about two epochs and a half
// (`final_after_ms`). Final up to the finalized checkpoint's slot, safe up
// to the safe block's (`safe`), not final yet up to the newest block, then
// to come. A stopped chain, or one with no peers, shows an epoch more
// after its newest block: the slots this computer can't follow, or hasn't
// heard, in place of the oldest. Each own turn is marked by its outcome.
export function slotWindow(c, mode) {
  const E = Math.max(1, c.epoch_slots || 8);
  const epoch = Math.floor(c.head.slot / E);
  // four epochs in all: a stopped or unheard chain keeps one after its
  // newest block's for what it can't follow or hasn't heard
  const after = mode === "stopped" || mode === "no_peers" ? 2 : 1;
  const from = Math.max(0, (epoch - 4 + after) * E), to = (epoch + after) * E - 1;
  const fin = c.finalized ? c.finalized.slot : -1;
  // a node before rc.26 names no safe block: its slots read as before
  const safe = Math.max(fin, c.safe ? c.safe.slot : -1);
  const turns = new Map(((mode === "watch" ? [] : c.own_turns) || []).filter((t) => t.slot >= from && t.slot <= to).map((t) => [t.slot, t]));
  const slots = [];
  for (let sl = from; sl <= to; sl++) {
    const kind = sl <= fin ? "final" : sl <= safe ? "safe" : sl <= c.head.slot ? "open" : mode === "stopped" ? "blocked" : mode === "no_peers" ? "unheard" : "ahead";
    slots.push({ slot: sl, kind, turn: turns.get(sl) || null, epochStart: sl % E === 0 && sl !== from });
  }
  return { slots, from, to, E, minutes: Math.round(((to - from + 1) * c.slot_ms) / 60000) };
}

// The words under each run of slots.
const RUN_WORDS = { final: "Final", safe: "Safe", open: "Not final yet", ahead: "To come", blocked: "Can't follow", unheard: "Not heard" };

// Safe (rc.26; 22 Nov 2026: "4 minutes is material! I would add it
// as safe"): the blocks up to GET /chain's `safe`, fork choice's justified
// checkpoint's block, as Ethereum's "safe" tag. A checkpoint is final when
// the next epoch's is justified too, so a safe block is final about an
// epoch later: `final_after_ms` less `safe_after_ms`, 4 minutes at the
// launch values (8 slots of 30 s).
export function safeSooner(c) {
  const d = c.final_after_ms && c.safe_after_ms ? c.final_after_ms - c.safe_after_ms : (c.slot_ms || 30000) * (c.epoch_slots || 8);
  return minutes(d);
}
// What Safe means, in one line, where the page shows it, and how soon it
// is final, while the chain is live (on a stalled, stopped or unheard
// chain the usual wait says nothing).
export const safeWords = (c) => tr`Safe: more than two thirds of the validators' weight voted for the block or a block built on it.${c.state === "live" ? ` It is final about ${count(safeSooner(c), "minute", "minutes")} later.` : ""}`;

// The figure's title, and the mark over the newest block's slot, by its
// mode: a stopped chain's and an unheard one's newest block can be old.
const TITLES = { stopped: "Where this release stops", no_peers: "The last blocks heard" };
// The mark over the newest block's slot, by the figure's mode.
const HEAD_WORDS = { live: "Now", watch: "Now", stalled: "Now", stopped: "Stops here", no_peers: "Last heard" };

// Drawn at three widths, each shown where the figure is about that wide
// (app.css), so its words stay at 12 px or more: "w" from 1,181 px, "m" to
// 1,180 and "n" on a phone.
const WIDTH = { w: 520, m: 416, n: 300 };
// The second line of the runs' words, below the first, where a run's
// words would meet the run's before.
const LINE2 = 16;

function stripSvg(c, win, size, mode) {
  const narrow = size === "n";
  const W = WIDTH[size], N = win.slots.length;
  const gapE = narrow ? 5 : 9, gapC = narrow ? 1.5 : 2.5;
  const groups = win.slots.filter((x) => x.epochStart).length;
  const cw = (W - groups * gapE - (N - 1 - groups) * gapC) / N;
  const y0 = 22, ch = narrow ? 30 : 40, H = y0 + ch + 44;
  const xs = [];
  let x = 0;
  for (const sl of win.slots) {
    if (sl.epochStart) x += gapE - gapC;
    xs.push(x);
    x += cw + gapC;
  }
  const kids = [s("defs", s("pattern", { id: `chHatch${size}`, width: "6", height: "6", patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("line", { x1: "0", y1: "0", x2: "0", y2: "6", class: "ch-hatch-l" })))];
  win.slots.forEach((sl, i) => {
    const t = sl.turn;
    const cls = `ch-slot ${sl.kind}${t ? ` mine ${turnOf(t).cls}` : ""}`;
    kids.push(s("rect", { class: cls, x: xs[i].toFixed(1), y: y0, width: cw.toFixed(1), height: ch, rx: narrow ? 2 : 3, fill: sl.kind === "blocked" && !t ? `url(#chHatch${size})` : null }));
    if (t && t.outcome === "missed") kids.push(s("path", { class: "ch-x", d: `M${(xs[i] + cw * 0.28).toFixed(1)} ${y0 + ch * 0.32} L${(xs[i] + cw * 0.72).toFixed(1)} ${y0 + ch * 0.68}` }));
  });
  // the newest block: a mark over its slot
  const hi = win.slots.findIndex((x) => x.slot === c.head.slot);
  if (hi >= 0) {
    const cx = xs[hi] + cw / 2;
    kids.push(s("path", { class: "ch-head", d: `M${(cx - 5).toFixed(1)} ${y0 - 11} L${(cx + 5).toFixed(1)} ${y0 - 11} L${cx.toFixed(1)} ${y0 - 4} Z` }));
    const right = cx > W - 90;
    kids.push(s("text", { class: "ch-t strong", x: (right ? cx - 9 : cx + 9).toFixed(1), y: y0 - 6, "text-anchor": right ? "end" : "start" }, HEAD_WORDS[mode] || "Now"));
  }
  // each run of one kind, bracketed under its slots, its words under it
  // from its left end, or ending at its right end where the drawing ends
  // first; a line lower where they would meet the run's before (on a
  // phone, Safe's short run leaves Not final yet's words little room), and
  // left out where they would meet both
  let i0 = 0, second = false;
  const prevEnd = [-Infinity, -Infinity];
  for (let i = 1; i <= N; i++) {
    if (i < N && win.slots[i].kind === win.slots[i0].kind) continue;
    const k = win.slots[i0].kind, xa = xs[i0], xb = xs[i - 1] + cw, yb = y0 + ch + 8;
    kids.push(s("path", { class: `ch-run ${k}`, d: `M${xa.toFixed(1)} ${yb - 4} V${yb} H${xb.toFixed(1)} V${yb - 4}` }));
    const words = RUN_WORDS[k], wide = words.length * 6.8;
    const atEnd = xa + wide > W;
    const x0 = atEnd ? xb - wide : xa;
    const line = x0 < 0 ? -1 : prevEnd.findIndex((e) => x0 >= e + 10);
    if (line >= 0) {
      kids.push(s("text", { class: `ch-t ${k}`, x: (atEnd ? xb : xa).toFixed(1), y: yb + 18 + line * LINE2, "text-anchor": atEnd ? "end" : null }, words));
      prevEnd[line] = x0 + wide;
      second = second || line === 1;
    }
    i0 = i;
  }
  const mine = win.slots.filter((x) => x.turn);
  const of = (k) => win.slots.filter((x) => x.kind === k).length;
  const label = `${TITLES[mode] || `The last ${win.minutes} minutes of the chain`}, ${N} slots: ${of("final")} final, ${of("safe") ? `${of("safe")} safe, ` : ""}${of("open")} not final yet. ${mine.length ? `Your turns: ${mine.map((x) => turnOf(x.turn).word.toLowerCase()).join(", ")}.` : "No turn of yours."}`;
  return s("svg", { class: `chstrip fig-${size}`, viewBox: `0 0 ${W} ${H + (second ? LINE2 : 0)}`, role: "img", "aria-label": label }, kids);
}

function stripFigure(S, mode, folds) {
  const c = S.chain, hd = c.head, fin = c.finalized;
  const win = slotWindow(c, mode);
  const mine = win.slots.filter((x) => x.turn);
  // the legend: this validator's turns, by outcome, in the order they come
  const kinds = [...new Set(mine.map((x) => turnOf(x.turn).cls))];
  const legend = kinds.length ? h("ul.chlegend", kinds.map((k) => { const w = Object.values(TURN).find((x) => x.cls === k); return h("li", h("i", { class: `chsw ${k}` }), w.word); })) : null;
  const lag = fin ? hd.time - fin.time : null;
  const usual = lag != null && lag <= c.final_after_ms * 1.5;
  // a stopped or unheard chain names no final block it can't vouch for
  const facts = h("dl.chfacts",
    h("div", h("dt", tr("Newest block")), h("dd", n(hd.height), h("span", here(sec(hd.time))))),
    fin || mode === "live" || mode === "watch" ? h("div", h("dt", tr("Final block")), h("dd", fin ? n(fin.height) : tr("None yet"), fin ? h("span", tr`${minutes(lag)} min behind${usual ? "" : `, usually ${minutes(c.final_after_ms)}`}`) : null)) : null);
  const note = mode === "watch" ? tr("It has no turns while it isn't validating.")
    : mode === "live" && !mine.length && c.proposes ? tr("This computer shows no turns for you here.") : null;
  // what Safe means, wherever the strip shows safe slots; how soon it is
  // final only on a live strip (safeWords)
  const safe = win.slots.some((x) => x.kind === "safe") ? h("p.small.dim.chnote", safeWords(c)) : null;
  return h("figure.figure.chfig.hfig", h("div.chcard",
    h("div.rfhead", h("b", TITLES[mode] || tr`The last ${win.minutes} minutes`), h("span.rfkey", tr`A slot every ${Math.round(c.slot_ms / 1000)} seconds`)),
    ["w", "m", "n"].map((z) => stripSvg(c, win, z, mode)), legend, safe, note ? h("p.small.dim.chnote", note) : null, facts),
  h("figcaption.figcap", tr("In each slot one validator, drawn by weight, makes the block, and the others vote on it.")),
  folds && folds.length ? h("div.chfolds", folds) : null,
  // the day's TDH on the chain, once the chain agrees days (rc.25): a card
  // of its own under the slots' caption
  mode === "live" || mode === "watch" ? dayCard(S) : null);
}

// Today's TDH on the chain, in a card of its own; nothing before the chain
// agrees days.
function dayCard(S) {
  const line = dayLine(S, tdhToday(S), { who: "Your validator", title: tr("Today's TDH"), bar: true });
  return line ? h("div.chcard.dlcard", line) : null;
}

// The TDH day the page speaks of: the node's today, else the UTC day by
// this validator's clock.
function tdhToday(S) {
  if (S.status && Number.isInteger(S.status.today)) return S.status.today;
  return Math.floor((S.now ? S.now() * 1000 : Date.now()) / DAY_MS);
}

// Before the first block: today and the chain's first slot on one line.
function startFigure(S) {
  const c = S.chain;
  if (c.start_day == null) return null;
  // by the validator's clock, as the top bar's date
  const today = Math.floor((S.now ? S.now() * 1000 : Date.now()) / DAY_MS);
  const days = c.start_day - today;
  const kids = (size) => {
    const W = WIDTH[size], y = 40, x0 = 8, x1 = W - 8;
    return s("svg", { class: `chstart fig-${size}`, viewBox: `0 0 ${W} 80`, role: "img", "aria-label": tr`${days > 0 ? `${count(days, "day", "days")} until` : "Today is"} the chain's first block, ${startsAt(c)}.` },
      s("line", { class: "chs-line", x1: x0, y1: y, x2: x1, y2: y }),
      s("circle", { class: "chs-now", cx: x0, cy: y, r: 6 }), s("circle", { class: "chs-start", cx: x1, cy: y, r: 7 }),
      s("text", { class: "ch-t strong", x: x0, y: y + 30 }, "Today"),
      s("text", { class: "ch-t strong", x: x1, y: y + 30, "text-anchor": "end" }, "First block"),
      days > 0 ? s("text", { class: "chs-days", x: W / 2, y: y - 14, "text-anchor": "middle" }, count(days, "day", "days")) : null);
  };
  return h("figure.figure.chfig.hfig", h("div.chcard", h("div.rfhead", h("b", tr("Until the chain starts"))), ["w", "m", "n"].map(kids)),
    h("figcaption.figcap", tr("This page shows your validator's blocks and votes once the chain runs.")));
}

// Catching up: the blocks it has of the best height a peer reported.
function catchFigure(S) {
  const k = S.chain.catch_up || {};
  const pct = k.target ? Math.min(100, Math.round((k.have / k.target) * 100)) : 0;
  return h("figure.figure.chfig.hfig", h("div.chcard", h("div.rfhead", h("b", tr("Blocks fetched"))),
    h("div.syncbar", s("svg", { class: "pbar sync", viewBox: "0 0 100 8", preserveAspectRatio: "none", "aria-hidden": "true" }, s("rect", { class: "pbar-t", width: 100, height: 8, rx: 4 }), s("rect", { class: "pbar-v", width: pct, height: 8, rx: 4 }))),
    k.target ? h("p.cap", tr`Block ${n(k.have)} of about ${n(k.target)}`) : null));
}

// ---------------------------------------------------------------- the day's blocks
// Block by block (14 Nov 2026: "the chain page is the natural page
// for the block by block table"), newest first: each block's height, time,
// who made it and how many votes it carried, a dot where your vote is in
// it, and, opened, the voters by the slot each vote was for. No amount: the
// chain pays per key per day. From GET /api/v1/awards/network/day/{d}/blocks
// (API-READ.md), a window of slots at a time; a day picker goes back.

// The page for a day's blocks: /chain/day/{d}, a cycle day number; /chain
// is today.
export const chainDayPath = (d) => `/chain/day/${d}`;
export function dayOfChainPath(p) {
  const m = /^\/chain\/day\/(\d{1,9})$/.exec(p || "");
  return m ? Number(m[1]) : null;
}
export const isChainPath = (p) => p === "/chain" || dayOfChainPath(p) != null;

// The pages whose address carries a query the page reads (app.js keeps it
// as S.search, drops every other): the explorer's search (/chain/find?q=)
// and one account's blocks of a day on Chain (?proposer=, rc.19).
export function keepsQuery(path, search) {
  const q = new URLSearchParams(search || "");
  return (path === "/chain/find" && q.has("q")) || (isChainPath(path) && q.has("proposer"));
}
// Whether a link opens another page than the one shown: another path, or
// the same with another query (Chain without its ?proposer=); the grant
// page always starts again.
export const opensPage = (url, S) => url.pathname === "/grant" || url.pathname !== S.path || url.search !== (S.search || "");

// The links the block explorer fills (rc.19, explorer.js):
// /chain/block/{height} and /chain/account/{account}, `account` as the
// blocks route gives it: 0x and 40 hex digits for an address account, 64
// for an identity.
export { blockHref, accountHref };

// One account's blocks of the day (the explorer's "blocks made", rc.19):
// /chain/day/{d}?proposer=ACCOUNT, or /chain?proposer= for today. The
// blocks route takes the same filter (route 6), so the rows are read by
// pages from the day's start, every page at once (a day has 2,880 slots,
// so at most BY_PAGES), and shown newest first.
export function proposerOf(S) {
  const p = queryOf(S, "proposer");
  return p && /^0x(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(p) ? p.toLowerCase() : null;
}
export const BY_PAGE = 240;
export const BY_PAGES = 12;
const BY_SHOWN = 40;
export const byUrl = (d, by, after) => `/api/v1/awards/network/day/${d}/blocks?proposer=${by}&limit=${BY_PAGE}${after != null ? `&after_slot=${after}` : ""}`;

// A window of slots, aligned to the day's first slot, so a window's rows
// stay put as the day goes on; two at first, two more each "Show more".
export const WINDOW = 20;
const SHOWN = 2;
const chainDay = (c) => Math.floor(c.head.time / DAY_MS);

// The day the table shows: the path's, within the chain's days, else today.
export function shownChainDay(S) {
  const c = S.chain;
  if (!c || !c.head) return null;
  const t = chainDay(c), d = dayOfChainPath(S.path);
  return d == null ? t : Math.min(t, Math.max(c.start_day == null ? 0 : c.start_day, d));
}

// Day d's slots, from the newest block's slot and time: its first, and its
// last so far.
export function daySlots(c, d) {
  // the first slot whose start is at or after a time
  const from = (ms) => c.head.slot + Math.ceil((ms - c.head.time) / c.slot_ms);
  return { first: Math.max(0, from(d * DAY_MS)), last: Math.min(c.head.slot, from((d + 1) * DAY_MS) - 1) };
}

// The newest n windows of day d: window j covers slots lo to lo + WINDOW - 1.
export function windows(c, d, n) {
  const { first, last } = daySlots(c, d);
  const out = [];
  for (let j = Math.floor((last - first) / WINDOW); out.length < n && j >= 0; j--) out.push({ j, lo: first + j * WINDOW });
  return out;
}
export const blocksUrl = (d, lo) => `/api/v1/awards/network/day/${d}/blocks?limit=${WINDOW}${lo > 0 ? `&after_slot=${lo - 1}` : ""}`;

// app.js's reads for the table: each window shown, today's newest every
// 10 s, the others every 5 minutes (they don't change once final).
export function chainBlockReads(S, get) {
  const c = S.chain;
  if (!c || !c.head) return;
  const d = shownChainDay(S), t = chainDay(c);
  const by = proposerOf(S);
  let B = S.chainBlocks;
  if (!B || B.day !== d || B.by !== by) B = S.chainBlocks = { day: d, by, n: SHOWN, rows: {}, head: null, gone: false };
  const bump = () => { S.chainSeq = (S.chainSeq || 0) + 1; };
  // the network's days, once in a while: where this validator's records of
  // blocks start, for a day before them
  get("chainNetDays", "/api/v1/awards/network/days?limit=64", 600000, (v) => { S.chainNetDays = v; bump(); }, () => {});
  if (by) {
    // every page of the account's rows, each after the one before, read
    // as soon as the one before names where it ends; today's last page
    // again every 10 s
    for (let i = 0; i < BY_PAGES; i++) {
      const after = i === 0 ? null : B.rows[i - 1] ? B.rows[i - 1].next_after_slot : undefined;
      if (after === undefined || (i > 0 && after === null)) break;
      // the last page, and any still holding a block not final, every 10 s
      const live = !B.rows[i] || B.rows[i].next_after_slot == null || (B.rows[i].rows || []).some((r) => !r.final);
      get(`chainBy:${d}:${by}:${i}`, byUrl(d, by, after), d === t && live ? 10000 : 300000, (v) => { B.head = v; B.rows[i] = v; bump(); },
        (e) => { if (e && (e.status === 404 || e.status === 400)) { B.gone = true; bump(); } });
    }
    return;
  }
  windows(c, d, B.n).forEach((w, i) => {
    get(`chainBlocks:${d}:${w.j}`, blocksUrl(d, w.lo), d === t && i === 0 ? 10000 : 300000, (v) => {
      B.head = v;
      // a window with empty slots runs on into the next: its own rows only
      B.rows[w.j] = (v.rows || []).filter((r) => r.slot >= w.lo && r.slot < w.lo + WINDOW);
      bump();
    }, (e) => { if (e && e.status === 404) { B.gone = true; bump(); } });
  });
}

const youAcct = (S) => (S.awards && S.awards.account) || (S.chainMe && S.chainMe.wallet) || null;
const isYou = (S, a) => !!a && !!youAcct(S) && String(a).toLowerCase() === String(youAcct(S)).toLowerCase();
const hms = (ms) => new Date(ms).toISOString().slice(11, 19);
const linked = (href, kid) => (href ? h("a", { href, "data-nav": "" }, kid) : kid);
// An account as the table shows it: its key's stripes, then "You" or its
// short form, through accountHref.
function who(S, acct, code) {
  const name = isYou(S, acct) ? h("b.you", tr("You")) : h("span.mono", acct ? short(acct) : "Unknown");
  return h("span.na-who", code ? stripes(code, 22, 10) : h("span.na-nostripe"), linked(acct ? accountHref(acct) : null, name));
}

// ‹ the day › : the chain's days, back to its first; today is /chain.
function dayPicker(S, d, t) {
  const c = S.chain, first = c.start_day == null ? d : c.start_day;
  const by = proposerOf(S), q = by ? `?proposer=${by}` : "";
  const to = (x) => (x === t ? `/chain${q}#blocks` : `${chainDayPath(x)}${q}#blocks`);
  const arrow = (x, ic, label) => (x == null ? h("span.iconbtn.chday-off", { "aria-hidden": "true" }, icon(ic, "gi")) : h("a.iconbtn", { href: to(x), "data-nav": "", "aria-label": label, title: label }, icon(ic, "gi")));
  return h("div.chday", arrow(d > first ? d - 1 : null, "left", "The day before"), h("span.chday-d", dayDate(d), d === t ? h("span.dim", " · today") : null), arrow(d < t ? d + 1 : null, "right", "The day after"));
}

// A vote that counts: weight above 0 (one with w 0 is for another block).
const counted = (x) => BigInt(x.w || "0") > 0n;

// A row's stage: final, safe (GET .../blocks `safe`, true for final rows
// too; a node before rc.26 sends none) or not final yet.
export const stageOf = (r) => (r.final ? tr("Final") : r.safe ? tr("Safe") : tr("Not final yet"));

function blockRow(S, r, ms) {
  const p = r.proposer || {};
  const votes = r.votes || [];
  const live = votes.filter(counted);
  const mineIn = live.some((x) => isYou(S, x.account));
  // the votes by the slot whose block each is for, newest first, each by
  // weight; a vote with weight 0 goes last, said as such
  const bySlot = new Map();
  for (const x of votes) { if (!bySlot.has(x.slot)) bySlot.set(x.slot, []); bySlot.get(x.slot).push(x); }
  const slots = [...bySlot.keys()].sort((a, b) => b - a);
  const w = (x) => BigInt(x.w || "0");
  for (const sl of slots) bySlot.get(sl).sort((a, b) => (w(a) === w(b) ? 0 : w(a) > w(b) ? -1 : 1));
  const slotTime = (sl) => hms(r.time - (r.slot - sl) * ms);
  const height = h("b", fmt(r.height));
  const by = (isYou(S, p.account) ? "you" : p.account ? short(p.account) : "an unknown wallet") + (p.backup ? " as the backup" : "");
  return h("details", { class: `na-blk${isYou(S, p.account) ? " me" : ""}`, "data-key": `ch:blk:${r.slot}` },
    h("summary.na-brow", { "aria-label": `Block ${fmt(r.height)}, ${hms(r.time)} UTC, made by ${by}, ${plural(live.length, "vote")}${mineIn ? ", yours among them" : ""}` },
      h("span.na-h", linked(blockHref(r.height), height)), h("span.dim.ph-hide", hms(r.time)), who(S, p.account, p.key_code),
      // final in green, safe in the plain ink, not final yet dim
      h("span.mono.dim.chkeyc", p.key_code || "–"), h("span.chfin", r.final ? h("span.ok", tr("Final")) : r.safe ? h("span", { title: safeWords(S.chain) }, tr("Safe")) : h("span.dim", tr("Not final yet"))),
      h("span.num.na-vn", h("span", { class: `na-yv${mineIn ? "" : " off"}` }), fmt(live.length)), h("span.na-chev", icon("caret", "gi"))),
    h("div.na-open",
      // the meta on whole lines: who and when, then the key and whether it's final
      h("p.na-made", tr`Made at ${hms(r.time)} UTC by `, who(S, p.account, p.key_code)),
      p.key_code || !r.final ? h("p.na-made.chmeta", p.key_code ? [tr("Key "), h("span.mono", p.key_code)] : null, p.key_code && !r.final ? " · " : null, r.final ? null : stageOf(r)) : null,
      slots.length ? slots.map((sl) => h("div.na-votes",
        h("p.na-vt", tr`Votes on the ${slotTime(sl)} block, heaviest first`),
        h("ul.na-vlist", bySlot.get(sl).map((x) => h("li", { class: isYou(S, x.account) && counted(x) ? "me" : null }, who(S, x.account, x.key_code),
          h("span.dim", counted(x) ? tr`${fmt(Number(w(x)))} TDH` : tr("0, another block")))))))
        : h("p.na-made.dim", tr("It carried no votes."))));
}

// A slot with no block: its time and a quiet "No block", so the heights
// and the slots read in step (a missed turn, or an empty slot).
function emptyRow(S, slot, ms) {
  const c = S.chain;
  const at = c.head.time + (slot - c.head.slot) * ms;
  return h("div.na-brow.chempty", { "aria-label": tr`${hms(at)} UTC: no block` }, h("span"), h("span.dim.ph-hide", hms(at)),
    h("span.dim", h("span.ph-show", `${hms(at)} · `), tr("No block")), h("span.chkeyc"), h("span.chfin"), h("span"), h("span"));
}

// The first day this validator recorded blocks on, from the network's
// days (GET /awards/network/days, its `recorded.blocks`), when read.
function blocksFrom(S) {
  const L = (S.chainNetDays && S.chainNetDays.days) || [];
  let first = null;
  for (const x of L) if (x.recorded && x.recorded.blocks !== "none") first = first == null ? x.day : Math.min(first, x.day);
  return first;
}

export function blocksSection(S, A) {
  const c = S.chain;
  const d = shownChainDay(S), t = chainDay(c);
  const B = S.chainBlocks && S.chainBlocks.day === d && (S.chainBlocks.by || null) === proposerOf(S) ? S.chainBlocks : null;
  // "Blocks" at the left, the explorer's search and the day picker at the
  // right (rc.19)
  const head = h("div.chblocks-head", h("h2.chblocks-h", tr("Blocks")), h("div.chblocks-tools", searchBox(S, A), dayPicker(S, d, t)));
  const say = (txt) => h("section", { class: "section chblocks", id: "blocks" }, head, h("div.card", h("p.small.dim.m0", txt)));
  if (!B || (!B.head && !B.gone)) return say(tr("Reading the day's blocks…"));
  if (B.gone) return say(tr("This validator lists no blocks for this day."));
  const H = B.head;
  if (H.recorded === "none") {
    const f = blocksFrom(S);
    return say(f != null && f > d ? `This day's blocks weren't recorded. This validator lists blocks from ${dayDate(f)} on, the day it was updated to rc.18.` : "This day's blocks weren't recorded. This validator lists blocks from the day it was updated to rc.18.");
  }
  if (B.by) return byAccount(S, A, B, d, t, head);
  const wins = windows(c, d, B.n);
  const ms = c.slot_ms || 30000;
  const { last } = daySlots(c, d);
  // every slot of the windows read, newest first: its block, or "No block"
  // where the node recorded the whole day (with part of it unrecorded, an
  // empty slot can't be told from an unrecorded block)
  const whole = H.recorded === "all";
  const items = [];
  for (const w of wins) {
    const got = B.rows[w.j];
    if (!got) continue;
    const at = new Map(got.map((r) => [r.slot, r]));
    for (let sl = Math.min(last, w.lo + WINDOW - 1); sl >= w.lo; sl--) {
      if (at.has(sl)) items.push(blockRow(S, at.get(sl), ms));
      else if (whole) items.push(emptyRow(S, sl, ms));
    }
  }
  const more = windows(c, d, B.n + 1).length > wins.length;
  const sub = H.blocks == null ? null : d === t ? tr`${plural(H.blocks, "block")} so far` : tr`${plural(H.blocks, "block")} in ${fmt(H.slots)} slots`;
  const showMore = () => { B.n += SHOWN; if (A && A.refresh) A.refresh(); else if (A) A.rerender(); };
  const reading = wins.some((w) => !B.rows[w.j]);
  const moreBtn = more ? h("button.linkbtn.showall", { type: "button", onclick: showMore }, tr("Show more blocks")) : null;
  return h("section", { class: "section chblocks", id: "blocks" }, head,
    sub ? h("p.cap.chblocks-sub", sub, H.not_recorded ? ` · ${plural(H.not_recorded, "block")} not recorded` : null) : null,
    items.length ? h("div.card.na-list",
      // the dot's meaning beside the column it marks
      h("div.na-lhead.na-brow", h("span", tr("Block")), h("span.ph-hide", tr("Time UTC")), h("span.chmadeh", h("span", tr("Made by")), h("span.chkey", h("span.na-yv"), h("span.ph-hide", tr("your vote is in it")), h("span.ph-show", tr("your vote")))), h("span.chkeyc", tr("Key")), h("span.chfin", tr("Stage")), h("span.num", tr("Votes")), h("span")),
      items,
      h("div.na-lfoot", h("span.cap", tr("Newest first.")), moreBtn))
      // none in the windows read: older ones may still hold some
      : h("div.card", h("p.small.dim.m0", reading ? tr("Reading the day's blocks…") : more ? tr("No blocks in these slots.") : d === t ? tr("No blocks yet today.") : tr("No blocks on this day.")), moreBtn));
}

// One account's blocks of the day, newest first: every row its pages hold,
// no empty slots (the other slots hold others' blocks). "Show more" reads
// the next page.
function byAccount(S, A, B, d, t, head) {
  const ms = (S.chain && S.chain.slot_ms) || 30000;
  const pages = Object.keys(B.rows).map(Number).sort((a, b) => a - b).map((i) => B.rows[i]);
  // the account's rows only, whatever a node that doesn't filter answers
  const read = pages.flatMap((v) => v.rows || []).filter((r) => r.proposer && String(r.proposer.account).toLowerCase() === B.by).sort((a, b) => b.slot - a.slot);
  const last = pages[pages.length - 1];
  const unread = !!last && last.next_after_slot != null;
  // forty rows at first, forty more each "Show more"
  const shown = B.shown || BY_SHOWN;
  const rows = read.slice(0, shown);
  const more = read.length > rows.length;
  const whose = isYou(S, B.by) ? h("b.you", "you") : linked(accountHref(B.by), h("span.mono", short(B.by)));
  const all = h("a", { href: `${d === t ? "/chain" : chainDayPath(d)}#blocks`, "data-nav": "" }, tr("All of the day's blocks"));
  const part = pages.some((v) => v.recorded === "part");
  const sub = h("p.cap.chblocks-sub", `${plural(read.length, "block")}${unread ? " or more" : ""} made by `, whose, `${d === t ? tr(" so far") : ""}${part ? ", of the blocks recorded" : ""} · `, all);
  const showMore = () => { B.shown = shown + BY_SHOWN; if (A) A.rerender(); };
  return h("section", { class: "section chblocks", id: "blocks" }, head, sub,
    rows.length ? h("div.card.na-list",
      h("div.na-lhead.na-brow", h("span", tr("Block")), h("span.ph-hide", tr("Time UTC")), h("span.chmadeh", h("span", tr("Made by")), h("span.chkey", h("span.na-yv"), h("span.ph-hide", tr("your vote is in it")), h("span.ph-show", tr("your vote")))), h("span.chkeyc", tr("Key")), h("span.chfin", tr("Stage")), h("span.num", tr("Votes")), h("span")),
      rows.map((r) => blockRow(S, r, ms)),
      h("div.na-lfoot", h("span.cap", tr("Newest first.")), more ? h("button.linkbtn.showall", { type: "button", onclick: showMore }, tr("Show more blocks")) : null))
      : h("div.card", h("p.small.dim.m0", isYou(S, B.by) ? (d === t ? tr("No blocks made by you yet today.") : tr("No blocks made by you on this day.")) : d === t ? tr("None of its blocks yet today.") : tr("It made no blocks on this day."))));
}
