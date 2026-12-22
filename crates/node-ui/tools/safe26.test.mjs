// rc.26, Safe (22 Nov 2026: "4 minutes is material! I would add it
// as safe"): the blocks up to GET /chain's `safe`, fork choice's justified
// checkpoint's block, as Ethereum's "safe" tag, between "Not final yet" and
// "Final" on Chain's strip, in its block rows and on the explorer's pages,
// with one line on what it means and how much sooner it comes than Final.
// A node before rc.26 names no safe block, and the page reads as before.
//
//   node --test crates/node-ui/tools/safe26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const P = await import("../assets/chainpage.js");
const E = await import("../assets/explorer.js");
const F = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const NF = JSON.parse(readFileSync(new URL("./netawards.json", import.meta.url), "utf8"));
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");

const clone = (x) => JSON.parse(JSON.stringify(x));
const MEANS = "Safe: more than two thirds of the validators' weight voted for the block or a block built on it.";
const WORDS = `${MEANS} It is final about 4 minutes later.`;

// The fake's chain with blocks, its safe block an epoch of 8 slots above
// the final one, as on a chain that justifies every epoch.
function story(o = {}) {
  const f = F.stories.awardsblocks;
  const c = clone(f.chain);
  const fin = c.finalized;
  c.safe = { height: fin.height + 8, slot: fin.slot + 8, time: fin.time + 240000, root: fin.root, epoch: fin.epoch + 1 };
  c.safe_after_ms = 360000;
  return {
    chain: { ...c, ...o }, awards: f.awards || null, chainMe: f.me || null, chainAuth: f.auth ? f.auth.holder : null,
    status: { keys: [{ key: { pubkey: f.me && f.me.keys[0] ? f.me.keys[0].pubkey : null }, granted_for: F.account }] },
    now: () => Math.floor(f.now / 1000),
  };
}
const figure = (S) => all(P.chainPage(S, { rerender() {} }).main, "figure.chfig")[0];
// each run of one kind on the strip, in order
const runs = (w) => w.slots.reduce((out, x) => (out.length && out[out.length - 1][0] === x.kind ? (out[out.length - 1][1] += 1, out) : [...out, [x.kind, 1]]), []);

test("the strip: Final, then Safe up to the safe block, then Not final yet and To come", () => {
  const S = story();
  const c = S.chain;
  const w = P.slotWindow(c, "live");
  assert.deepEqual(runs(w).map(([k]) => k), ["final", "safe", "open", "ahead"]);
  for (const x of w.slots) {
    const want = x.slot <= c.finalized.slot ? "final" : x.slot <= c.safe.slot ? "safe" : x.slot <= c.head.slot ? "open" : "ahead";
    assert.equal(x.kind, want, String(x.slot));
  }
  assert.equal(runs(w)[1][1], 8, "an epoch of safe slots");
  const fig = figure(S);
  const svg = all(fig, "svg.chstrip")[0];
  assert.equal(all(svg, "rect.ch-slot.safe").length, 8);
  // the runs' words, left to right, Safe between Final and Not final yet
  const said = all(svg, "text.ch-t").map(textOf).filter((t) => ["Final", "Safe", "Not final yet", "To come"].includes(t));
  assert.deepEqual(said, ["Final", "Safe", "Not final yet", "To come"]);
  assert.equal(all(svg, "text.ch-t.safe").length, 1);
  assert.match(svg.getAttribute("aria-label"), /32 slots: \d+ final, 8 safe, \d+ not final yet\./);
  // on a phone the four runs' words still show: To come a line lower, where
  // it would meet Not final yet, the drawing taller by that line
  const [wide, , phone] = all(fig, "svg.chstrip");
  const words = (x) => all(x, "text.ch-t").filter((t) => !/strong/.test(t.getAttribute("class")));
  assert.deepEqual(words(phone).map(textOf), ["Final", "Safe", "Not final yet", "To come"]);
  const ys = words(phone).map((t) => Number(t.getAttribute("y")));
  assert.equal(ys[3] - ys[2], 16, "To come a line lower");
  assert.equal(new Set(words(wide).map((t) => t.getAttribute("y"))).size, 1, "one line where they fit");
  const height = (x) => Number(x.getAttribute("viewBox").split(" ")[3]);
  assert.equal(height(phone), 22 + 30 + 44 + 16);
  assert.equal(height(wide), 22 + 40 + 44);
  // one line on what it means and how much sooner than Final, under the strip
  const notes = all(fig, "p.chnote").map(textOf);
  assert.ok(notes.includes(WORDS), JSON.stringify(notes));
  assert.equal(P.safeWords(c), WORDS);
});

test("a stalled chain's strip says what Safe means, not how soon it is final", () => {
  const S = story({ state: "stalled" });
  const fig = figure(S);
  assert.ok(all(fig, "rect.ch-slot.safe").length > 0);
  const notes = all(fig, "p.chnote").map(textOf);
  assert.ok(notes.includes(MEANS), JSON.stringify(notes));
  assert.ok(!notes.some((x) => /final about/.test(x)), JSON.stringify(notes));
});

test("how much sooner: final_after_ms less safe_after_ms, else one epoch", () => {
  assert.equal(P.safeSooner({ final_after_ms: 600000, safe_after_ms: 360000, slot_ms: 30000, epoch_slots: 8 }), 4);
  // a node before rc.26 sends no safe_after_ms: one epoch of its slots
  assert.equal(P.safeSooner({ final_after_ms: 600000, slot_ms: 30000, epoch_slots: 8 }), 4);
  assert.equal(P.safeSooner({ final_after_ms: 150000, safe_after_ms: 90000, slot_ms: 7500, epoch_slots: 8 }), 1);
  assert.match(P.safeWords({ state: "live", final_after_ms: 150000, safe_after_ms: 90000 }), /It is final about 1 minute later.$/);
  // how soon only while the chain is live: a stalled, stopped or unheard
  // chain's usual wait says nothing
  for (const state of ["stalled", "stopped", "no_peers"]) assert.equal(P.safeWords({ state, final_after_ms: 600000, safe_after_ms: 360000 }), MEANS, state);
});

test("a node before rc.26 names no safe block: the strip and its words read as before", () => {
  const S = story();
  delete S.chain.safe;
  delete S.chain.safe_after_ms;
  const w = P.slotWindow(S.chain, "live");
  assert.deepEqual(runs(w).map(([k]) => k), ["final", "open", "ahead"]);
  const fig = figure(S);
  assert.equal(all(fig, "rect.ch-slot.safe").length, 0);
  assert.ok(!all(fig, "p.chnote").some((p) => /^Safe:/.test(textOf(p))), "no line on Safe with no safe slot");
  assert.match(all(fig, "svg.chstrip")[0].getAttribute("aria-label"), /32 slots: \d+ final, \d+ not final yet\./);
  // a safe block at or below the final one changes nothing
  const low = story({ safe: { ...story().chain.finalized, epoch: 0 } });
  assert.deepEqual(runs(P.slotWindow(low.chain, "live")).map(([k]) => k), ["final", "open", "ahead"]);
});

// Chain's table for netawards.json's day, its rows marked final, safe and
// not final yet as a node sends them.
function blocksState(mark) {
  const DAY = 20798, rows = NF.blocks[DAY].rows.map((r, i, a) => ({ ...r, ...mark(i, a.length) }));
  const last = rows[rows.length - 1];
  const S = { path: `/chain/day/${DAY}`, chain: { ...NF.chain, final_after_ms: 600000, safe_after_ms: 360000, head: { height: last.height, slot: last.slot, time: last.time } }, awards: NF.awards };
  const get = (name, url, ms, ok) => {
    if (/\/days\?/.test(url)) return ok({ days: [] });
    const u = new URL(url, "http://x"), after = u.searchParams.get("after_slot"), limit = Number(u.searchParams.get("limit"));
    ok({ ...NF.blocks[DAY], rows: rows.filter((r) => after == null || r.slot > Number(after)).slice(0, limit), next_after_slot: null });
  };
  P.chainBlockReads(S, get);
  return { S, rows };
}

test("the block rows: Final, Safe or Not final yet, Safe with its meaning on hover", () => {
  // the oldest third final (and safe), the next third safe, the rest neither
  const { S, rows } = blocksState((i, n) => ({ final: i < n / 3, safe: i < (2 * n) / 3 }));
  const sec = P.blocksSection(S, { rerender() {}, refresh() {} });
  const shown = all(sec, "details.na-blk");
  assert.ok(shown.length >= 3);
  const byHeight = new Map(rows.map((r) => [r.height, r]));
  for (const d of shown) {
    const r = byHeight.get(Number(textOf(all(d, ".na-h")[0]).replace(/,/g, "")));
    const cell = all(d, "span.chfin")[0];
    assert.equal(textOf(cell), P.stageOf(r));
    assert.equal(P.stageOf(r), r.final ? "Final" : r.safe ? "Safe" : "Not final yet");
    if (P.stageOf(r) === "Safe") assert.equal(cell.children[0].getAttribute("title"), WORDS);
    // opened: the stage beside the key, unless final
    const meta = all(d, "p.chmeta")[0];
    if (!r.final) assert.match(textOf(meta), new RegExp(`(^| · )${P.stageOf(r)}$`));
  }
  // the column says what its cells are: a stage, not Final above Safe
  assert.equal(textOf(all(all(sec, ".na-lhead")[0], "span.chfin")[0]), "Stage");
  const words = shown.map((d) => textOf(all(d, "span.chfin")[0]));
  for (const w of ["Final", "Safe", "Not final yet"]) assert.ok(words.includes(w), `${w} in ${JSON.stringify(words)}`);
  // newest first: not final yet, then safe, then final, never out of order
  const rank = { "Not final yet": 0, Safe: 1, Final: 2 };
  assert.deepEqual(words.map((w) => rank[w]), words.map((w) => rank[w]).slice().sort((a, b) => a - b));
  // a row from a node before rc.26 has no `safe`: final or not final yet
  assert.equal(P.stageOf({ final: false }), "Not final yet");
  assert.equal(P.stageOf({ final: true }), "Final");
});

test("safe in the page's colours: the green edge of final without its fill", () => {
  assert.match(CSS, /\.ch-slot\.safe \{ fill: var\(--raised\); stroke: var\(--holds-edge\); \}/);
  assert.match(CSS, /\.ch-run\.safe \{ stroke: var\(--holds-edge\);[^}]*\}/);
  assert.match(CSS, /\.ch-t\.safe \{ fill: var\(--holds\); \}/);
});

test("the explorer: a safe block's word, its slots and its tag", () => {
  const S = story();
  const m = { kind: "block", height: 57850, root: "0x" + "ab".repeat(32), on_chain: true, state: "safe" };
  assert.match(textOf(E.matchOf(S, m).sub[2]), /^Safe$/);
  // the slots around a safe block: final, safe up to the safe one, then not final yet
  const fin = S.chain.finalized.slot, safe = S.chain.safe.slot;
  const around = [];
  for (let sl = safe - 3; sl <= safe + 3; sl++) around.push({ slot: sl, height: sl, root: null, final: sl <= fin, safe: sl <= safe, own: false });
  const b = { slot: safe - 1, height: safe - 1, state: "safe", around, proposer: null };
  const kinds = E.aroundSlots(S, b).filter((x) => x.has === "block").map((x) => [x.slot, x.kind]);
  for (const [sl, k] of kinds) assert.equal(k, sl <= fin ? "final" : sl <= safe ? "safe" : "open", String(sl));
  assert.equal(kinds.find(([sl]) => sl === b.slot)[1], "safe", "the block itself");
});

test("the fake node names a safe block an epoch above the final one, and safe rows", () => {
  const c = F.stories.awardsblocks.chain;
  assert.ok(c.safe, "GET /chain's safe block");
  assert.ok(c.finalized.height < c.safe.height && c.safe.height < c.head.height);
  assert.equal(c.final_after_ms - c.safe_after_ms, c.slot_ms * c.epoch_slots, "an epoch sooner");
  const ex = F.stories.awards.explorer;
  const states = new Set(Object.values(ex.blocks).map((b) => b.state));
  assert.ok(states.has("final"), [...states].join());
  for (const b of Object.values(ex.blocks)) for (const x of b.around || []) assert.ok(!x.final || x.safe, `slot ${x.slot}: final is safe too`);
});
