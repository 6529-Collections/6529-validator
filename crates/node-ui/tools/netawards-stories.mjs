// Network awards' stories: the node's answers (API-READ.md's shapes) for
// one made-up network, at Sat 12 Dec 14:32 UTC, the chain's 30th day.
// tools/netawards.json holds the network as the routes answer it: the days,
// a settled day (Fri 11 Dec), today, a page of each one's blocks, this
// computer's account and its own days. The other kinds of day are made from
// those here, so each story differs from a real answer only where it says.
// Made-up accounts and keys only: no handle, name or address of anyone.
//
//   import { STORIES, answer } from "./netawards-stories.mjs"

import { readFileSync } from "node:fs";

export const F = JSON.parse(readFileSync(new URL("./netawards.json", import.meta.url), "utf8"));
const clone = (x) => JSON.parse(JSON.stringify(x));
export const SETTLED = 20798, TODAY = 20799;
// days 20795 to 20797 were paid together after a gap; 20780 is from before
// this validator recorded blocks and votes; 20773 has no awards record
export const LUMP = { first: 20795, last: 20797 }, BEFORE = 20780, UNRECORDED = 20773, EARLIER = 20775;
export const PART = 20786;
// `final` needs every recorded mark "all" (API-READ): the days before this
// validator kept blocks and votes, and the update's day, aren't final, even
// with their settle final
for (const e of F.days.days) if (["awards", "blocks", "votes"].some((m) => e.recorded[m] !== "all")) e.final = false;
const raw = (d) => F.days.days.find((x) => x.day === d);

// One account whose pay isn't its share of the day's blocks: a forfeit of
// 0.02 came back to it with the blocks part (a proposer return). The page
// must show its paid figure, and no share line that wouldn't give it to the
// cent; every other account's line still does.
export const ODD = (() => {
  const day = F.day[SETTLED];
  const count = new Map();
  for (const k of day.keys) if (k.key_id != null) count.set(k.account, (count.get(k.account) || 0) + 1);
  const k = day.keys.filter((x) => x.key_id != null && count.get(x.account) === 1 && x.blocks > 0)[3];
  const B = 20000000000000000n;
  const up = (p) => { p.award.total = (BigInt(p.award.total) + B).toString(); p.award.blocks_part = (BigInt(p.award.blocks_part) + B).toString(); p.parts.proposer_returned = (BigInt(p.parts.proposer_returned) + B).toString(); };
  up(k.paid); up(day.paid);
  return k.account;
})();
const x3 = (s) => (BigInt(s) * 3n).toString();
function tripled(p) {
  return { ...p, award: { total: x3(p.award.total), blocks_part: x3(p.award.blocks_part), votes_part: x3(p.award.votes_part) },
    parts: { ...p.parts, proposer_issued: x3(p.parts.proposer_issued), voter_issued: x3(p.parts.voter_issued) }, released: x3(p.released), unvested: x3(p.unvested) };
}

// A paid figure times n / m, each part rounded down, the total their sum.
function scaled(p, n, m) {
  const f = (s) => ((BigInt(s) * n) / m).toString();
  const b = f(p.award.blocks_part), v = f(p.award.votes_part);
  return { ...p, award: { total: (BigInt(b) + BigInt(v)).toString(), blocks_part: b, votes_part: v }, parts: { ...p.parts, proposer_issued: b, voter_issued: v }, released: f(p.released), unvested: f(p.unvested) };
}

// Route 2 for any day of the made-up chain. A day the fixture doesn't hold
// is the settled day's keys and counts, each key's paid figure scaled to the
// day's total in the fixture's list.
function derive(d) {
  const base = F.day[SETTLED];
  const e = raw(d);
  if (!e) return null;
  if (F.day[d]) return clone(F.day[d]);
  const v = clone(base);
  Object.assign(v, { day: d, date: e.date, state: e.state, final: e.final, paid_with: e.paid_with, recorded: e.recorded });
  if (e.paid && d !== LUMP.last) {
    const n = BigInt(e.paid.award.total), m = BigInt(base.paid.award.total);
    const pf = e.paid_for;
    for (const k of v.keys) if (k.paid && k.key_id != null) { k.paid = scaled(k.paid, n, m); k.paid_for = pf; } else if (k.paid) k.paid_for = pf;
    const sum = (f) => v.keys.reduce((s, k) => s + BigInt(k.paid ? k.paid.award[f] : "0"), 0n).toString();
    v.paid = { ...scaled(base.paid, n, m), award: { total: sum("total"), blocks_part: sum("blocks_part"), votes_part: sum("votes_part") } };
    v.paid.parts = { ...v.paid.parts, proposer_issued: v.paid.award.blocks_part, voter_issued: v.paid.award.votes_part };
    v.paid_for = pf;
  }
  if (d === LUMP.last) {
    // the lump's last day: the three days' award, once; each day's own counts
    const pf = { first_day: LUMP.first, last_day: LUMP.last };
    v.paid = tripled(v.paid); v.paid_for = pf;
    for (const k of v.keys) if (k.paid) { k.paid = tripled(k.paid); k.paid_for = pf; }
    return v;
  }
  if (d >= LUMP.first && d < LUMP.last) {
    v.paid = null; v.paid_for = null; v.earners = null; v.settle = null;
    v.keys = v.keys.filter((k) => k.key_id != null).map((k) => ({ ...k, paid: null, paid_for: null }));
    return v;
  }
  if (e.recorded.awards === "none") {
    return { ...v, paid: null, paid_for: null, paid_with: [], earners: null, settle: null, blocks: null, votes: null, keys: [], total_keys: 0 };
  }
  if (e.recorded.blocks === "none") {
    // the settle rows hold, the blocks and votes weren't recorded
    v.votes = null;
    for (const k of v.keys) { if (!k.blocks) k.key_code = null; Object.assign(k, { blocks: null, votes: null, votes_zero_weight: null, vote_weight: null }); }
    return v;
  }
  return v;
}
const DETAIL = new Map(F.days.days.map((e) => [e.day, derive(e.day)]));
export const dayAnswer = (d) => (DETAIL.has(d) ? clone(DETAIL.get(d)) : null);

// The list of days, and this computer's own days, as the details say: one
// network, whichever route is asked.
const ME = F.account.toLowerCase();
export const DAYS = { ...F.days, days: F.days.days.map((e) => { const v = DETAIL.get(e.day); return v && v.paid ? { ...e, paid: v.paid, blocks: v.blocks, earners: v.earners } : e; }) };
export const MINE = { ...F.awardDays, days: F.awardDays.days.map((y) => {
  const v = DETAIL.get(y.day);
  if (!v || !v.paid) return y;
  const mine = v.keys.filter((k) => k.account.toLowerCase() === ME && k.paid);
  const s = (f) => mine.reduce((a, k) => a + BigInt(k.paid.award[f]), 0n).toString();
  const blocks = mine.every((k) => k.blocks == null) ? null : mine.reduce((a, k) => a + (k.blocks || 0), 0);
  return { ...y, award: { total: s("total"), blocks_part: s("blocks_part"), votes_part: s("votes_part") }, blocks };
}) };
const entry = (d) => DAYS.days.find((x) => x.day === d);

// Route 3 for any day: the page the fixture holds, none recorded before
// this validator kept them, the settled day's for the others.
export function blocksAnswer(d, after) {
  const e = entry(d);
  if (!e) return null;
  if (e.recorded.blocks === "none") return { day: d, date: e.date, slots: e.slots, blocks: e.blocks, recorded: "none", not_recorded: e.blocks || 0, rows: [], next_after_slot: null, as_of: F.days.as_of };
  const b = clone(F.blocks[d] || { ...F.blocks[SETTLED], day: d, date: e.date });
  // the update's day: the blocks before the update weren't recorded
  if (e.recorded.blocks === "part") { b.recorded = "part"; b.not_recorded = 612; }
  if (after != null) { b.rows = b.rows.filter((r) => r.slot > after); }
  // a page of 8: the fixture's rows read as several pages
  const rows = b.rows.slice(0, 8);
  b.next_after_slot = b.rows.length > 8 ? rows[rows.length - 1].slot : null;
  b.rows = rows;
  return b;
}

// The node's answer to one GET, as [status, body]. o: a story's changes.
export function answer(path, o = {}) {
  const u = new URL(path, "http://x");
  const p = u.pathname;
  const json = (v, code = 200) => [code, v];
  if (p === "/api/v1/chain") return json(o.chain || F.chain);
  // a node with no account answers 404, as GET /awards does
  if (p === "/api/v1/awards") return o.watcher ? json({ error: "no account" }, 404) : json(F.awards);
  if (p === "/api/v1/awards/days") {
    if (o.watcher) return json({ error: "no account" }, 404);
    const L = o.mine || MINE;
    const from = u.searchParams.get("from"), to = u.searchParams.get("to");
    if (from != null && to != null && +to - +from >= 64) return json({ error: "at most 64 days at once" }, 400);
    const rows = L.days.filter((x) => (from == null || x.day >= +from) && (to == null || x.day <= +to)).slice(0, from == null && to == null ? 30 : 64);
    return json({ ...L, days: rows });
  }
  if (o.noRoutes && p.startsWith("/api/v1/awards/network")) return json({ error: "not here" }, 404);
  if (o.down && p.startsWith("/api/v1/awards/network")) return json({ error: "no read yet" }, 503);
  if (p === "/api/v1/awards/network/days") {
    const L = o.days || DAYS;
    if (!o.paged) return json(L);
    // ten days a page, newest first; next_to the next older page's to
    const to = u.searchParams.get("to");
    const rows = L.days.filter((x) => to == null || x.day <= +to).slice(0, 10);
    const rest = L.days.filter((x) => x.day < rows[rows.length - 1].day);
    return json({ ...L, days: rows, next_to: rest.length ? rest[0].day : null });
  }
  let m;
  if ((m = /^\/api\/v1\/awards\/network\/day\/(\d+)$/.exec(p))) {
    const v = (o.day && o.day(+m[1])) || dayAnswer(+m[1]);
    if (!v) return json({ error: "no such day" }, 404);
    if (!o.paged) return json(v);
    // fifty keys a page, after the rank asked for; a row of the page
    // before again at each page's start, as an open day's ranks can move
    const after = +(u.searchParams.get("after") || 0);
    const page = v.keys.filter((k) => k.rank > after).slice(0, 50);
    const again = after ? v.keys.filter((k) => k.rank === after) : [];
    const last = page[page.length - 1];
    return json({ ...v, keys: [...again, ...page], next_after: last && v.keys.some((k) => k.rank > last.rank) ? last.rank : null });
  }
  if ((m = /^\/api\/v1\/awards\/network\/day\/(\d+)\/blocks$/.exec(p))) { const a = u.searchParams.get("after_slot"); const v = blocksAnswer(+m[1], a == null ? null : +a); return v ? json(v) : json({ error: "no such day" }, 404); }
  return json({ error: "not here" }, 404);
}

// The page's state after every read for a path: what app.js would hold.
export async function readAll(path, o = {}) {
  const S = { path, session: { mode: "node", reads: true } };
  const { netReads } = await import("../assets/netawards.js");
  // the page's own reads after the first (pages of a list) go through fetch
  const was = globalThis.fetch;
  globalThis.fetch = async (url) => { const [code, body] = answer(String(url), o); return { ok: code === 200, status: code, json: async () => body }; };
  const jobs = [];
  const get = (name, url, ms, apply, onErr) => {
    const [code, body] = answer(url, o);
    jobs.push(Promise.resolve(code === 200 ? apply(body) : onErr && onErr({ status: code })));
  };
  // twice, as app.js does: the day's reads follow the days' answer
  try {
    netReads(S, get); await Promise.all(jobs); jobs.length = 0;
    netReads(S, get); await Promise.all(jobs);
  } finally { globalThis.fetch = was; }
  return S;
}

// A day whose settle has paid half its keys so far, none of them yours yet;
// the list of days and your own ledger say the same.
function closing(v) {
  const keys = v.keys.filter((k) => k.key_id != null);
  const half = keys.filter((k) => k.account.toLowerCase() !== ME).slice(0, Math.floor(keys.length / 2));
  for (const k of keys) if (!half.includes(k)) { k.paid = null; k.paid_for = null; }
  v.keys = keys;
  const s = (f) => half.reduce((a, k) => a + BigInt(k.paid.award[f]), 0n).toString();
  v.paid = { ...v.paid, award: { total: s("total"), blocks_part: s("blocks_part"), votes_part: s("votes_part") } };
  return { ...v, state: "closing", final: false, earners: { accounts: new Set(half.map((k) => k.account)).size, keys: half.length }, settle: { ...v.settle, final: false } };
}

const CLOSED = closing(dayAnswer(SETTLED));
const CLOSING = {
  day: (d) => (d === SETTLED ? clone(CLOSED) : null),
  days: { ...DAYS, days: DAYS.days.map((e) => (e.day === SETTLED ? { ...e, state: "closing", final: false, paid: CLOSED.paid, earners: CLOSED.earners, settle: CLOSED.settle } : e)) },
  mine: { ...MINE, days: MINE.days.filter((x) => x.day !== SETTLED) },
};

// The stories the tests and the shots share: a path and the answers' changes.
export const STORIES = {
  settled: { path: `/awards/network/${SETTLED}` },
  newest: { path: "/awards/network" },
  today: { path: `/awards/network/${TODAY}` },
  lump: { path: `/awards/network/${LUMP.last}` },
  inlump: { path: `/awards/network/${LUMP.first + 1}` },
  before: { path: `/awards/network/${BEFORE}` },
  // a day whose paid figure was recorded before this release kept its first day
  earlier: { path: `/awards/network/${EARLIER}` },
  unrecorded: { path: `/awards/network/${UNRECORDED}` },
  notfinal: { path: `/awards/network/${SETTLED}`, o: { day: (d) => (d === SETTLED ? { ...dayAnswer(d), final: false, settle: { ...dayAnswer(d).settle, final: false } } : null) } },
  watcher: { path: `/awards/network/${SETTLED}`, o: { watcher: true } },
  // the update's day: blocks and votes part recorded
  part: { path: `/awards/network/${PART}` },
  // a day ended, its settle half done: half its keys paid so far
  closing: { path: `/awards/network/${SETTLED}`, o: CLOSING },
  older: { path: "/awards/network", o: { noRoutes: true } },
};
