// rc.6, screens of a PC that just authorized beside the
// account's three other computers and is still downloading the history
// (B82, B90-B93): the ring shows the newest day the network agreed and says
// what it is, the first signature says when and why that day, the Keys rows
// say who signs since when and where each computer runs, and the blocks
// step counts its blocks. Each test fails on rc.5's words.
//
//   node --test crates/node-ui/tools/joining6.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, cert, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const M = await import("../assets/shield.js");
const L = await import("../assets/lib.js");

// Wed 4 Nov 15:05 UTC: #2 lists the other three from Tue 3 Nov, #3 adds
// this computer's key from Thu 5 Nov.
const TODAY = 20761;
const NOW = TODAY * DAY + 15 * 3600 + 300;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const setup = { detected_mode: "home", reason: "", os: "windows", device: "PC", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null };
const OTHERS = [
  ["0x" + "c1".repeat(32), "0x" + "8f".repeat(44) + "0d4e7a91", { cycle_day: TODAY - 1, infrastructure: "Rack", continent: "Europe", country: "DE" }],
  ["0x" + "c2".repeat(32), "0x" + "8e".repeat(44) + "7b21c5e8", { cycle_day: TODAY - 1, infrastructure: "Rack", continent: "NorthAmerica", country: "US" }],
  ["0x" + "c3".repeat(32), "0x" + "8d".repeat(44) + "e19b6d02", null],
];
// Tue 3 Nov as the node checked it from its checkpoint: final, Strong, each
// account's weight from its roster.
function agreedTue() {
  const c = cert(TODAY - 1, { final: true, sw: 91, acc: 4, keys: 6, signed: 5, ours: false });
  return { ...c, signer_weights: [40, 30, 21], unsigned_weights: [9], own_weight: null, own_signed: 0, roster_accounts: 4 };
}

function joiner(o = {}) {
  store.clear();
  const st = status({ today: TODAY, now: NOW, history: o.history || "NONE", peers: 4, progress: o.progress ?? 198,
    note: o.note || "taking the agreed history from peers: 6125 of 43750 leaves", cycles: [rec(TODAY, "CLOSED", { waiting: "WAITING_HISTORY" })] });
  st.data.history_stage = o.stage || "DOWNLOADING";
  if (o.blocks) st.data.blocks = o.blocks;
  Object.assign(st.keys[0], { standing: "AUTHORIZED_LATER", counts_from_day: TODAY + 1, listed_since_day: TODAY + 1, authorized_by: ACCOUNT, auth_version: 3 });
  st.role = "WATCHER";
  const two = grant({ version: 2, from: TODAY - 1, state: "SUPERSEDED", keys: OTHERS.map(([id]) => [id, 3333]) });
  two.pubkeys = OTHERS.map(([, p]) => p);
  const three = grant({ version: 3, from: TODAY + 1, state: "SUBMITTED", keys: [...OTHERS.map(([id]) => [id, 2500]), [KEY_ID, 2500]], received: NOW - 600 });
  three.pubkeys = [...OTHERS.map(([, p]) => p), PUB];
  three.seen_by = 4;
  const nw = { cycle_day: TODAY, accounts: 0, keys: 0, w: 0, parties: 4, cap_inactive: true, recent: [], continents: [], next_keys: 7, next_accounts: null,
    first_day: 20758, latest_certified_day: TODAY - 1, latest_final_day: TODAY - 1, first_day_exact: false, history_held: false, unheld: [], roster_weights: [], own_weight: null, reported: [],
    newest_agreed: o.noChain ? null : agreedTue(), newest_agreed_checkpoint: o.noChain ? null : 20758, newest_agreed_header: o.noChain ? null : { cycle_day: TODAY - 1, total_tdh: 2120145300, identity_count: 10284 } };
  const S = state(st, { setup, network: nw, grants: [three, two], lastGrant: { effective_from_day: TODAY + 1, version: 3, at: NOW - 600, grant_hash: three.grant_hash } });
  S.keys.account_keys = o.accountKeys === null ? undefined : OTHERS.map(([id, pub, place]) => ({ key_id: id, pubkey: pub, standing: "AUTHORIZED", counts_from_day: TODAY - 1, listed_since_day: TODAY - 1, listed_since_settled: true,
    days_from: o.daysUnknown ? null : 20759, signed_days: o.daysUnknown ? [] : [TODAY - 1], place }));
  return S;
}
const O = { this: "this computer", This: "This computer", device: "PC" };

test("B91: the ring shows the newest day the network agreed, and says so, never a stale day or 'Nothing reported yet'", () => {
  const S = joiner();
  assert.equal(V.ringDay(S, TODAY), TODAY - 1, "Tue 3 Nov, checked from the checkpoint");
  const v = U.peak(S, actions());
  const fig = all(v.main, "#peakfig")[0];
  const t = textOf(fig);
  // point 1: the day and what it is; the PC catching up, plainly. The day
  // is the caption's (1 Dec: "Agreed" and its share of TDH, nothing
  // else in the centre)
  assert.match(t, /Agreed 91\.0% of TDH/);
  assert.match(t, /Yesterday is the network's newest agreed day\. This computer computes days itself once it has the history\./);
  assert.doesNotMatch(t, /Nothing reported yet/);
  // point 2: of what
  assert.doesNotMatch(textOf(all(fig, "svg")[0]), /100% signed$/);
  // point 3: each account an arc, said so (the node sent the roster's weights)
  assert.equal(all(all(fig, "svg")[0], ".m-lead").length, 3);
  assert.match(t, /Each arc is an identity, sized by its TDH\./);
  assert.doesNotMatch(t, /The arc is the TDH that signed/);
  // point 4: what crossing the mark means
  assert.match(t, /Past the 2\/3 mark, the day is agreed\./);
  assert.doesNotMatch(textOf(all(fig, "svg")[0]), /mark/);
  // point 5: nothing of this computer's on a day it had no part in
  assert.equal(all(all(fig, "svg")[0], ".m-from").length + all(all(fig, "svg")[0], ".m-you").length, 0);
  assert.doesNotMatch(t, /PC authorized|PC · authorized/);
  // point 7: the caption and its How? in one block
  const cap = all(fig, "figcaption.ringcap")[0];
  assert.ok(cap, "one caption block");
  assert.equal(all(cap, "details.how").length, 1, "its How? inside it");
});

test("B91, point 6: the screen's dates relate to today", () => {
  const S = joiner();
  const t = words(U.peak(S, actions()));
  assert.match(t, new RegExp(`Authorized Today, ${L.here(NOW - 600).replace(/[()]/g, "\\$&")}`));
  assert.match(t, /Yesterday is the network's newest agreed day\./);
  assert.match(t, /signs tomorrow, Thu 5 Nov, at about /);
});

test("B92: the first signature says when and why that day, in one line, never 'or later' as a guess", () => {
  const S = joiner();
  const want = `Your authorization came after the latest snapshot, so this computer signs tomorrow, Thu 5 Nov, at about ${L.here((TODAY + 1) * DAY + 900)}.`;
  assert.equal(V.firstSignLine(S, O), want);
  // In a lede the time alone, why that day its How? (B100: the lede's 20 words)
  const lede = `This computer signs tomorrow, Thu 5 Nov, at about ${L.here((TODAY + 1) * DAY + 900)}. Why that day An authorization counts from the first day whose snapshot, at 00:00 UTC, comes after the Ethereum block it names.`;
  assert.ok(words(U.peak(S, actions())).includes(lede), "the peak's lede");
  assert.ok(words(V.today(S, actions())).includes(lede), "Today's lede");
  for (const v of [U.peak(S, actions()), V.today(S, actions()), P.keys(S, actions(), "")]) assert.doesNotMatch(words(v), /or later/);
  // only once the time has passed without the history
  const late = joiner();
  late.status.now_unix = (TODAY + 1) * DAY + 3600;
  late.status.today = TODAY + 1;
  late.now = () => late.status.now_unix;
  assert.match(V.firstSignLine(late, O), /^This computer signs Thu 5 Nov once it has the history, before /);
});

test("B93: Today in the joining state shows the newest checked day within the ring", () => {
  const S = joiner();
  const v = V.today(S, actions());
  const fig = textOf(all(v.main, "figure")[0]);
  // the day by the caption's words, the centre "Agreed" (1 Dec)
  assert.match(fig, /Agreed 91\.0% of TDH/);
  assert.match(fig, /Yesterday is the network's newest agreed day\./);
  assert.doesNotMatch(fig, /Nothing reported yet/);
  // before anything is checked, never "Nothing reported yet" beside connected validators
  const none = joiner({ noChain: true });
  const f2 = textOf(all(V.today(none, actions()).main, "figure")[0]);
  assert.doesNotMatch(f2, /Nothing reported yet/);
  assert.match(f2, /Asking for the newest day 4 validators connected/);
});

test("B93: the Certificate page shows the day checked from the checkpoint", () => {
  const S = joiner();
  const v = V.certificate(S, actions(), TODAY - 1);
  const t = words(v);
  // 1 Dec: the verdict as Today says it, then the one count
  assert.match(t, /Tue 3 Nov is agreed\. (Of the \d+ identities your validator sees, 4|4 identities) signed it\./);
  assert.match(t, /Checked on this computer\. Every signature matches a key a wallet of/);
  assert.match(t, /Not computed here yet\. This computer computes days itself once it has the history\./);
  assert.doesNotMatch(t, /This validator holds no certificate for this day/);
});

test("B90: keys from an earlier authorization are Signers since its day, and say where they run", () => {
  const S = joiner();
  const t = words(P.keys(S, actions(), ""));
  // rc.5: "Watcher" and "No signing days yet. The first is Thu 5 Nov" for all three
  assert.doesNotMatch(t, /No signing days yet/);
  assert.doesNotMatch(t, /Watcher until Thu 5 Nov|Watcher Another computer/);
  assert.equal((t.match(/Signer/g) || []).length, 3, "the three other computers sign");
  // "tell us where they are as opposed to 'another computer'"
  assert.match(t, /Data center · Germany Signer/);
  assert.match(t, /Data center · United States Signer/);
  // the home computer's report hasn't reached this computer yet
  assert.match(t, /Another computer Signer Where it runs shows once this computer has its daily report\./);
  // a name the holder gave wins
  L.store("validator.keyname.0d4e7a91", "Frankfurt box");
  assert.match(words(P.keys(S, actions(), "")), /Frankfurt box Signer/);
  L.store("validator.keyname.0d4e7a91", null);
  // this computer: Getting ready, when and why that day
  assert.match(t, /This computer Getting ready 9f3a2c71 .*This computer signs tomorrow, Thu 5 Nov, at about .* Why that day An authorization counts from the first day/);
});

test("B90: while this computer doesn't know a key's days, it says so, never 'no signing days'", () => {
  const S = joiner({ daysUnknown: true });
  const t = words(P.keys(S, actions(), ""));
  assert.match(t, /Signing days show once this computer has the history\./);
  assert.doesNotMatch(t, /No signing days yet/);
  // an older node with no account keys: worked out from the grants, the same words
  const old = joiner({ accountKeys: null });
  const t2 = words(P.keys(old, actions(), ""));
  assert.equal(P.listedSince(old, OTHERS[0][0]), TODAY - 1, "from #2, the earliest of the unbroken run");
  assert.equal((t2.match(/Signer/g) || []).length, 3);
  assert.match(t2, /Signing days show once this computer has the history\./);
  assert.doesNotMatch(t2, /No signing days yet/);
});

test("B90: a key's known days show its signature, and the days before it counted stay quiet", () => {
  const S = joiner();
  const days = P.accountKeyDays(S, S.keys.account_keys[0], TODAY - 1);
  // today is not checked here while this computer catches up: not known, never a miss
  assert.deepEqual(days.map((d) => d.st), ["pre", "pre", "pre", "pre", "pre", "signed", "unknown"]);
});

test("B82: the blocks step counts its blocks and the time left, one bar, never a frozen 90%", () => {
  const S = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 871, note: "checking the blocks after the agreed history: 41200 of 96000", blocks: { read: 41200, total: 96000, eta_secs: 720 } });
  const R = V.readiness(S);
  const rb = R.steps.find((x) => x.id === "rebuild");
  // B101: the headers filled the first half of the scan; rc.9: the scan
  // fills 0-90% of the step, rebuilding the day the rest.
  assert.equal(rb.pct, 64);
  assert.equal(rb.detail, "This computer has checked 41,200 of 96,000 Ethereum blocks since the agreed day, about 12 minutes left.");
  const peak = U.peak(S, actions());
  const card = all(peak.main, ".peakready")[0];
  // rc.9: the peak leaves which blocks to Today's step (its first screen
  // within 120 words)
  assert.match(textOf(card), /^\d of 7 steps done This computer has checked 41,200 of 96,000 Ethereum blocks, about 12 minutes left\./);
  assert.equal(all(card, "svg.readybar").length, 0, "no bar for the whole");
  assert.equal(all(card, "svg.pbar").length, 1, "the step's own bar");
  const today = V.today(S, actions());
  assert.equal(all(today.main, ".readycard svg.readybar").length, 0);
  assert.match(words(today), /41,200 of 96,000 Ethereum blocks/);
});

test("the ring's words: what the share is of, the mark's line, the total in one piece said so", () => {
  const total = { day: TODAY - 1, mode: "total", lead: 100, second: 0, w: 100, level: "STRONG", final: true };
  const w = M.meterWords(total);
  // 1 Dec: "Agreed" and its share of TDH, nothing else in the centre
  assert.deepEqual([w.big, w.sub, w.sub2], ["Agreed", "100% of TDH", undefined]);
  assert.equal(M.meterCaption(total, "this PC"), "The filled part is the TDH that signed. Without that day's list of identities, this PC can't split it. Past the 2/3 mark, the day is agreed.");
  // day one: of the TDH taking part, never of all TDH
  assert.equal(M.meterWords({ ...total, dayOne: true }).sub, "100% of the TDH taking part");
});

test("B90: on one of the three computers, its own key signs since #2's day, never shown as waiting", () => {
  const S = joiner({ history: "NETWORK_AGREED" });
  S.network.history_held = true;
  // the node can't settle #2's day yet, so it calls the key later, though
  // the unbroken run of authorizations that list it began Tue 3 Nov
  Object.assign(S.status.keys[0], { standing: "AUTHORIZED_LATER", counts_from_day: TODAY + 1, listed_since_day: TODAY - 1 });
  S.status.role = "WATCHER";
  assert.equal(V.countsFrom(S), TODAY - 1);
  const r = V.roleOf(S);
  assert.equal(r.role, "Signer");
  assert.doesNotMatch(r.words, /Watcher until/);
});

test("B101: the block headers are counted before the blocks, half the bar, with no time left", () => {
  const S = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 862, note: "reading the block headers after the agreed history: 48000 of 96000", blocks: { read: 0, total: 96000, eta_secs: null, headers: 48000 } });
  const rb = V.readiness(S).steps.find((x) => x.id === "rebuild");
  assert.equal(rb.pct, 22);
  assert.equal(rb.detail, "This computer has read 48,000 of 96,000 Ethereum block headers since the agreed day.");
  assert.doesNotMatch(rb.detail, /left/, "no time left while the headers are read");
  const done = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 875, blocks: { read: 0, total: 96000, eta_secs: null } });
  assert.equal(V.readiness(done).steps.find((x) => x.id === "rebuild").pct, 45, "the headers read: half the scan, never back");
});

test("B92: a measured time left that runs past the first signature says so", () => {
  const S = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 871, blocks: { read: 1000, total: 96000, eta_secs: 12 * 3600 } });
  assert.match(V.firstSignLine(S, O), /^This computer signs Thu 5 Nov once it has the history, before /);
  const soon = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 871, blocks: { read: 41200, total: 96000, eta_secs: 720 } });
  assert.match(V.firstSignLine(soon, O), /so this computer signs tomorrow, Thu 5 Nov, at about /);
});

// rc.8: the joining screens over 120 words at 1440. The lede
// gives the first signature's day, so the Ready row doesn't say it again;
// the steps' names and states are the checklist's data; the ring keeps
// B91's words.
test("rc.8: joining says the first signature's day once; the steps' names and states are data", () => {
  const S = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 871, note: "checking the blocks after the agreed history: 41200 of 96000", blocks: { read: 41200, total: 96000, eta_secs: 720 } });
  const v = V.today(S, actions());
  const t = words(v);
  const day = V.firstSignLine(S, O, { noWhy: true });
  assert.ok(t.includes(day), day);
  assert.doesNotMatch(t, /It signs tomorrow, Thu 5 Nov, at about/, "the Ready row leaves the day to the lede");
  const rows = all(all(v.main, "ul.checks")[0], "li");
  assert.equal(rows.length, 7);
  assert.doesNotMatch(t, /compare with|external comparison|6529\.io/i);
  for (const li of rows) {
    assert.equal(all(li, "span.stitle")[0].getAttribute("data-words"), "data", textOf(li));
    assert.equal(all(li, "span.r")[0].getAttribute("data-words"), "data");
    for (const sub of all(li, "span.sub")) assert.equal(sub.getAttribute("data-words"), null, "its sentence is words");
  }
  // B91; 1 Dec: no TDH figure on the mark's line
  assert.match(t, /Each arc is an identity your validator sees, sized by its TDH\. The mark is 2\/3 of their TDH\./, "B91; 0.31.1: this computer's own view, said so");
});

// B145 (rc.8): every step at work shows it is alive.
// Testers watched "0 of 11,345" for ten minutes, saw "3 of 8 steps done"
// come back as a fresh start after a restart, and read "0%" on a day the
// network had agreed.
test("B145: a step at work says when it last moved, or how long it has run", () => {
  const S = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 871, note: "checking the blocks after the agreed history: 1204 of 11345", blocks: { read: 1204, total: 11345, eta_secs: null } });
  Object.assign(S.status.data, { stage_since_unix: NOW - 600, moved_unix: NOW - 2 });
  const rb = V.readiness(S).steps.find((x) => x.id === "rebuild");
  assert.equal(rb.detail, "This computer has checked 1,204 of 11,345 Ethereum blocks since the agreed day, last one 2 s ago.");
  assert.doesNotMatch(rb.detail, /left/, "no time left before a rate is measured");
  const card = textOf(V.readyCard(S, { lean: true }));
  assert.match(card, /last one 2 s ago/);
  // the headers: the same, and a stage that hasn't moved yet says how long it has run
  const hd = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 862, blocks: { read: 0, total: 11345, eta_secs: null, headers: 0 } });
  Object.assign(hd.status.data, { stage_since_unix: NOW - 180, moved_unix: NOW - 180 });
  assert.equal(V.readiness(hd).steps.find((x) => x.id === "rebuild").detail, "This computer has read 0 of 11,345 Ethereum block headers since the agreed day, started 3 min ago.");
  // the download: when its last page came
  const dl = joiner();
  Object.assign(dl.status.data, { stage_since_unix: NOW - 400, moved_unix: NOW - 3 });
  const step = V.readiness(dl).steps.find((x) => x.id === "download");
  assert.equal(step.fresh, "Last page 3 s ago.");
  assert.match(textOf(V.readyCard(dl, { lean: true })), /From other validators, through Tor\. Last page 3 s ago\./);
  // asking for the agreed day, with nothing to count
  const ask = joiner({ stage: "ASKING", progress: null, note: "asking 4 peers for the history of the newest STRONG cycle" });
  Object.assign(ask.status.data, { stage_since_unix: NOW - 40, moved_unix: NOW - 40 });
  assert.equal(V.readiness(ask).steps.find((x) => x.id === "found").fresh, "Started 40 s ago.");
  // an older node sends neither: the words as before
  const old = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 871, blocks: { read: 1204, total: 11345, eta_secs: 600 } });
  assert.equal(V.readiness(old).steps.find((x) => x.id === "rebuild").detail, "This computer has checked 1,204 of 11,345 Ethereum blocks since the agreed day, about 10 minutes left.");
});

test("B145: a restart during the join is said on Today and This computer, with the step at work there and on the peak", () => {
  const S = joiner({ history: "NETWORK_AGREED", stage: "BLOCKS", progress: 871, blocks: { read: 1204, total: 11345, eta_secs: null } });
  Object.assign(S.status.data, { stage_since_unix: NOW - 600, moved_unix: NOW - 1 });
  S.progress = { version: 1, steps: [], events: [], restarts: 0, previous: { ended: "stopped", unix_ms: (NOW - 300) * 1000, text: "by Windows" } };
  const notice = "Stopped at 15:00 UTC by Windows, then started again. It keeps what it finished.";
  assert.equal(textOf(V.restartNotice(S)), notice);
  assert.ok(textOf(V.readyCard(S)).includes(notice), "the full card");
  assert.ok(words(V.today(S, actions())).includes(notice), "Today, in its action slot");
  assert.match(words(U.peak(S, actions())), /last one 1 s ago/, "the peak: the step at work");
  const pc = words(P.thisMachine(S, actions()));
  assert.ok(pc.includes(notice), "This computer");
  assert.match(pc, /Now\s*Rebuild and match\s*1,204 of 11,345 blocks checked, last one 1 s ago\./);
  // a failure says its reason the same way
  S.progress = { ...S.progress, restarts: 1, under_service: true, previous: { ended: "failed", unix_ms: (NOW - 300) * 1000, step: "ethereum", text: "No Ethereum server answered through Tor." } };
  assert.match(textOf(V.restartNotice(S)), /^The validator service stopped at 15:00 UTC and Windows restarted it \(1st time\)\. No Ethereum server answered through Tor\. It keeps what it finished\.$/);
});

test("B145: while joining, a day with no signature read yet is Catching up, never 0%", () => {
  const w = M.meterWords({ day: TODAY, mode: "accounts", signed: [], other: [], unsigned: [5, 3], w: 8, level: null, final: false, catching: true });
  assert.deepEqual([w.mid, w.sub], [["Catching up"], "signatures come later"]);
  assert.equal(M.meterWords({ day: TODAY, mode: "accounts", signed: [], other: [], unsigned: [5, 3], w: 8, level: null, final: false }).big, "0%", "a node with its history");
  // after the join, ten minutes into the window with not one signature here
  assert.deepEqual(M.meterWords({ day: TODAY, mode: "accounts", signed: [], other: [], unsigned: [5, 3], w: 8, level: null, final: false, unfetched: true }).mid, ["Signatures", "not fetched yet"]);
});

test("joining shows what is being checked before the uncounted rebuild", () => {
  for (const [stage, words] of [["CHECKING", "Checking the download"], ["BLOCKS", "Checking the Ethereum blocks"]]) {
    const S = joiner({ stage, history: "NETWORK_AGREED", progress: 850 });
    const card = all(U.peak(S, actions()).main, ".peakready")[0];
    assert.ok(textOf(card).includes(words));
    assert.doesNotMatch(textOf(card), /90%|Started|Time left/);
  }
});

test("a quiet check shows the last count, then the local rebuild has its own clock", () => {
  const S = joiner({ stage: "BLOCKS", history: "NETWORK_AGREED", progress: 875, blocks: { read: 1, total: 96000, eta_secs: null } });
  const d = S.status.data;
  Object.assign(d, { stage_since_unix: NOW - 900, moved_unix: NOW - 600 });
  const peak = () => textOf(all(U.peak(S, actions()).main, ".peakready")[0]);
  const step = () => V.readiness(S).steps.find((x) => x.id === "rebuild");
  assert.match(peak(), /checked 1 of 96,000 Ethereum blocks, last one 10 min ago/);
  S.now = () => NOW + 120;
  assert.match(peak(), /last one 12 min ago/);
  d.blocks.read++;
  d.moved_unix = NOW + 118;
  assert.match(peak(), /checked 2 of 96,000 Ethereum blocks, last one 2 s ago/);
  Object.assign(d, { history_stage: "REBUILDING", blocks: null, history_progress_permille: 900, stage_since_unix: NOW + 120, moved_unix: NOW + 121 });
  S.now = () => NOW + 480;
  for (const line of [peak(), textOf(V.readyCard(S)), words(P.thisMachine(S, actions()))]) {
    assert.match(line, /This computer is rebuilding the day the network agreed on\. Progress can stay at 90% during this step\. Started 6 min ago\./);
    assert.doesNotMatch(line, /Last step|last one|minutes left/);
  }
  S.now = () => NOW + 720;
  assert.equal(step().right, "90%");
  assert.match(peak(), /Started 10 min ago/);
  Object.assign(d, { history_held: true, history_stage: null, history_progress_permille: 1000 });
  assert.equal(step().state, "done");
  assert.equal(step().fresh, null);
  assert.match(step().detail, /got the network's result/);
  assert.doesNotMatch(textOf(V.readyCard(S)), /marks this step|Started 10 min ago/);
});

test("an early rebuild with no count or clock gives no made-up timing", () => {
  const S = joiner({ stage: "REBUILDING", history: "NETWORK_AGREED", progress: 850 });
  const card = textOf(all(U.peak(S, actions()).main, ".peakready")[0]);
  assert.match(card, /Rebuilding the agreed day here, to get the network's result\./);
  assert.doesNotMatch(card, /90%|Started|Last step|minutes left/);
});

test("the rebuild clock ignores absent, invalid, future and just-started times", () => {
  const S = joiner({ stage: "REBUILDING", history: "NETWORK_AGREED", progress: 900 });
  const d = S.status.data;
  const step = () => V.readiness(S).steps.find((x) => x.id === "rebuild");
  for (const since of [undefined, null, "", String(NOW - 100), -1, 0, NaN, Infinity, NOW - 0.1, NOW, NOW + 1]) {
    d.stage_since_unix = since;
    assert.equal(step().fresh, null);
  }
  d.stage_since_unix = NOW - 2220;
  for (const now of [undefined, null, 0, NaN, Infinity, String(NOW), NOW - 2221]) {
    S.now = () => now;
    assert.equal(step().fresh, null);
  }
  S.now = () => NOW;
  assert.equal(step().fresh, "Started 37 min ago.");
  Object.assign(d, { history_stage: "BLOCKS", history_progress_permille: 875, blocks: { read: 0, total: 1000, eta_secs: null }, stage_since_unix: NOW - 2, moved_unix: NOW - 2 });
  assert.equal(step().fresh, null);
  assert.match(step().detail, /checked 0 of 1,000 Ethereum blocks since the agreed day, started 2 s ago\./);
  assert.doesNotMatch(step().detail, /37 min|90%/);
});
