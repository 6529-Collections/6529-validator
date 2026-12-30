// rc.25, on the update note: the release's fork horizon
// says nothing until it is 48 hours or less away, or has passed, and the
// release list names a newer release. Then the node raises one AL2 alert,
// UPDATE_DEADLINE, word for word (node-api updates.rs
// horizon_line). The page works none of it out: it shows the node's
// alert, and no line of its own leads with the date. The release list's
// own deadline keeps its words.
//
//   node --test crates/node-ui/tools/horizon25.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const CRATES = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const rust = (...p) => readFileSync(join(CRATES, ...p), "utf8");
// The node's two lines from its own source, before the date and from it
// on, their continuation lines joined.
const UPDATES = rust("node-api", "src", "updates.rs");
const LINES = [...UPDATES.matchAll(/"(Update to \{newer\}: (?:[^"\\]|\\[\s\S])*)"/g)].map((m) => m[1].replace(/\\\r?\n\s*/g, ""));
const said = (past, newer, day) => LINES[past ? 1 : 0].replace("{newer}", newer).replace("{day}", day);

const H = V.FORK_HORIZON;
const HOUR = 3600;
const D1 = V.MAINNET_FIRST_DAY;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: 5, signed: 5 }) });
const update = (newer, o = {}) => ({
  state: newer ? "AVAILABLE" : "CURRENT", check: true, current: "0.1.0-rc.24", listed: true, latest: newer ? "0.1.1" : "0.1.0-rc.24", newer, severity: newer ? "normal" : null,
  download_url: "https://6529.io/validator", files: [], deadline_unix: null, deadline_reason: null, unsafe_reason: null, ...o,
});
// A signed, final day at `now` on mainnet, the node's horizon H.
function at(now, { newer = true, alerts = [], u = {} } = {}) {
  store.clear();
  const day = Math.floor(now / DAY);
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now, cycles: [signedIn(day)], alerts });
  st.update_by_unix = H;
  st.update = update(newer, u);
  return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
}
// The node's alert with these words.
const alertOf = (message, raised) => ({ id: "UPDATE_DEADLINE", code: "UPDATE_DEADLINE", level: "AL2", cycle_day: null, message, raised_unix: raised, acknowledged: false, needs_you: true });
// Every page that once gave the horizon a line of its own.
const pages = (S) => ({
  today: words(V.today(S, actions())),
  history: words(P.history(S, actions())),
  update: words(P.update(S, actions())),
  settings: words(P.settings(S, actions(), "")),
  card: V.machineLines(S).map((l) => l[2] || "").join(" | "),
});
const NO_DATE = /15 Jan|signs until|Signs until|stops reading|stopped reading|can't read|reminds you/;

test("the page's horizon is the node's: Fri 15 Jan 2027, and its two fixed lines", () => {
  assert.equal(V.FORK_HORIZON, 20_833 * 86_400);
  assert.equal(V.FORK_DAY, 20_833);
  assert.match(rust("eth", "src", "scan.rs"), /pub const MAINNET_HORIZON: u64 = lightclient::config::MAINNET_NEXT_FORK_EARLIEST_TIME;/);
  assert.equal(said(false, "0.1.1", "Fri 15 Jan 2027"), "Update to 0.1.1: this validator stops reading Ethereum on Fri 15 Jan 2027. From then it makes no daily signatures and stops following the chain.");
  assert.equal(said(true, "0.1.1", "Fri 15 Jan 2027"), "Update to 0.1.1: this validator stopped reading Ethereum on Fri 15 Jan 2027. It makes no daily signatures and has stopped following the chain.");
  assert.match(rust("node-api", "src", "updates.rs"), /pub const HORIZON_WARN_SECS: u64 = 48 \* 3_600;/);
  // node-ui's fake node raises the node's own alerts, so it says the same
  assert.match(rust("node-ui", "src", "fake.rs"), /node_api::updates::desired\(v, horizon, self\.s\(\)\.now\(\)\)/);
  // Never the words rc.25 replaced (a node that can't
  // compute the horizon day stops following the chain).
  const E = readFileSync(join(CRATES, "node-ui", "assets", "explain.js"), "utf8");
  for (const t of [UPDATES, E]) assert.doesNotMatch(t, /[Cc]hain votes go on/);
});

// The two TDH programs and program A's light client stop at one time:
// program B (ethverify-b) is no dependency of eth, so its source is read.
test("program A's scan, its light client and program B share one horizon", () => {
  assert.match(rust("eth", "src", "scan.rs"), /pub const MAINNET_HORIZON: u64 = lightclient::config::MAINNET_NEXT_FORK_EARLIEST_TIME;/);
  const b = /pub const MAINNET_HORIZON: u64 = ([\d_]+);/.exec(rust("ethverify-b", "src", "fork.rs"));
  const lc = /pub const MAINNET_NEXT_FORK_EARLIEST_TIME: u64 = ([\d_]+);/.exec(rust("lightclient", "src", "config.rs"));
  assert.ok(b && lc, "both constants are where they were");
  const n = (s) => Number(s.replace(/_/g, ""));
  assert.equal(n(b[1]), 20_833 * 86_400);
  assert.equal(n(lc[1]), 20_833 * 86_400);
  assert.equal(n(b[1]), V.FORK_HORIZON);
});

// Past the horizon in force, the node, validator status and the page say
// in one plain line what stopped, and the one step that fixes it: the same
// words, read from the node's own source (node-api chain_off.rs).
test("past the horizon, the node, the status and the page say one line and one step", () => {
  const off = rust("node-api", "src", "chain_off.rs");
  const word = (name) => {
    const m = new RegExp(`pub const ${name}: &str = "([^"]*)";`).exec(off);
    assert.ok(m, `${name} is in chain_off.rs`);
    return m[1];
  };
  assert.equal(V.PAST_HORIZON, word("PAST_HORIZON_DAY"));
  assert.equal(V.NO_DAILY, word("NO_DAILY"));
  const step = word("NEXT_RELEASE");
  assert.equal(V.horizonStep(at(H + HOUR, { newer: false })), step);
  assert.equal(V.horizonStep(at(H + HOUR)), "Update to 0.1.1.");
  const status = rust("validator", "src", "status.rs");
  assert.match(status, /const PAST_HORIZON: &str = node_api::chain_off::PAST_HORIZON_DAY;/);
  assert.match(status, /unwrap_or_else\(\|\| node_api::chain_off::NEXT_RELEASE\.into\(\)\)/);
  for (const w of [V.PAST_HORIZON, V.NO_DAILY, step]) assert.ok(w.split(". ").length === 1 && w.length < 80, w);
});

// Review, rc.25: the Update page never says "when it suits you" while the
// horizon's line stands, nor does History's note of the newer release.
test("the Update page and History's note give the horizon's line, never 'when it suits you'", () => {
  const now = H - 28 * HOUR;
  const line = said(false, "0.1.1", "Fri 15 Jan 2027");
  const S = at(now, { alerts: [alertOf(line, H - 48 * HOUR)] });
  const t = words(P.update(S, actions()));
  assert.ok(t.includes(`It keeps your key, your authorization and your history. ${line}`), t.slice(0, 400));
  assert.doesNotMatch(t, /when it suits you/);
  const avail = { id: "UPDATE_AVAILABLE", code: "UPDATE_AVAILABLE", level: "AL4", cycle_day: null, message: "Validator 0.1.1 is available. Install it from 6529.io/validator when it suits you.", raised_unix: now - 600, acknowledged: false, needs_you: false };
  assert.equal(P.alertText(avail, S), "**0.1.1 is available.** Install it from the Update page. Until then 0.1.0-rc.24 keeps signing.");
  // Without it, as before.
  const plain = at(now);
  assert.match(words(P.update(plain, actions())), /It keeps your key, your authorization and your history\. Install it when it suits you\./);
  assert.match(P.alertText(avail, plain), /Install it when it suits you\./);
});

// The horizon's alert is told from the list's deadline by its own date
// after "reading Ethereum on", never by how its words start.
test("a list deadline on the horizon's own day is never taken for the horizon's line", () => {
  const now = H - 28 * HOUR;
  const list = { deadline_unix: H, deadline_reason: null };
  const words0 = "0.1.0-rc.24 stops being supported on Fri 15 Jan 2027. 6529 publishes the next release before then. Install it once it's on 6529.io/validator.";
  const S = at(now, { newer: false, u: list, alerts: [{ ...alertOf(words0, now - 600), level: "AL4", needs_you: false }] });
  assert.equal(V.horizonAlert(S), null);
  assert.equal(V.isHorizonAlert(S.status.alerts[0], S), false);
  // Even worded "Update to …", a list's alert is no horizon line.
  const odd = { ...alertOf("Update to 0.1.1 before Fri 15 Jan 2027.", now - 600) };
  assert.equal(V.isHorizonAlert(odd, at(now)), false);
  // The node's line is, and only on mainnet, where the page knows the date.
  const line = said(false, "0.1.1", "Fri 15 Jan 2027");
  assert.equal(V.isHorizonAlert(alertOf(line, now), at(now)), true);
  assert.equal(V.isHorizonAlert(alertOf(line, now), null), false);
});

test("inside 48 hours with a newer release: the node's line on Today and History, the date nowhere else", () => {
  // Thu 14 Jan, 20:00 UTC: 28 hours before.
  const now = H - 28 * HOUR;
  const line = said(false, "0.1.1", "Fri 15 Jan 2027");
  const S = at(now, { alerts: [alertOf(line, H - 48 * HOUR)] });
  assert.equal(V.deadlineNeeds(S), true);
  assert.equal(P.deadlineNeeds(S), true);
  // Today: the action slot gives the alert's words and Update, and needs you
  const v = V.today(S, actions());
  assert.ok(textOf(all(v.main, ".updateact")[0]).startsWith(`${line} Update`), textOf(all(v.main, ".updateact")[0]));
  assert.equal(v.top.status, "need");
  assert.equal(v.banner, null, "no strip of its own");
  // History: one row in the node's words, the step bold, Update, dated by
  // when it was raised
  const hv = P.history(S, actions());
  const ht = words(hv);
  assert.equal(ht.split(line).length - 1, 1, ht.slice(0, 500));
  assert.ok(all(hv.main, "b").some((b) => textOf(b) === "Update to 0.1.1:"));
  assert.ok(all(hv.main, "a.btn").some((a) => textOf(a) === "Update" && a.getAttribute("href") === "/update"));
  assert.match(ht, /1 needs you\./);
  assert.doesNotMatch(ht, /(Before|Since) [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}/);
  // No page line leads with the date: it shows only inside the alert's words.
  for (const [k, t] of Object.entries(pages(S))) assert.doesNotMatch(t.split(line).join(""), NO_DATE, k);
  // Seen: it needs the holder no more.
  const seen = at(now, { alerts: [{ ...alertOf(line, H - 48 * HOUR), acknowledged: true }] });
  assert.equal(V.deadlineNeeds(seen), false);
});

test("at 49 hours: nothing about the horizon on any page", () => {
  // Tue 12 Jan, 23:00 UTC: the node raises nothing yet.
  const S = at(H - 49 * HOUR);
  assert.equal(V.deadlineNeeds(S), false);
  for (const [k, t] of Object.entries(pages(S))) assert.doesNotMatch(t, NO_DATE, k);
  assert.doesNotMatch(pages(S).today, /Install 0\.1\.1 before/);
});

test("no newer release: nothing about the horizon, before the date or after it", () => {
  for (const now of [H - 28 * HOUR, H + 2 * DAY + 20 * HOUR]) {
    const S = at(now, { newer: false });
    assert.equal(V.deadlineNeeds(S), false);
    const w = pages(S);
    for (const [k, t] of Object.entries(w)) assert.doesNotMatch(t, new RegExp(`${NO_DATE.source}|signs nothing`), `${k} ${now}`);
    assert.match(w.today, /Nothing to do\./);
    assert.equal(V.today(S, actions()).banner, null);
  }
});

test("past the date with a newer release: the node's line in the past tense", () => {
  // Sun 17 Jan, 20:00 UTC.
  const now = H + 2 * DAY + 20 * HOUR;
  const line = said(true, "0.1.1", "Fri 15 Jan 2027");
  const S = at(now, { alerts: [alertOf(line, H + 60)] });
  assert.equal(V.signsNoMore(S), true);
  const v = V.today(S, actions());
  assert.ok(textOf(all(v.main, ".updateact")[0]).startsWith(`${line} Update`), textOf(all(v.main, ".updateact")[0]));
  assert.equal(v.top.status, "need");
  assert.equal(v.banner, null);
  const ht = words(P.history(S, actions()));
  assert.equal(ht.split(line).length - 1, 1);
  assert.doesNotMatch(ht, /(Before|Since) Fri 15 Jan/);
  // The node raised the past-tense line at the date, so History's row is
  // dated then, like any alert; no other line says it.
  assert.match(ht, new RegExp(`Fri 15 Jan ${line.slice(0, 16)}`));
  for (const [k, t] of Object.entries(pages(S))) {
    const rest = t.split(line).join("");
    assert.doesNotMatch(k === "history" ? rest.replace("Fri 15 Jan", "") : rest, NO_DATE, k);
  }
});

test("the release list's deadline keeps its strip and words", () => {
  // The list's deadline Sun 10 Jan 2027; Sat 9 Jan, 20:00 UTC.
  const due = H - 5 * DAY;
  const S = at(due - 4 * HOUR, { u: { deadline_unix: due, deadline_reason: "0.1.0-rc.24 signs late on the new boundary" } });
  assert.equal(V.deadline(S).show, true);
  assert.equal(V.deadlineNeeds(S), true);
  const v = V.today(S, actions());
  assert.match(textOf(v.banner), /Install 0\.1\.1 before Sun 10 Jan\. 0\.1\.0-rc\.24 signs late on the new boundary\./);
  assert.match(textOf(all(v.main, ".updateact")[0]), /^Install 0\.1\.1 before Sun 10 Jan\. Update/);
  assert.match(words(P.update(S, actions())), /The release list asks you to install a newer release before Sun 10 Jan\. 0\.1\.0-rc\.24 signs late on the new boundary\./);
  // History: the node's alert for it, dated before its day
  const msg = "Install 0.1.1 from 6529.io/validator before Sun 10 Jan 2027. 0.1.0-rc.24 signs late on the new boundary.";
  const Sa = at(due - 4 * HOUR, { alerts: [alertOf(msg, due - DAY)], u: { deadline_unix: due, deadline_reason: "0.1.0-rc.24 signs late on the new boundary" } });
  assert.match(words(P.history(Sa, actions())), /Before Sun 10 Jan Install a newer release before Sun 10 Jan\. 0\.1\.0-rc\.24 signs late on the new boundary\./);
});

// Review, rc.25 (8.4 / 8.0): past this release's horizon every line says
// one thing, update. No "keeps signing", no wait blamed on Ethereum.
const waitingOn = (day, now, o = {}) => {
  store.clear();
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day - 1, now, cycles: [rec(day, "CLOSED", { waiting: "WAITING_FINALITY" }), signedIn(day - 1)], alerts: o.alerts || [] });
  st.update_by_unix = H;
  st.update = update(o.newer ?? true, o.u);
  return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
};

test("a day waiting past the horizon: Today says this release reads Ethereum no more, and the step is to update", () => {
  const day = V.FORK_DAY;
  const now = H + 5 * HOUR;
  const line = said(true, "0.1.1", "Fri 15 Jan 2027");
  const S = waitingOn(day, now, { alerts: [alertOf(line, H + 60)] });
  const v = V.today(S, actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "This release no longer reads Ethereum.");
  assert.match(t, /This computer can't work this day out, so it makes no daily signature for it\./);
  assert.ok(textOf(all(v.main, ".updateact")[0]).startsWith(`${line} Update`), textOf(all(v.main, ".updateact")[0]));
  assert.doesNotMatch(t, /Waiting for Ethereum|isn't the cause|confirms the day's last block|confirmed the day's last block|keeps signing|Nothing to do/, t);
  assert.equal(v.top.status, "need");
  // Nothing newer listed: the next release, never "Nothing to do".
  const none = V.today(waitingOn(day, now, { newer: false }), actions());
  const tn = words(none);
  assert.match(tn, /This release no longer reads Ethereum\. .*Install the next release once it's out\./);
  assert.doesNotMatch(tn, /Waiting for Ethereum|Nothing to do|keeps signing/, tn);
  // The day before the horizon really waits for Ethereum: as before.
  const before = V.today(waitingOn(day - 1, (day - 1) * DAY + 5 * HOUR), actions());
  assert.equal(textOf(all(before.main, "h1")[0]), "Waiting for Ethereum.");
});

test("past the horizon an urgent update says Update now and no daily signatures, and the day's rows say to update", () => {
  const now = H + 5 * HOUR;
  const urgent = { state: "URGENT", severity: "urgent", reason: "Fixes a crash when Tor restarts." };
  const S = waitingOn(V.FORK_DAY, now, { u: urgent });
  // One phrase, Update now (rc.25), and no daily signatures:
  // it still votes until the block that applies that day.
  assert.equal(V.updateStep(S), "Update now. Until then this release makes no daily signatures.");
  assert.equal(V.updateStep(S, true), "Update now. Until then this release makes no daily signatures.");
  // A list deadline gone by is no date to install before.
  const dated = waitingOn(V.FORK_DAY, now, { u: { ...urgent, deadline_unix: H - 5 * DAY } });
  assert.equal(V.updateStep(dated), "Update now. Until then this release makes no daily signatures.");
  // The Update page's lede: the same phrase.
  const up = words(P.update(S, actions()));
  assert.match(up, /Update now\. Until then this release makes no daily signatures\./);
  assert.doesNotMatch(up, /as soon as you can|signs nothing|keeps signing|Install it now/, up);
  const msg = "0.1.1 is an urgent update (fixes a crash when Tor restarts). Update now. Until then 0.1.0-rc.24 makes no daily signatures.";
  const row = P.alertText({ ...alertOf(msg, now - 600), code: "UPDATE_URGENT", level: "AL1" }, S);
  assert.match(row, /makes no daily signatures/);
  assert.doesNotMatch(row, /keeps signing|signs nothing/);
  // Before the horizon, as before.
  const early = waitingOn(V.FORK_DAY - 3, (V.FORK_DAY - 3) * DAY + 5 * HOUR, { u: urgent });
  assert.match(V.updateStep(early), /keeps signing\.$/);
  // The day's WAITING_FINALITY row: update, never "every validator waits".
  const wf = { id: `WAITING_FINALITY-${V.FORK_DAY}`, code: "WAITING_FINALITY", level: "AL4", cycle_day: V.FORK_DAY, message: "", raised_unix: now - 600, acknowledged: false, needs_you: false };
  assert.equal(P.alertText(wf, S), "**This release no longer reads Ethereum, so it can't work that day out.** Update to 0.1.1.");
  assert.match(P.alertText({ ...wf, cycle_day: V.FORK_DAY - 1 }, S), /Every validator waits for it/);
  // A missed day's reason past the horizon.
  const r = rec(V.FORK_DAY, "NOT_SIGNED", { not_signed: "WAITING_FINALITY" });
  assert.equal(V.missWhy(V.machine(S), "WAITING_FINALITY", r, S), "this release no longer reads Ethereum");
  assert.equal(V.missWhy(V.machine(S), "WAITING_FINALITY", { ...r, day: V.FORK_DAY - 1 }, S), "Ethereum didn't finish the day in time");
});

test("a build without the release check, past the horizon: no daily signatures until the next release", () => {
  const S = waitingOn(V.FORK_DAY, H + 5 * HOUR);
  delete S.status.update;
  const t = words(P.update(S, actions()));
  assert.match(t, /0\.1\.0 no longer reads Ethereum, so it makes no daily signatures until you install the next release\./);
  assert.doesNotMatch(t, /keeps signing|signs nothing/);
});

// Final review, rc.25: past the horizon this release makes no
// daily signatures, but it still follows the chain and votes until the
// block that applies the horizon's day. So never "signs nothing", and no
// "Daily TDH signing goes on"; urgent is one phrase, Update now.
const C = await import("../assets/chainpage.js");
const W = await import("../assets/awards.js");

test("after a restart past the horizon the day waits on WAITING_SOURCE: no Ethereum server to blame, the step is to update", () => {
  const day = V.FORK_DAY;
  const now = H + 5 * HOUR;
  store.clear();
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day - 1, now, cycles: [rec(day, "CLOSED", { waiting: "WAITING_SOURCE" }), signedIn(day - 1)] });
  st.update_by_unix = H;
  st.update = update(true);
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.today(S, actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "This release no longer reads Ethereum.");
  assert.match(t, /Update to 0\.1\.1\./);
  assert.doesNotMatch(t, /Ethereum servers|aren't answering|keeps trying|Settings › Ethereum|Nothing to do/, t);
  // The node's alert row and a missed day's reason say the same.
  const ws = { id: `WAITING_SOURCE-${day}`, code: "WAITING_SOURCE", level: "AL4", cycle_day: day, message: "", raised_unix: now - 600, acknowledged: false, needs_you: false };
  assert.equal(P.alertText(ws, S), "**This release no longer reads Ethereum, so it can't work that day out.** Update to 0.1.1.");
  const r = rec(day, "NOT_SIGNED", { not_signed: "WAITING_SOURCE" });
  assert.equal(V.missWhy(V.machine(S), "WAITING_SOURCE", r, S), "this release no longer reads Ethereum");
  // A day before the horizon: the server words, as before.
  assert.equal(V.missWhy(V.machine(S), "WAITING_SOURCE", { ...r, day: day - 1 }, S), "no Ethereum server answered");
  assert.doesNotMatch(P.alertText({ ...ws, cycle_day: day - 1 }, S), /no longer reads Ethereum/);
});

test("past the horizon with nothing newer listed: the Update page says this release reads Ethereum no more, and to install the next one once it's out", () => {
  const S = at(H + 5 * HOUR, { newer: false });
  const t = words(P.update(S, actions()));
  assert.match(t, /You're on the newest release\. This release no longer reads Ethereum\. Install the next release once it's out\./);
  // Before the horizon, as before.
  assert.doesNotMatch(words(P.update(at(H - 3 * DAY, { newer: false }), actions())), /no longer reads Ethereum/);
});

test("past the horizon no page says daily TDH signing goes on, and the chain's stalled state doesn't promise votes", () => {
  const chain = (o) => ({ state: "live", reason: null, head: null, finalized: null, catch_up: null, final_after_ms: 120000, currency: { symbol: "$6529", decimals: 18 }, ...o });
  const on = (c, now) => ({ chain: c, awards: null, chainMe: null, chainAuth: null, status: { update_by_unix: H, network: { kind: "mainnet" }, update: update(true), keys: [] }, now: () => now });
  const chainText = (S) => textOf(C.chainPage(S, { rerender() {} }).main);
  for (const c of [chain({ state: "stopped" }), chain({ state: "off", reason: "config" }), chain({ state: "off", reason: "error" })]) {
    const past = chainText(on(c, H + 5 * HOUR));
    assert.match(past, /This release no longer reads Ethereum, so it makes no daily signatures\./, c.state);
    assert.doesNotMatch(past, /Daily TDH signing goes on|signs nothing/, past);
    assert.match(chainText(on(c, H - 3 * DAY)), /Daily TDH signing goes on\./, c.state);
    const awards = textOf(W.awardsPage(on(c, H + 5 * HOUR), null).main);
    assert.match(awards, /This release no longer reads Ethereum, so it makes no daily signatures\./, c.state);
    assert.doesNotMatch(awards, /Daily TDH signing goes on/, awards);
  }
  // Stalled: "keeps voting" only before the horizon; past it, the step.
  const t0 = 1_000_000_000;
  const stalled = chain({ state: "stalled", head: { height: 10, slot: 10, time: t0 + 600000, hash: "0x" + "11".repeat(32) }, finalized: { height: 5, slot: 5, time: t0, hash: "0x" + "22".repeat(32) } });
  const s = chainText(on(stalled, H + 5 * HOUR));
  assert.match(s, /This release no longer reads Ethereum\. Update to 0\.1\.1\./);
  assert.doesNotMatch(s, /keeps voting|Nothing to do/, s);
  assert.match(chainText(on(stalled, H - 3 * DAY)), /Your validator keeps voting\./);
  // Help's CHAIN_OFF row: the same helper.
  const E = readFileSync(join(CRATES, "node-ui", "assets", "explain.js"), "utf8");
  assert.match(E, /install it from Update once it's out\."\} \$\{dailyGoesOn\(S\)\}`\],/);
  assert.equal(V.dailyGoesOn(at(H + 5 * HOUR)), "This release no longer reads Ethereum, so it makes no daily signatures.");
  assert.equal(V.dailyGoesOn(at(H - 3 * DAY)), "Daily TDH signing goes on.");
});

// No page line past the horizon says "signs nothing" (it still votes on
// the chain), nor the urgent "Install it now", ruled out.
test("no past-horizon branch of the page says signs nothing or Install it now", () => {
  const dir = join(CRATES, "node-ui", "assets");
  for (const f of ["views.js", "pages.js", "chainpage.js", "awards.js", "explain.js"]) {
    const src = readFileSync(join(dir, f), "utf8");
    for (const line of src.split("\n").filter((l) => /signsNoMore\(|pastHorizon\(|URGENT_PAST|NO_DAILY|PAST_HORIZON/.test(l))) {
      assert.doesNotMatch(line, /signs nothing|Install it now|as soon as you can\. Until then this release/, `${f}: ${line.trim()}`);
    }
    assert.doesNotMatch(src, /Install it now from the Update page/, f);
  }
});
