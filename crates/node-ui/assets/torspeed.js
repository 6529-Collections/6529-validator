import { tr } from "./language.js";
// Tor speed: a "Test Tor speed" button in the Network page's Tor
// section. The node runs the test (POST
// /api/v1/control with tor_speed_start or tor_speed_cancel, and GET
// /api/v1/tor_speed, its TorSpeedView, which app.js reads); this file only
// draws what the node says and asks it through A.control. It makes no
// request of its own and names no address. "Copy results" puts a short
// text on this computer's clipboard for the holder to post where they
// like; the validator sends it nowhere (torspeed15.test.mjs checks both).
//
// From rc.15 a test measures three ways in turn (TorSpeedResult.ways,
// always NODE, SNOWFLAKE, OBFS4): as this validator runs Tor, through
// Snowflake and through one built-in obfs4 bridge, 10 messages a size
// each, so each time is the typical one and the slowest. From each way's
// one-hop times the node estimates one Tor circuit's rate on that way's own
// path (TorSpeedWay.circuit_rate): a row group of the table, and a line in
// each way's copied times.

import { h, fmt, here, localDate, dayDate, copyText, timeMs } from "./lib.js";
import { bar } from "./shield.js";

// Tenths of a second, half up, in whole numbers: 1250 ms is 1.3 s here and
// in the CLI (toFixed would give 1.2 s for some, as Rust's {:.1} does).
const tenths = (ms) => {
  const t = Math.floor((ms + 50) / 100);
  return `${Math.floor(t / 10)}.${t % 10} s`;
};
// A time in seconds, as short as it reads: 0.4 s, 2.3 s, 14 s. Tenths while
// they round to under 10 s, else whole seconds, half up, in whole numbers, as
// the CLI's short_secs (9950 ms is "10 s").
export const secs = (ms) =>
  ms == null ? "–" : Math.floor((ms + 50) / 100) < 100 ? tenths(ms) : `${Math.floor((ms + 500) / 1000)} s`;
// The CLI's form: one decimal always.
const s1 = tenths;

// Why the node didn't start a test, in one line (word for word).
export const REFUSED = {
  SIGN_FIRST: "Try again after your validator signs today.",
  NO_TOR: "This validator doesn't use Tor.",
  TOR_NOT_READY: "Tor isn't ready yet.",
  RUNNING: "A test is already running.",
};
const refusedWords = (why) => REFUSED[why] || tr("The validator didn't start the test.");

// Why a way didn't measure, or the test stopped (TorSpeedWay.why,
// TorSpeedView.failed_why): "Not measured: <words>." on the card,
// "not measured (<words>)" in the copied text, as `validator tor-speed`
// prints them (validator torspeed.rs why_words).
export const WHY = {
  SIGNING: "a vote was due",
  TOR_LOST: "Tor stopped carrying traffic",
  TIME_UP: "it ran out of time",
  NO_SERVICE: "a test service couldn't be reached within 2 minutes",
  LINK_LOST: "a test connection through Tor dropped",
  NO_BRIDGE: "no built-in bridge answered",
  NO_LINE: "this validator has no such bridge",
  NOT_CONNECTED: "it couldn't connect to Tor through that bridge",
  PROXY: "Snowflake can't go through your proxy",
  CANCELLED: "you stopped it",
};
const whyWords = (why) => WHY[why] || "something went wrong";
// The copied text says why a vote stopped the test in full.
const cliWhy = (why) => (why === "SIGNING" ? "a vote was due, so it stopped itself" : whyWords(why));

// Why a way didn't measure, where its bridge got through but no test
// service answered through it (NO_SERVICE with connected_ms): the bridge
// itself works, so it says so.
const notWords = (w, words) => (w.why === "NO_SERVICE" && w.connected_ms != null
  ? tr`it connected in ${secs(w.connected_ms)}, but a test service couldn't be reached through it within 2 minutes` : words(w.why));

// The ways, by name: a table row's, after "through" in a sentence, and the
// copied text's heading.
const WAY = {
  NODE: { row: "This validator's Tor", short: "this validator's Tor", head: "As this validator runs Tor" },
  SNOWFLAKE: { row: "Snowflake", short: "Snowflake", head: "Through Snowflake" },
  OBFS4: { row: "An obfs4 bridge", short: "an obfs4 bridge", head: "Through an obfs4 bridge" },
};
const wayOf = (code) => WAY[code] || WAY.NODE;
// A way the validator's Tor goes already (TorSpeedWay.why SAME_AS_NODE):
// the first way measured it.
const sameWords = (code) => tr`the same as this validator's Tor (it goes through ${code === "SNOWFLAKE" ? "Snowflake" : "an obfs4 bridge"})`;

const BRIDGE = { snowflake: "Snowflake", webtunnel: "WebTunnel" };

// How a way reached Tor, by kind, for the card and the copied text.
export function reachWords(w) {
  if (!w) return null;
  const way = w.reach === "BRIDGE"
    ? (w.bridge === "configured" ? "through your own bridges" : `through a bridge${w.bridge ? ` (${BRIDGE[w.bridge] || w.bridge})` : ""}`)
    : null;
  // a proxy combines with either: "through a bridge (Snowflake) and a
  // proxy", "through a proxy"
  return w.proxy ? (way ? tr`${way} and a proxy` : "through a proxy") : way || "directly";
}
// The validator's own way, said in its row and the copied heading.
const nodeWords = (w) => `${reachWords(w)}, ${w.vanguards === "FULL" ? "full" : "lite"} vanguards`;

const size = (b) => (b >= 1024 ? `${fmt(Math.round(b / 1024))} KB` : `${fmt(b)} bytes`);

// A measurement with no messages through is not measured: no 0.0 s.
const measured = (p) => !!p && p.samples > 0;
// typical · slowest (with 10 messages the 99th is the slowest)
// one unit for the pair, as "0.9 · 2.3 s", so a phone's narrow column
// keeps it on one line
const cell = (p) => (measured(p) ? `${secs(p.p50_ms).replace(/ s$/, "")} · ${secs(p.p99_ms)}` : "–");

// Bits per second in Mbit/s, as the CLI writes them (node_api::torspeed::
// mbit): from whole numbers, so both round alike, halves up; hundredths
// while those round to under 1 Mbit/s, else tenths.
export function mbit(bps) {
  const hundredths = Math.floor((bps + 5000) / 10000);
  if (hundredths < 100) return `0.${String(hundredths).padStart(2, "0")} Mbit/s`;
  const tenths = Math.floor((bps + 50000) / 100000);
  return `${Math.floor(tenths / 10)}.${tenths % 10} Mbit/s`;
}
// with `decimals` decimals (at most 6), halves up (node_api's mbit_at)
function mbitAt(bps, decimals) {
  const d = Math.min(decimals, 6);
  const unit = 10 ** (6 - d);
  const v = Math.floor((bps + Math.floor(unit / 2)) / unit);
  return `${Math.floor(v / 10 ** d)}.${String(v % 10 ** d).padStart(d, "0")} Mbit/s`;
}
// Two rates as mbit writes them, a decimal more for both until they read
// apart (node_api::torspeed::mbit_apart): a rate under the minimum never
// reads as the minimum.
export function mbitApart(a, b) {
  let [x, y] = [mbit(a), mbit(b)];
  let d = x.split(/[. ]/)[1].length;
  while (x === y && a !== b && d < 6) {
    d += 1;
    [x, y] = [mbitAt(a, d), mbitAt(b, d)];
  }
  return [x, y];
}

// One Tor circuit's rate on a way's own path, estimated
// (TorSpeedWay.circuit_rate): the figure; "too fast to measure here" when
// the large block's and the vote's typical times were too close to divide
// by, and "not measured" when a size had too few times, with no number. A
// way from a node before it was added has none. The minimum (min_bps) is
// unset for now; set, only the validator's own way is held to it, the path
// it votes on, its rate and the minimum written to read apart. What a rate
// is is said once (RATE_IS, as the CLI says it); the card also says whose
// path a bridge's figure is (RATE_PATH).
export const RATE_IS = "Each rate is for that way's own path through Tor, not this computer's line speed, and often well below it.";
export const RATE_PATH = "Through Snowflake or an obfs4 bridge, it is the path through that bridge, on a Tor connection the test opens for it, not this validator's own.";
const rated = (c) => !!c && c.state === "MEASURED" && c.bps != null;
const under = (w) => w.way === "NODE" && rated(w.circuit_rate) && w.circuit_rate.min_bps != null && w.circuit_rate.bps < w.circuit_rate.min_bps;
function rateCell(w) {
  const c = w.circuit_rate;
  if (!rated(c)) return c.state === "TOO_FAST" ? "Too fast to measure here" : "Not measured";
  if (!under(w)) return mbit(c.bps);
  const [rate, min] = mbitApart(c.bps, c.min_bps);
  return `${rate}, under the minimum of ${min}`;
}
// a way's lines in the copied text, after its times (validator torspeed.rs
// rate_lines)
export function rateLines(w) {
  const c = w && w.circuit_rate;
  if (!c) return [];
  if (!rated(c)) return [c.state === "TOO_FAST" ? "One Tor circuit's rate, estimated: too fast to measure here." : "One Tor circuit's rate: not measured."];
  if (!under(w)) return [`One Tor circuit's rate, estimated: ${mbit(c.bps)}.`];
  const [rate, min] = mbitApart(c.bps, c.min_bps);
  return [`One Tor circuit's rate, estimated: ${rate}.`, `The minimum is ${min}. Below it, this validator may vote late.`];
}
// a way that measured and gave a figure
const gaveRate = (w) => !!w.set && rated(w.circuit_rate);

// The times as one table: a vote and a small block, a row per way that
// measured, over one Tor hop and four; then a row per way that didn't,
// saying why.
function table(r) {
  const done = r.ways.filter((w) => w.set);
  const not = r.ways.filter((w) => !w.set);
  // the validator's own way under its name, once: in the first group
  // a measured bridge way, how soon its own client got through
  // (TorSpeedWay.connected_ms)
  const under = (w) => (w.way === "NODE" ? nodeWords(w) : w.set && w.connected_ms != null ? `connected in ${secs(w.connected_ms)}` : null);
  const label = (w, first) => h("th", { scope: "row" }, wayOf(w.way).row, first && under(w) ? h("span.tsway", under(w)) : null);
  const group = (name, k, first) => h("tbody",
    h("tr.tsgroup", h("th", { colspan: "3", scope: "rowgroup" }, name)),
    done.map((w) => h("tr", label(w, first), h("td.tst", cell(w.set.one_hop && w.set.one_hop[k])), h("td.tst", cell(w.set.four_hops && w.set.four_hops[k])))));
  return h("table.tspeed", { "aria-label": tr("Tor speed by way") },
    h("thead", h("tr", h("td"), h("th", { scope: "col" }, tr("One Tor hop")), h("th", { scope: "col" }, tr("Four hops")))),
    done.length ? [group(`A vote (${size(r.vote_bytes)})`, "vote", true), group(`A small block (${size(r.block_bytes)})`, "block", false)] : null,
    // each way's own path's rate, from its one-hop times
    done.some((w) => w.circuit_rate) ? h("tbody",
      h("tr.tsgroup", h("th", { colspan: "3", scope: "rowgroup" }, tr("One Tor circuit's rate, estimated"))),
      done.filter((w) => w.circuit_rate).map((w) => h("tr", label(w, false), h("td.tst", { colspan: "2" }, rateCell(w))))) : null,
    not.length ? h("tbody", not.map((w) => h("tr", label(w, !done.length), h("td.tsnot", { colspan: "2" },
      w.why === "SAME_AS_NODE" ? `${sameWords(w.way).charAt(0).toUpperCase()}${sameWords(w.way).slice(1)}.` : tr`Not measured: ${notWords(w, whyWords)}.`)))) : null);
}

// Each way's slow and lost messages through four hops, in one line: how
// many took over 5 s and the slowest that arrived; how many didn't arrive
// within 30 s, which the times leave out (Pct.lost). Copy results lists
// each one.
function slowLines(r) {
  return r.ways.map((w) => {
    const slow = w.slow || [];
    const four = w.set ? ["vote", "block", "large"].map((k) => w.set.four_hops && w.set.four_hops[k]).filter(Boolean) : [];
    const lost = four.reduce((a, p) => a + (p.lost || 0), 0);
    const all = four.reduce((a, p) => a + (p.samples || 0) + (p.lost || 0), 0);
    if (!slow.length && !lost) return null;
    const arrived = slow.filter((x) => x.arrived && x.ms <= 30000);
    const parts = [];
    if (slow.length) parts.push(`${fmt(slow.length)}${all ? ` of ${fmt(all)}` : ""} ${slow.length === 1 && !all ? "message" : "messages"} took over 5 s${arrived.length ? `, the slowest ${secs(Math.max(...arrived.map((x) => x.ms)))}` : ""}`);
    if (lost) parts.push(tr`${fmt(lost)} didn't arrive within 30 s, so the times leave ${lost === 1 ? "it" : "them"} out`);
    return h("p.cap.mt8", tr`Through ${wayOf(w.way).short}: ${parts.join("; ")}.`);
  });
}

// The text "Copy results" puts on the clipboard: short, to post in the
// wave; times and the kind of way into Tor only, no address and nothing
// about the holder. `validator tor-speed` prints the same lines
// (torspeed.rs result_text).
export function resultText(r, version) {
  const pw = (p) => (measured(p) ? `${s1(p.p50_ms)} / ${s1(p.p99_ms)}` : "not measured");
  // messages that didn't come through four hops within 30 s, left out of
  // the times (Pct.lost; samples counts the ones that did)
  const lost = (p) => (p && p.lost > 0 ? ` (${fmt(p.lost)} of ${fmt(p.lost + (p.samples || 0))} didn't arrive)` : "");
  const set = (s) => [
    ...[["Vote", "vote"], ["Small block", "block"], ["Large block", "large"]]
      .map(([name, k]) => `${name}: one hop ${pw(s.one_hop && s.one_hop[k])}; four hops ${pw(s.four_hops && s.four_hops[k])}${lost(s.four_hops && s.four_hops[k])}`),
    // how soon a new onion service could be reached, and how long a first
    // connection to one took
    ...(s.self_test_ms != null && s.first_connection_ms != null
      ? [`A new Tor address was reachable after ${s1(s.self_test_ms)}; a first connection took ${s1(s.first_connection_ms)}.`] : []),
  ];
  const way = (w) => {
    const head = w.way === "NODE" ? `${wayOf(w.way).head} (${nodeWords(w)})` : wayOf(w.way).head;
    if (w.set) return [`${head}${w.way !== "NODE" && w.connected_ms != null ? ` (connected in ${secs(w.connected_ms)})` : ""}:`, ...set(w.set), ...rateLines(w)];
    return [w.why === "SAME_AS_NODE" ? `${head}: ${sameWords(w.way)}.` : `${head}: not measured (${notWords(w, cliWhy)}).`];
  };
  const word = { block: "a small block", large: "a large block" };
  const slow = (w) => {
    const one = (x) => {
      const s = word[x.size] || "a vote";
      if (!x.arrived) return `${s} at hop ${x.hop} never arrived (at least ${s1(x.ms)})`;
      return x.ms > 30000 ? `${s} at hop ${x.hop} took ${s1(x.ms)} (didn't arrive within 30 s)` : `${s} at hop ${x.hop} took ${s1(x.ms)}`;
    };
    return w.slow && w.slow.length ? [`Slow messages through ${wayOf(w.way).short}: ${w.slow.map(one).join("; ")}.`] : [];
  };
  const u = r.finished_unix;
  const when = timeMs(u, "s") !== null ? `, ${dayDate(Math.floor(u / 86400))}, ${String(Math.floor((u % 86400) / 3600)).padStart(2, "0")}:${String(Math.floor((u % 3600) / 60)).padStart(2, "0")} UTC` : "";
  return [
    `Tor speed, 6529 Validator ${version || ""}`.trim() + when,
    "Times: typical / slowest, over 10 messages each.",
    ...r.ways.flatMap(way),
    // what a rate is, once, where a way gave one
    ...(r.ways.some(gaveRate) ? [RATE_IS] : []),
    ...r.ways.flatMap(slow),
  ].join("\n");
}

// The section: the button, the test at work, or its result. Only where the
// node answers GET /api/v1/tor_speed (S.torSpeed): a node without the test
// shows nothing. A page that can only look sees the test and its result,
// never a button it can't use (start and cancel are the node's ADMIN).
export function torSpeed(S, A, O, o = {}) {
  const v = S.torSpeed;
  if (!v || !S.session) return null;
  const admin = !!S.session.admin;
  if (!admin && v.state !== "RUNNING" && !v.result) return null;
  // a refusal is said until the test's state moves on
  const now = `${v.state}:${v.started_unix ?? ""}`;
  // Where the keyboard goes next, set before the node answers: Cancel once
  // a test starts, the button again once it stops. It holds for a few
  // seconds only, so it never pulls the focus from what the holder moved
  // on to.
  const aim = (id) => { S.torFocus = { id, until: Date.now() + 5000 }; };
  if (v.state !== "RUNNING" && typeof document !== "undefined" && document.activeElement && document.activeElement.id === "tspeed-cancel") aim("tspeed-start");
  if (S.torFocus) {
    const f = S.torFocus;
    if (Date.now() > f.until) S.torFocus = null;
    else window.setTimeout(() => { const el = document.getElementById(f.id); if (el) { S.torFocus = null; el.focus({ preventScroll: true }); } }, 0);
  }
  const start = async () => {
    aim("tspeed-cancel");
    S.torSpeedWhy = null;
    const r = await A.control({ command: "tor_speed_start" });
    // Sent again after a lost answer (lib.js sendChecked), "a test is
    // running" is this press's own test: no refusal.
    if (r && r.reply === "tor_speed_refused" && !(r.again && r.why === "RUNNING")) { S.torFocus = null; S.torSpeedWhy = { why: r.why || "UNKNOWN", at: now }; A.rerender(); }
  };
  const cancel = async () => { aim("tspeed-start"); await A.control({ command: "tor_speed_cancel" }); };
  const refused = S.torSpeedWhy && S.torSpeedWhy.at === now ? S.torSpeedWhy.why : null;
  const why = refused ? h("p.cap.mt8", { role: "status" }, refusedWords(refused)) : null;
  // Three short sentences, never one of 40 words (14 Nov).
  const intro = "It times a vote and a small block through Tor, to one validator and through four in a row. It tries three ways: this validator's own Tor, a Snowflake bridge and an obfs4 bridge. It takes about 8 to 9 minutes, 15 at most.";
  if (v.state === "RUNNING") {
    const pctDone = v.total > 0 ? (100 * v.done) / v.total : 0;
    const left = v.eta_secs != null ? (v.eta_secs >= 90 ? tr` About ${Math.round(v.eta_secs / 60)} minutes left.` : tr(" About a minute left.")) : "";
    return h("div.tspeedbox",
      h("h3.tspeedtitle", tr("Testing Tor speed")),
      h("p.cap.mt4", `${v.step ? tr`Now through ${wayOf(v.step).short}. ` : ""}${fmt(v.done)} of ${fmt(v.total)} messages measured.${left}`),
      bar(pctDone, "mt8"),
      admin ? h("p.mt8", h("button#tspeed-cancel.linkbtn", { type: "button", onclick: cancel }, tr("Cancel"))) : null);
  }
  // a result of this release's shape; one an earlier release kept has no
  // ways, and the node drops it on upgrade
  const r = v.result && Array.isArray(v.result.ways) ? v.result : null;
  const button = admin ? h("button#tspeed-start.btn.btn-sm.btn-ghost", { type: "button", onclick: start }, h("span", r ? tr("Test again") : tr("Test Tor speed"))) : null;
  const stopped = v.state === "CANCELLED" ? "Test cancelled." : v.state === "FAILED" ? `The test stopped: ${whyWords(v.failed_why)}.` : null;
  // A test stopped after a way measured keeps that way's times (a newer
  // result than the run's start; the rows say which ways it didn't
  // reach); stopped before, the times shown are the test before's.
  const fresh = r && v.started_unix != null && r.finished_unix != null && r.finished_unix >= v.started_unix;
  if (!r) return h("div.tspeedbox", h("h3.tspeedtitle", tr("Tor speed")), h("p.cap.mt4", stopped || intro), button ? h("div.mt8", button) : null, why);
  // Where the browser can't copy (a page reached over the home network
  // without https has no clipboard), it says so and shows the text to
  // select.
  const text = resultText(r, o.version);
  const failed = S.torCopyFailed === r.finished_unix;
  const copy = h("button.btn.btn-sm.btn-ghost", {
    type: "button",
    onclick: async (e) => {
      const b = e.currentTarget;
      if (await copyText(text)) { b.lastChild.textContent = tr("Copied"); return; }
      // kept in the page's state, so the next redraw keeps the text shown
      S.torCopyFailed = r.finished_unix;
      A.rerender();
    },
  }, h("span", failed ? tr("Not copied") : tr("Copy results")));
  const when = r.finished_unix != null ? `${localDate(r.finished_unix)}, ${here(r.finished_unix)}` : null;
  return h("div.tspeedbox",
    h("div.tspeedhead", h("h3.tspeedtitle", tr("Tor speed")), when ? h("span.cap", when) : null),
    stopped ? h("p.cap.mt4", fresh ? stopped : tr`${stopped} The times below are from the test before.`) : null,
    h("p.cap.mt8", tr("One Tor hop: a message from one validator to another. Four hops: passed on by four validators in a row, as a vote crosses the network. Each cell gives the typical time, then the slowest.")),
    table(r),
    // what the rates are, under them; whose path a bridge's is
    r.ways.some(gaveRate) ? h("p.cap.mt8", `${RATE_IS}${r.ways.some((w) => w.way !== "NODE" && gaveRate(w)) ? ` ${RATE_PATH}` : ""}`) : null,
    r.ways.some((w) => w.set && under(w)) ? h("p.cap.mt4", tr("Below the minimum, this validator may vote late.")) : null,
    slowLines(r),
    h("div.btns.mt12", copy, button),
    failed ? h("pre.tspeedtext", text) : null,
    why,
    h("p.cap.mt8", tr`Copy results also copies the times for a large block (${size(r.large_bytes || 16384)}), how soon a new Tor address was reachable, and each slow message.`));
}
