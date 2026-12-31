// Every screen and state of the built-in UI (UI-SPEC §5, SCORECARD), in
// headless Chrome against the fake node (examples/fake_node.rs), at 1440 x
// 900 and 390 x 844 (2x), with SCORECARD's automated checks per render:
//   S1 no CSP violation and no console error    S2 no request off the page's origin
//   S3 no horizontal scroll                       S4 no text under 12 px, HTML or SVG as rendered
//   S5 no style attribute in the DOM              S6 the wallet step's primary button on the first screen
//   S7 every no-break run (span.nw) in its parent's size, colour and flow (round 6)
//   S8 on a Help page, every word of a drawing inside the drawing, and inside
//      the card it starts in, clear of its right and bottom edges (Help round 4)
//   S9 on a Help page, no two words of a drawing printed over each other
//      (Help round 6: axis labels and marks' names ran together), and no
//      line or connector of a drawing drawn through a word (Help round 7:
//      arrows struck through "the same" and "differs")
//   S3 is measured against the width asked for: a phone's layout viewport
//      grows to fit what overflows, so window.innerWidth hid a 481 px page
//      at 390 (Help round 7). On a Help page it is measured again with every
//      closed part (The detail, the drawing in words) open.
//   Full-page pictures leave out the bars fixed to the screen, which a
//      long capture would print over the page halfway down (Help round 7).
//   S10 on every page, no line of text past the side of its card (language
//      round 3: History's day-one label ran out of the calendar card at
//      1440 and 390, and no check caught it)
//   S11 a switch's knob only on a switch (language round 3: the Network
//      legend's swatches used the switch class and drew white knobs)
//   S12 no text squeezed into a narrow column: three or more words on
//      three or more lines inside 40 px (language round 5: Leave's folder
//      steps printed one word a line in a 22 px column, and S1-S11 passed)
//   S13 on a view with `focus`, the keyboard focus kept across the page's
//      redraws (UI-01): no redraw while nothing changes, and after a changed
//      answer the same control (a switch by its name, a field by its id,
//      with its selection) has the focus again
//   W   with --words, every budget of docs/ui-words.md (budgetProblems
//      below): the answer, the first screen at 1440 and 390, the closed
//      page, the headline, the lede and each How?, with the exceptions that
//      page names (Settings' rows, Help, views with their folds opened)
//
//   cargo build -p node-ui --example fake_node
//   node crates/node-ui/tools/shots.mjs [--bin PATH] [--out DIR] [--only prefix,name$] [--widths 1440,390] [--tz Europe/Paris] [--theme light] [--text DIR] [--words FILE] [--cards name=selector,...]
//
// Writes <out>/<view>.<width>.png (the whole page) and .first.png (the
// first screen), and <out>/report.json. Exits 1 when any check fails.
// With --text, also <text>/<view>.txt: the page's visible words at the
// first width, for a reader who checks the words without the pictures.
// With --cards, also <out>/<view>.<width>.<name>.png: the first element
// each selector finds, alone, where the page has one.
// With --words, also FILE: each render's word counts (WORDS_OF below):
// the answer, the first screen, the page, the folded words, the headline,
// the lede and each How? (docs/ui-words.md's budgets).
// Standard library only (Node 22 or later: its WebSocket speaks Chrome's
// DevTools protocol). Every step has a timeout and the run a hard limit;
// on any failure Chrome and the fake node are killed. Nothing is fetched
// from the internet: requests off the fake node's origin are refused.
// Wallets are a stand-in announced through EIP-6963 inside the page
// (MetaMask- and Rabby-named, plain coloured squares as icons, a synthetic
// account): no extension, no network.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname, extname } from "node:path";
import { fileURLToPath } from "node:url";
import { budgetProblems } from "./budgets.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
// Each step's limit; SHOTS_STEP_MS raises it on a busy machine.
const STEP_MS = Number(process.env.SHOTS_STEP_MS) || 20_000;
// The run's hard limit; SHOTS_RUN_MS raises it for a long run.
const RUN_MS = Number(process.env.SHOTS_RUN_MS) || 30 * 60_000;
const ACCOUNT = "0x7a3f00000000000000000000000000000000c91e";
const WRONG = "0x2b900000000000000000000000000000000041d7";
// A wallet the fake knows nothing about: on release night the page can't check it.
const UNKNOWN = "0x5555000000000000000000000000000000005555";

// Update now's download as the node reports it (StatusSnapshot.update.download).
const UPD_FILE = { version: "0.1.1", started_unix: "now-40" };
const UPD = {
  downloading: { ...UPD_FILE, state: "DOWNLOADING", name: "6529-Validator-0.1.1.dmg", size: 55190528, sha256: "0".repeat(64), path: null, finished_unix: null, error: null },
  failed: { ...UPD_FILE, state: "FAILED", name: "6529-Validator-Setup-0.1.1-x64.exe", size: 19013120, sha256: "0".repeat(64), path: null, finished_unix: "now-5", error: "6529.io could not be reached (timed out)" },
  readyMac: { ...UPD_FILE, state: "READY", name: "6529-Validator-0.1.1.dmg", size: 55190528, sha256: "0".repeat(64), path: "/Users/you/Library/Application Support/6529-validator/run/update/6529-Validator-0.1.1.dmg", finished_unix: "now-5", error: null },
  readyWin: { ...UPD_FILE, state: "READY", name: "6529-Validator-Setup-0.1.1-x64.exe", size: 19013120, sha256: "0".repeat(64), path: "C:\\ProgramData\\6529-validator\\run\\update\\6529-Validator-Setup-0.1.1-x64.exe", finished_unix: "now-5", error: null },
  readyPi: { ...UPD_FILE, state: "READY", name: "6529-validator_0.1.1_arm64.deb", size: 15440210, sha256: "0".repeat(64), path: "/var/lib/6529-validator/run/update/6529-validator_0.1.1_arm64.deb", finished_unix: "now-5", error: null },
};

// Automatic updates as the node reports them (StatusSnapshot.update.auto).
const AUTO = {
  waiting: { on: true, state: "WAITING", download_at: "now+10020", waiting_for: null, blocked: null, last: null, updater_ran_unix: "now-360" },
  ready: { on: true, state: "READY", download_at: null, waiting_for: null, blocked: null, last: null, updater_ran_unix: "now-360" },
  off: { on: false, state: "OFF", download_at: null, waiting_for: null, blocked: null, last: null, updater_ran_unix: "now-360" },
  rolledBack: { on: true, state: "IDLE", download_at: null, waiting_for: null, blocked: null, updater_ran_unix: "now-360",
    last: { outcome: "ROLLED_BACK", from: "0.1.0-rc.11", to: "0.1.1", at_unix: "now-3600", line: "0.1.1 didn't run properly, so this validator went back to 0.1.0-rc.11." } },
};

// [view name, scenario[:machine], path, {wallet, act, theme, cta, app, paused, localTime, focus, told}]
// app: signed in as the 6529 Validator app's window signs in (its login
// header), with no wallet, as its web view has none. paused: signing is
// paused (the node's pause_signing) for this view, resumed after it.
// localTime: Settings' "Show this computer's time" is on for this view
// (B134; Configure local_time), off again after it.
// told: what the app tells the page about Update now's install
// (window.appUpdate; crates/app update.rs Told), said once the page draws.
// focus: S13's check, on "switch" (the page's first switch with no id) or
// "field" (Settings › Peers' address box, part of its text selected).
const W2 = { wallets: ["MetaMask", "Rabby"] };
// 240 made-up accounts, one key each, for the validators list
// (rc.8: "when there are hundreds it will have to be anyway").
const MANY = { cycle_day: 20771, w: 240000, signers_from: 20758, accounts: Array.from({ length: 240 }, (_, i) => ({
  wallet: "0x" + (i + 1).toString(16).padStart(4, "0") + "5eed".repeat(8) + (i + 1).toString(16).padStart(4, "0"), tdh: 2000 - i * 7, weight: 2000 - i * 7, own: false,
  machines: [{ key_id: "0x" + (i + 1).toString(16).padStart(64, "0"), code: (i + 1).toString(16).padStart(8, "0"), weight: 2000 - i * 7, own: false, today: i % 5 ? "SIGNED" : "NOT_YET", signed_unix: null,
    first_signed_day: 20758 + (i % 4), first_signed_sure: true, last_signed_day: 20771, unknown_after_last: 0, signed_7: 7 - (i % 3), signed_30: 13 - (i % 4), known_7: 7, known_30: 13, unknown_7: 0, unknown_30: 0, report: null, link: null }] })) };
// rc.9: "show visually that my 4 validators are linked to one
// account". 67 accounts and 70 validators: the holder's four (this
// computer, the office PC, a Pi since two days, one from today), an
// operator's two data centers, and 65 holders with one each.
const CARD = (o) => ({ key_id: "0x" + o.code.padStart(64, "0"), code: o.code, weight: o.weight, own: !!o.own, today: o.today || "SIGNED", signed_unix: o.at || null,
  first_signed_day: o.first === undefined ? 20758 : o.first, first_signed_sure: true, last_signed_day: o.first === null ? null : 20770, unknown_after_last: 0,
  signed_7: o.s7 ?? 7, signed_30: o.s30 ?? 13, known_7: o.listed != null ? o.s7 ?? 7 : 7, known_30: o.listed != null ? o.s30 ?? 13 : 13, unknown_7: 0, unknown_30: 0, link: null, ...(o.listed != null ? { listed_from: o.listed } : {}),
  report: { cycle_day: 20770, infrastructure: o.kind || "home", continent: o.continent || "EUROPE", country: o.country || null, state: null, metro: null, software: o.sw === undefined ? "0.1.0-rc.8" : o.sw, source_class: o.source || "VERIFIED" } });
// Weights add up to the fake's W for the day (457.8M), so every share and
// the day's TDH card agree; tomorrow's list is the same accounts and one
// more.
const SINGLE = (i) => 9_113_300 - 150_000 * i;
const CARDS = { cycle_day: 20771, w: 457_798_592, signers_from: 20758, accounts: [
  { wallet: "0x5eed00000000000000000000000000000000c0de", tdh: 141_200_000, weight: 89_800_000, own: false, machines: [
    CARD({ code: "a81f03d2", weight: 44_900_000, kind: "rack", country: "DE", source: "OWN_NODE" }),
    CARD({ code: "5c0e9b47", weight: 44_900_000, kind: "rack", continent: "NORTH_AMERICA", country: "US", source: "OWN_NODE", today: "NOT_YET" }) ] },
  { wallet: "0x7a3f00000000000000000000000000000000c91e", tdh: 87_634_092, weight: 87_634_092, own: true, machines: [
    CARD({ code: "9f3a2c71", weight: 43_800_000, own: true, at: 20771 * 86400 + 17 * 60 }),
    CARD({ code: "4c1b77e0", weight: 26_300_000, kind: "office" }),
    CARD({ code: "e5d35c73", weight: 8_800_000, today: "NOT_YET", first: 20769, listed: 20769, s7: 2, s30: 2 }),
    CARD({ code: "77aa1b02", weight: 8_734_092, today: "NOT_YET", first: null, listed: 20771, s7: 0, s30: 0 }) ] },
  ...Array.from({ length: 65 }, (_, i) => ({ wallet: "0x" + (i + 1).toString(16).padStart(4, "0") + "5eed".repeat(8) + (i + 1).toString(16).padStart(4, "0"), tdh: SINGLE(i), weight: SINGLE(i), own: false,
    machines: [CARD({ code: (0xb000 + i).toString(16).padStart(8, "0"), weight: SINGLE(i), kind: ["home", "office", "rack"][i % 3], continent: ["EUROPE", "NORTH_AMERICA", "ASIA"][i % 3], today: i % 7 === 3 ? "NOT_YET" : "SIGNED", s7: 7 - (i % 3), sw: i % 4 === 1 ? "0.1.0-rc.7" : i === 9 ? null : "0.1.0-rc.8" })] })),
] };
const CARDS_NEXT = [...CARDS.accounts.map((a) => ({ wallet: a.wallet, keys: a.machines.length + (a.own ? 1 : 0), tdh: a.tdh })), { wallet: "0x9a1100000000000000000000000000000000beef", keys: 1, tdh: 12_000_000 }];
const CARDS_PATCH = { network: { members: CARDS, next_members: CARDS_NEXT, next_keys: 73, next_accounts: 68 } };
// Validators by version (rc.15, What they run then) with every kind of
// row: the release list's newest, rc.8, which is also its minimum, so
// rc.7 is below it; a development build; a validator whose report names
// no release and one with no report.
const RUNS = { ...CARDS, accounts: CARDS.accounts.map((a, i) => (i > 1 ? a : { ...a, machines: a.machines.map((m) =>
  m.code === "5c0e9b47" ? { ...m, report: { ...m.report, software: "development" } } : m.code === "77aa1b02" ? { ...m, report: null } : m) })) };
const RUNS_PATCH = { network: { members: RUNS, next_members: CARDS_NEXT, next_keys: 73, next_accounts: 68 }, status: { update: { latest: "0.1.0-rc.8", min_supported: "0.1.0-rc.8" } } };
// The direction renders' fields (rc.7): TorView as the node sends it and
// run/progress.json as the app writes it, with the app's own step words.
// The ways into Tor in the node's order (WebTunnel, obfs4, Snowflake),
// which the page takes from the list as it comes.
const STEPS = (o) => [
  { step: "data", label: "Read its key and history", doing: "Reading its key and history", state: "done", since_unix_ms: "now-600", took_ms: 1830 },
  { step: "tor", label: "Connect to Tor", doing: o.torDoing || "Connecting to Tor", state: o.tor || "done", since_unix_ms: o.torSince || "now-590", ...(o.torDetail ? { detail: o.torDetail } : {}), ...(o.tor === "done" || !o.tor ? { took_ms: 210000 } : {}) },
  { step: "ethereum", label: "Reach Ethereum servers", doing: "Asking Ethereum servers through Tor", state: o.eth || "waiting", ...(o.eth === "running" ? { since_unix_ms: "now-95", detail: "2 of 4 tried", tried: 2, of: 4 } : {}) },
  { step: "peers", label: "Find other validators", doing: "Finding other validators", state: o.peers || "waiting", ...(o.peers === "running" ? { since_unix_ms: "now-40" } : {}) },
  { step: "page", label: "Open its page", doing: "Opening its page", state: "done", since_unix_ms: "now-598", took_ms: 300 },
];
const EVENTS = (list) => list.map(([ago, part, level, text]) => ({ unix_ms: `now-${ago}`, part, level, text }));
const WAY = (way, state, o = {}) => ({ way, state, ...o });
const RELAYS_FAILED = WAY("relays", "failed", { reason: "TIMEOUT", since_unix: "now-420", ended_unix: "now-300" });
const WT_FAILED = WAY("webtunnel", "failed", { reason: "REFUSED", since_unix: "now-300", ended_unix: "now-190" });
const O4_FAILED = WAY("obfs4", "failed", { reason: "TIMEOUT", since_unix: "now-190", ended_unix: "now-90" });
const SF_FAILED = WAY("snowflake", "failed", { reason: "TIMEOUT", since_unix: "now-90", ended_unix: "now-30" });
const MOAT_FAILED = WAY("moat", "failed", { reason: "REFUSED", since_unix: "now-30", ended_unix: "now-20" });
// rc.8: the stop (KeyView.elsewhere, alert KEY_ELSEWHERE AL1).
// What the node answers for the Tor speed test (torspeed.js), a
// TorSpeedView, for the renders until the fake runs the test.
// as the node measures: 15 messages a size, so the 1 in 20 and 1 in 100
// times are both the slowest
const TOR_PCT = (a, b) => ({ p50_ms: a, p95_ms: b, p99_ms: b, samples: 15, lost: 0 });
const TOR_SET = (k) => ({
  one_hop: { vote: TOR_PCT(380 * k, 1100 * k), block: TOR_PCT(620 * k, 1500 * k), large: TOR_PCT(1100 * k, 2900 * k) },
  four_hops: { vote: TOR_PCT(900 * k, 2300 * k), block: TOR_PCT(1400 * k, 3900 * k), large: TOR_PCT(3000 * k, 7200 * k) },
  self_test_ms: 21000, first_connection_ms: 2400,
});
// rc.15: three ways a run, 10 messages a size each
const TOR_WAY = (way, o = {}) => ({ way, reach: way === "NODE" ? "DIRECT" : "BRIDGE", bridge: way === "SNOWFLAKE" ? "snowflake" : way === "OBFS4" ? "obfs4" : null, proxy: false, vanguards: "FULL", set: null, why: null, slow: [], ...o });
const TOR_RESULT = { finished_unix: 1794586200, vote_bytes: 200, block_bytes: 2048, large_bytes: 16384,
  ways: [TOR_WAY("NODE", { set: TOR_SET(1) }), TOR_WAY("SNOWFLAKE", { set: TOR_SET(2.4), connected_ms: 3800, slow: [{ size: "vote", ms: 7400, hop: 3, arrived: true }, { size: "block", ms: 41200, hop: 2, arrived: true }] }), TOR_WAY("OBFS4", { set: TOR_SET(1.6), connected_ms: 12000 })] };
const TOR_SPEED = {
  idle: { state: "IDLE", done: 0, total: 0 },
  running: { state: "RUNNING", step: "SNOWFLAKE", done: 40, total: 90, eta_secs: 230 },
  done: { state: "DONE", done: 90, total: 90, result: TOR_RESULT },
  // the validator's own Tor through Snowflake; an obfs4 bridge that connected but reached no test service
  partial: { state: "DONE", done: 60, total: 90, result: { ...TOR_RESULT, ways: [TOR_WAY("NODE", { set: TOR_SET(2), reach: "BRIDGE", bridge: "snowflake" }), TOR_WAY("SNOWFLAKE", { why: "SAME_AS_NODE" }), TOR_WAY("OBFS4", { why: "NO_SERVICE", connected_ms: 28000 })] } },
};

const ELSEWHERE_ALERT = { id: "a-elsewhere", level: "AL1", code: "KEY_ELSEWHERE", cycle_day: null, message: "key 9f3a2c71 signed on another computer, so this validator stopped signing with it", raised_unix: "now-900", acknowledged: false };
const SETTINGS_ALERT = { id: "SETTINGS", level: "AL1", code: "SETTINGS", cycle_day: null, message: "This validator couldn't read its settings, so signing is paused until you check Settings.", raised_unix: "now-60", acknowledged: false };
// The safety lane's GRANT_CHANGED (node grant_watch.rs words): the
// account's authorization changed, and this computer didn't submit it; or
// none counts any more.
const GRANT_CHANGED_ALERT = { id: "GRANT_CHANGED:x", level: "AL1", code: "GRANT_CHANGED", cycle_day: "today+0", message: "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x2b90…41d7 signed it. It adds key 9f3a2c71 and keeps this computer's key.", raised_unix: "now-600", acknowledged: false };
const GRANT_GONE_ALERT = { id: "GRANT_CHANGED:y", level: "AL1", code: "GRANT_CHANGED", cycle_day: "today+1", message: "Your account has no authorization that counts from Sun 15 Nov 2026, so its keys don't sign. Wallet 0x2b90…41d7 signed one this computer didn't make.", raised_unix: "now-600", acknowledged: false };
const GRANT_BACK_ALERT = { id: "GRANT_CHANGED:z", level: "AL1", code: "GRANT_CHANGED", cycle_day: "today+0", message: "Your account's authorization changed back to an earlier one, which wallet 0x2b90…41d7 signed. The one after it, which wallet 0x9c1e…07aa signed, no longer counts.", raised_unix: "now-600", acknowledged: false };
const GRANT_TWICE_ALERT = { ...GRANT_CHANGED_ALERT, id: "GRANT_CHANGED:w", message: `${GRANT_CHANGED_ALERT.message} Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa signed it. It adds key 1b2c3d4e and removes this computer's key.` };
const GRANT_BACK_KEYS_ALERT = { ...GRANT_BACK_ALERT, id: "GRANT_CHANGED:v", message: `${GRANT_BACK_ALERT.message} It adds key 9f3a2c71 and removes this computer's key.` };
const GRANT_SPLIT_ALERT = { ...GRANT_CHANGED_ALERT, id: "GRANT_CHANGED:s", message: "Your account split on Sat 14 Nov 2026 into two accounts: one of wallets 0xaaaa…aaaa and 0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc." };
const GRANT_LEFT_ALERT = { ...GRANT_CHANGED_ALERT, id: "GRANT_CHANGED:l", message: "Wallet 0xbbbb…bbbb left your account on Sat 14 Nov 2026. It is now wallets 0xaaaa…aaaa and 0xcccc…cccc." };
const GRANT_REMOVAL_ALERT = { ...GRANT_CHANGED_ALERT, id: "GRANT_CHANGED:r", message: "Your account split on Sat 14 Nov 2026 into two accounts: one of wallets 0xaaaa…aaaa and 0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallet 0xbbbb…bbbb. No authorization counts for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc." };
const GRANT_ACCOUNT_ALERT = { ...GRANT_CHANGED_ALERT, id: "GRANT_CHANGED:a", message: `${GRANT_CHANGED_ALERT.message} This is the account of wallets 0xaaaa…aaaa and 0xcccc…cccc.` };
const NO_MESH_HELD = { id: "NO_MESH", level: "AL3", code: "NO_MESH", cycle_day: null, message: "no mesh", raised_unix: "now-14400", acknowledged: false };
const ELSEWHERE = (evidence) => ({ status: { keys: { "[0]": { elsewhere: { evidence, cycle_day: evidence === "SECOND_VOTE" ? "today-1" : "today+0", since_unix: "now-900" } } }, alerts: [ELSEWHERE_ALERT] }, alerts: [ELSEWHERE_ALERT] });
// rc.8: a mixed install, as the service's run/progress.json says it (the
// node's `development`; crates/validator software.rs).
const MIXED = { progress: { version: 1, release: "0.1.0-rc.8", software_id: "0x" + "12".repeat(32), build_kind: "MIXED", development: "release.json lists another binary", steps: [], events: [] } };
// B145: the blocks counted as they are checked, the last one a second ago,
// after a restart (`ended`: "stopped" or "failed") five minutes ago.
const B145 = (read, ended) => ({
  status: { data: { blocks: { read, total: 11345, eta_secs: null, headers: null }, history_note: `checking the blocks after the agreed history: ${read} of 11345`, stage_since_unix: "now-600", moved_unix: "now-1" } },
  progress: { version: 1, steps: STEPS({}), events: EVENTS([[300, "validator", "info", "Started again."]]), restarts: ended === "failed" ? 1 : 0, under_service: true,
    previous: ended === "failed" ? { ended, unix_ms: "now-300", step: "ethereum", text: "No Ethereum server answered through Tor." } : { ended, unix_ms: "now-300", text: "by Windows" } },
});
const DIR = {
  offline: { status: { tor: { state: "BOOTSTRAPPING", network_state: "OFFLINE", attempts: [], without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "running", torSince: "now-40", torDoing: "Waiting for an internet connection" }), events: EVENTS([[40, "tor", "warn", "No internet connection. Tor waits for one."]]) } },
  portal: { status: { tor: { state: "BOOTSTRAPPING", network_state: "PORTAL", attempts: [], without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "running", torSince: "now-40", torDoing: "Waiting for this network's sign-in" }), events: EVENTS([[40, "tor", "warn", "This network answers every web address with its own page."]]) } },
  tor: { status: { tor: { state: "BOOTSTRAPPING", progress: "Loading the directory of relays: 40%", since_unix: "now-150", attempts: [WAY("relays", "trying", { since_unix: "now-150" }), WAY("webtunnel", "waiting"), WAY("obfs4", "waiting"), WAY("snowflake", "waiting")], without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "running", torSince: "now-150", torDetail: "40%" }), events: EVENTS([[150, "tor", "info", "Connecting to Tor."], [598, "validator", "info", "The page is up."], [600, "validator", "info", "Started 0.1.0-rc.7."]]) } },
  remembered: { status: { tor: { state: "BOOTSTRAPPING", since_unix: "now-25", attempts: [WAY("obfs4", "trying", { since_unix: "now-25", remembered: true }), WAY("webtunnel", "waiting"), WAY("snowflake", "waiting")], without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "running", torSince: "now-25", torDoing: "Using the bridge that worked here last time" }), events: EVENTS([[25, "tor", "info", "This network blocked Tor last time: using the obfs4 bridge that worked then."]]) } },
  bridges: { status: { tor: { state: "BLOCKED", reason: "TIMEOUT", since_unix: "now-420", attempts: [RELAYS_FAILED, WT_FAILED, WAY("obfs4", "trying", { since_unix: "now-70" }), WAY("snowflake", "waiting"), WAY("moat", "waiting")], without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "running", torSince: "now-70", torDoing: "Trying an obfs4 bridge" }), events: EVENTS([[70, "tor", "info", "Trying an obfs4 bridge."], [190, "tor", "warn", "The WebTunnel bridge was refused."], [300, "tor", "info", "Trying a WebTunnel bridge."], [300, "tor", "warn", "Tor's relays timed out."], [420, "tor", "info", "Connecting to Tor."]]) } },
  moat: { status: { tor: { state: "BLOCKED", reason: "TIMEOUT", since_unix: "now-420", attempts: [RELAYS_FAILED, WT_FAILED, O4_FAILED, SF_FAILED, WAY("moat", "trying", { since_unix: "now-20" })], without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "running", torSince: "now-20", torDoing: "Asking the Tor Project for other bridges" }), events: EVENTS([[20, "tor", "info", "Asking the Tor Project for other bridges."], [30, "tor", "warn", "The Snowflake bridge timed out."], [90, "tor", "warn", "The obfs4 bridge timed out."], [190, "tor", "warn", "The WebTunnel bridge was refused."], [300, "tor", "warn", "Tor's relays timed out."]]) } },
  bridgeOk: { status: { tor: { state: "READY", via: "obfs4", attempts: [RELAYS_FAILED, WT_FAILED, WAY("obfs4", "connected", { since_unix: "now-190", ended_unix: "now-100" })], without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "done" }), events: EVENTS([[100, "tor", "info", "Connected through an obfs4 bridge."], [190, "tor", "info", "Trying an obfs4 bridge."], [190, "tor", "warn", "The WebTunnel bridge was refused."], [300, "tor", "warn", "Tor's relays timed out."]]) } },
  failed: { status: { tor: { state: "BLOCKED", reason: "TIMEOUT", since_unix: "now-420", attempts: [RELAYS_FAILED, WT_FAILED, O4_FAILED, SF_FAILED, MOAT_FAILED], next_try_unix: "now+240", without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ tor: "failed" }), events: EVENTS([[20, "tor", "warn", "The Tor Project's bridge service was refused. Every way into Tor failed; it tries again in 4 minutes."], [30, "tor", "warn", "The Snowflake bridge timed out."], [90, "tor", "warn", "The obfs4 bridge timed out."], [190, "tor", "warn", "The WebTunnel bridge was refused."], [300, "tor", "warn", "Tor's relays timed out."]]) } },
  ethereum: { status: { tor: { state: "READY", without_tor_here: false }, data: { anchor_number: null } },
    progress: { version: 1, steps: STEPS({ eth: "running" }), events: EVENTS([[30, "ethereum", "warn", "Server 1 of 4 did not answer through Tor within 60 s."], [95, "ethereum", "info", "Asking Ethereum servers through Tor."], [380, "tor", "info", "Connected to Tor."]]) } },
  peers: { status: { tor: { state: "READY", without_tor_here: false } },
    progress: { version: 1, steps: STEPS({ eth: "done", peers: "running" }), events: EVENTS([[40, "peers", "info", "Finding other validators."], [45, "ethereum", "info", "Ethereum is up to date."], [380, "tor", "info", "Connected to Tor."]]) } },
  history: { status: { tor: { state: "READY", without_tor_here: false } } },
  // The stop: this computer's key also signed on another one.
  elsewhere: ELSEWHERE("VOTE"),
  // Settings' "Always use a bridge", "Hide which blocks are
  // mine" (W10, at a home over Tor only), and "Off on this network" with
  // the way back.
  settings: { status: { tor: { without_tor_here: false } }, setup: { configurable: ["mode", "name", "tor_enabled", "tor_ethereum", "bridges", "always_bridge", "hide_block_turns", "own_node", "own_node_beacon", "servers", "history_mode", "publish_continent", "publish_country", "country", "outside_lookup", "ui_lan", "update_check"], settings: { always_bridge: false, hide_block_turns: false } } },
  settingsDirect: { status: { tor: { state: "OFF", without_tor_here: true } }, setup: { configurable: ["mode", "name", "tor_enabled", "tor_ethereum", "bridges", "always_bridge", "hide_block_turns", "own_node", "own_node_beacon", "servers", "history_mode", "publish_continent", "publish_country", "country", "outside_lookup", "ui_lan", "update_check"], settings: { always_bridge: false, hide_block_turns: false } } },
};

const VIEWS = [
  ["welcome-default", "welcome", "/setup/welcome"],
  ["welcome-datacenter", "welcome-rack", "/setup/welcome"],
  // rc.26: data-center mode chosen by itself on a cloud server, and offered
  // at home on a hosting company's address (a VPN's exit), on Welcome and
  // on This computer's "Where it runs".
  ["welcome-dcauto", "welcome-dcauto", "/setup/welcome"],
  ["welcome-dcoffer", "welcome-dcoffer:win", "/setup/welcome"],
  ["this-dcauto", "welcome-dcauto", "/this"],
  ["this-dcoffer", "welcome-dcoffer:win", "/this"],
  // rc.27: a 4 GB cloud server whose memory is nearly full at its daily
  // peak: Welcome's Hardware row says Tight, and This computer's Memory.
  ["welcome-tightmem", "welcome-tightmem", "/setup/welcome"],
  ["this-tightmem", "welcome-tightmem", "/this"],
  ["welcome-torblocked", "welcome-torblocked", "/setup/welcome"],
  ["welcome-default-win", "welcome:win", "/setup/welcome"],
  ["welcome-default-pi", "welcome:pi", "/setup/welcome"],
  ["password-empty", "welcome", "/setup/key"],
  ["password-made", "empty", "/setup/key"],
  ["password-made-win", "empty:win", "/setup/key"],
  ["wallet-connect", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" } }],
  ["wallet-review", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "connect", cta: true }],
  ["wallet-signing", "empty", "/setup/authorize", { wallet: { ...W2, mode: "hang" }, act: "connect,sign" }],
  ["wallet-rejected", "empty", "/setup/authorize", { wallet: { ...W2, mode: "reject" }, act: "connect,sign" }],
  ["wallet-wrongacct", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok", account: WRONG }, act: "connect" }],
  ["wallet-nowallet", "empty", "/setup/authorize", { wallet: { wallets: [], mode: "ok" } }],
  ["wallet-signed", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "connect,sign" }],
  // rc.10: a wallet on the phone. The address pasted, then the code, the
  // link and the box for the signature together; a signature pasted; one
  // the node refuses; and the same in the app's window and on Keys.
  ["phone-address", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "phoneopen" }],
  ["phone-address-none", "empty", "/setup/authorize", { wallet: { wallets: [], mode: "ok" }, act: "phoneopen" }],
  ["phone-review", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "phone" }],
  ["phone-badsig", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "phone,phonebad" }],
  ["phone-signed", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "phone,phonepaste" }],
  ["peak-default", "launch", "/setup/done"],
  ["peak-default-t0", "launch", "/setup/done?t=0"],
  ["peak-default-t035", "launch", "/setup/done?t=0.35"],
  ["peak-default-t06", "launch", "/setup/done?t=0.6"],
  ["peak-default-t085", "launch", "/setup/done?t=0.85"],
  ["peak-later", "authorized", "/setup/done"],
  ["peak-test", "launch+test", "/setup/done"],
  ["home-empty", "empty", "/"],
  ["home-authorized", "authorized", "/"],
  ["home-authorized-test", "authorized+test", "/"],
  ["home-nopeers", "nopeers", "/"],
  ["welcome-test", "welcome+test", "/setup/welcome"],
  ["password-test", "empty+test", "/setup/key"],
  ["wallet-unknown", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok", account: UNKNOWN }, act: "connect" }],
  // Round 5: the wallet's button on the first screen with the test strip
  // shown (round 5: S6 failed at y≈909 on every devnet)
  ["wallet-review-test", "empty+test", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "connect", cta: true }],
  // rc.8 (B132, B135): the Authorize step waits, with what for, and the
  // wallet's button off: no final Ethereum block yet, still reaching
  // Ethereum's servers; past ten minutes, after the light client started;
  // and no other validator reached yet, for the account's keys.
  ["auth-wait-eth", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "connect", cta: true, patch: { status: { data: { anchor_number: null, connecting: { since_unix: "now-300", tried: 4, of: 4, rounds: 1, next_try_unix: "now+120", last_error: "UNAVAILABLE: bootstrap at 0x5d1e…" }, servers: [{ name: "publicnode", role: "beacon", healthy: true, via_tor: true, last_error: null, state: "OK" }, { name: "nimbus", role: "beacon", healthy: false, via_tor: true, last_error: "timed out", state: "SLOW" }, { name: "lodestar", role: "beacon", healthy: false, via_tor: true, last_error: null, state: "NOT_ASKED" }, { name: "chainsafe", role: "beacon", healthy: false, via_tor: true, last_error: null, state: "NOT_ASKED" }] } } } }],
  ["auth-wait-eth-refused", "empty:win", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "connect", cta: true, patch: { status: { data: { anchor_number: null, connecting: { since_unix: "now-900", tried: 3, of: 4, rounds: 4, next_try_unix: "now+200", last_error: "UNAVAILABLE: checkpoint 0x5d1e…: HTTP 403" }, servers: [{ name: "publicnode", role: "beacon", healthy: false, via_tor: true, last_error: "HTTP 403", state: "TOR_REFUSED" }, { name: "nimbus", role: "beacon", healthy: false, via_tor: true, last_error: "HTTP 403", state: "TOR_REFUSED" }, { name: "lodestar", role: "beacon", healthy: false, via_tor: true, last_error: "HTTP 403", state: "TOR_REFUSED" }, { name: "chainsafe", role: "beacon", healthy: false, via_tor: true, last_error: null, state: "NOT_ASKED" }] } } } }],
  ["auth-wait-eth-long", "empty:win", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "connect", cta: true, patch: { status: { data: { anchor_number: null, connecting: null, servers: [] }, net: { warnings: ["the data source does not answer: unavailable: UNAVAILABLE: a light-client finality update"] } } } }],
  ["auth-wait-keys", "empty", "/setup/authorize", { wallet: { ...W2, mode: "ok" }, act: "connect", cta: true, patch: { status: { net: { peers: 0 } } } }],
  // Round 5: release night's Certificate and History name the first day
  ["cert-launch", "launch", "/certificate"],
  ["history-launch", "launch", "/history"],
  ["home-launch", "launch", "/"],
  ["network-launch", "launch", "/network"],
  ["home-netfirst", "netfirst", "/"],
  ["home-syncing", "syncing", "/"],
  ["home-ready", "ready", "/"],
  ["moment-default", "firstcert", "/"],
  ["home-waiting", "waiting", "/"],
  ["home-computing", "computing", "/"],
  ["home-sending", "sending", "/"],
  ["home-window", "window", "/"],
  ["home-final", "final", "/"],
  ["home-update", "update", "/"],
  ["card-default", "final", "/card/20771"],
  ["home-missed", "missed", "/"],
  ["home-error", "error", "/"],
  ["home-differs", "differs", "/"],
  ["home-torblocked", "torblocked", "/"],
  ["home-excluded", "excluded", "/"],
  ["home-wrongnet", "devnet", "/"],
  ["home-final-test", "final+test", "/"],
  // rc.25: the day's TDH on the 6529 chain, once the chain agrees days
  // (rule version 5): its line of five steps on Today and on Chain, in each
  // state the fake tells (src/fake/chain/days.rs). Before it, the pages are
  // rc.24's (tdh-soon).
  ["dayline-home-soon", "final+awards+tdhsoon", "/"],
  ["dayline-home-wait", "waiting+awards+tdhwait", "/"],
  // each chain state beside the day's state that goes with it: sent but
  // with no peer, and a block's not taken it; couldn't compute beside the
  // compute's error; a result that differs beside the one that differs
  ["dayline-home-sent", "sending+awards+tdhsent", "/"],
  ["dayline-home-passing", "window+awards+tdhpassing", "/"],
  ["dayline-home-applied", "window+awards+tdhapplied", "/"],
  ["dayline-home-final", "final+awards+tdhfinal", "/"],
  ["dayline-home-differs", "differs+awards+tdhdiffers", "/"],
  ["dayline-home-lists", "window+awards+tdhlists", "/"],
  ["dayline-home-abstain", "error+awards+tdhabstain", "/"],
  ["dayline-home-late", "window+awards+tdhlate", "/"],
  ["dayline-chain-soon", "final+awards+tdhsoon", "/chain"],
  ["dayline-chain-passing", "window+awards+tdhpassing", "/chain"],
  ["dayline-chain-final", "final+awards+tdhfinal", "/chain"],
  ["dayline-chain-differs", "differs+awards+tdhdiffers", "/chain"],
  ["dayline-chain-lists", "window+awards+tdhlists", "/chain"],
  ["dayline-chain-late", "window+awards+tdhlate", "/chain"],
  // Waves (settle.js): the fake node holds no waves, so it draws the empty
  // list; settle312.test.mjs holds the list's budgets with one to five
  // results (dom.mjs wordsOf)
  ["waves-none", "final+awards", "/waves"],
  ["card-test", "final+test", "/card/20771"],
  ["card-save", "final", "/card/20771", { act: "savecard,pngok" }],
  ["card-save-test", "final+test", "/card/20771", { act: "savecard,pngok" }],
  ["cert-final-test", "final+test", "/certificate/20771"],
  ["cert-window", "window", "/certificate/20771"],
  ["cert-final", "final", "/certificate/20771"],
  ["cert-final-t015", "final", "/certificate/20771?t=0.15"],
  ["cert-final-t045", "final", "/certificate/20771?t=0.45"],
  ["cert-final-t075", "final", "/certificate/20771?t=0.75"],
  ["network-default", "final", "/network"],
  ["network-early", "netfirst", "/network"],
  ["keys-default", "final", "/keys"],
  ["keys-rotate", "final", "/keys/replace", { act: "newkey" }],
  ["keys-revoke", "final", "/keys/stop"],
  ["keys-add", "final", "/keys/add"],
  ["keys-how", "final", "/keys/how"],
  // B24: every key of the account, its share and its days; the split; adding by key code
  ["keys-split", "final+keys3", "/keys"],
  ["keys-split-edit", "final+keys3", "/keys", { act: "editsplit" }],
  ["keys-add-paste", "final", "/keys/add", { act: "pastecode" }],
  ["keys-dayone", "authorized", "/keys"],
  // Another account has its own page (language round 4).
  ["keys-rotate-other", "final", "/keys/move", { act: "newkey" }],
  ["grant-add", "addpc", "/keys/add", { wallet: { ...W2, mode: "ok" }, act: "opensign,connect" }],
  ["grant-revoke", "final", "/keys/stop", { wallet: { ...W2, mode: "ok" }, act: "opensign,connect" }],
  ["grant-done", "addpc", "/keys/add", { wallet: { ...W2, mode: "ok" }, act: "opensign,connect,splitgo,sign" }],
  // B24: after the split, the review with each share in the preview
  ["grant-add-review", "addpc", "/keys/add", { wallet: { ...W2, mode: "ok" }, act: "opensign,connect,splitgo" }],
  // After Stop every key: the account, what was signed, a Watcher from then (B58)
  ["grant-revoke-done", "final", "/keys/stop", { wallet: { ...W2, mode: "ok" }, act: "opensign,connect,sign" }],
  ["history-default", "final", "/history"],
  // rc.10: "counted for your account" on History's rows, light too
  ["history-default-light", "final", "/history", { theme: "light" }],
  ["keys-default-light", "final", "/keys", { theme: "light" }],
  ["history-alerts", "alerts", "/history"],
  ["settings-default", "final", "/settings"],
  // A data center: its country in the reports by default (D159)
  ["settings-datacenter", "welcome-rack", "/settings"],
  ["settings-bridges", "torblocked", "/settings", { act: "bridges" }],
  // B139: the address and its Copy a step apart from the box, the box's
  // own words for the bridge page's address typed in it, and a line a
  // start left out with its one-click Remove; each light as well.
  ["settings-bridges-light", "torblocked", "/settings", { act: "bridges", theme: "light" }],
  ["settings-bridges-url", "torblocked", "/settings", { act: "bridges,bridgeurl" }],
  ["settings-bridges-url-light", "torblocked", "/settings", { act: "bridges,bridgeurl", theme: "light" }],
  ["settings-bridges-skipped", "final", "/settings#bridges-skipped", { patch: { setup: { settings: { bad_bridges: [{ line: "bridges.torproject.org/bridg\u2026", why: "WEB_ADDRESS" }] } } } }],
  ["settings-bridges-skipped-light", "final", "/settings#bridges-skipped", { theme: "light", patch: { setup: { settings: { bad_bridges: [{ line: "bridges.torproject.org/bridg\u2026", why: "WEB_ADDRESS" }] } } } }],
  ["settings-access", "final", "/settings/access"],
  ["settings-peers", "final", "/settings", { act: "addpeer" }],
  ["settings-peers-bad", "final", "/settings", { act: "addpeer,badpeer" }],
  ["settings-peers-added", "final", "/settings", { act: "addpeer,goodpeer" }],
  // Another validator's two lines (its onion address and 127.0.0.1), pasted
  // whole: one peer, its onion address kept, the row "Connecting…"
  ["settings-peers-twolines", "final", "/settings", { act: "addpeer,twolines" }],
  ["settings-peers-name", "final", "/settings", { act: "addpeer,badname" }],
  ["settings-peers-link", "final", "/settings#add-peer"],
  // netfirst asks 6 peers for the history (fake.rs, language round 5), so
  // the card says how many it is connected to, and no wait note (B73)
  ["settings-peers-wait", "netfirst", "/settings#peers"],
  // Today's "Add a peer" lands on the peers card with its form open
  ["settings-peerlink", "nopeers", "/settings#peers"],
  // rc.3: the label the reports carry, the country picker, the
  // servers in use (a fresh install on Windows has no country)
  ["welcome-nocountry-win", "empty:win", "/setup/welcome"],
  ["settings-nocountry", "empty:win", "/settings"],
  ["settings-country", "empty:win", "/settings", { act: "country,typegr" }],
  ["settings-country-saved", "empty:win", "/settings", { act: "country,typegr,pickgr" }],
  ["settings-servers", "final", "/settings#ethereum", { act: "ownservers" }],
  ["update-default", "update", "/update"],
  ["leave-default", "final", "/leave"],
  ["leave-uninstall", "final", "/leave/uninstall"],
  ["help-default", "final", "/help"],
  // rc.10: How TDH is computed, What TDH is first, then the
  // algorithm with a summary in plain English under each section
  ["tdh-top", "final", "/help/tdh"],
  ["tdh-top-light", "final", "/help/tdh", { theme: "light" }],
  ["tdh-section", "final", "/help/tdh", { act: "tdhsum", keepScroll: true }],
  ["tdh-section-light", "final", "/help/tdh", { act: "tdhsum", theme: "light", keepScroll: true }],
  // the figures of What TDH is (rc.10, from 6529 Explained)
  ["tdh-area", "final", "/help/tdh", { act: "figarea", keepScroll: true }],
  ["tdh-area-light", "final", "/help/tdh", { act: "figarea", theme: "light", keepScroll: true }],
  ["tdh-area-boost", "final", "/help/tdh", { act: "figarea,figboost", keepScroll: true }],
  ["tdh-area-sold", "final", "/help/tdh", { act: "figarea,figsell", theme: "light", keepScroll: true }],
  // When does a copy start to count? (rc.10, pick 2): the question, a
  // wrong guess and its answer, the other arrival, and sold
  ["tdh-first", "final", "/help/tdh", { act: "figfirst", keepScroll: true }],
  ["tdh-first-guess", "final", "/help/tdh", { act: "figfirst,figguess", keepScroll: true }],
  ["tdh-first-guess-light", "final", "/help/tdh", { act: "figfirst,figguess", theme: "light", keepScroll: true }],
  ["tdh-first-late", "final", "/help/tdh", { act: "figfirst,figguess,figlate", keepScroll: true }],
  ["tdh-first-sold", "final", "/help/tdh", { act: "figfirst,figguess,figfirstsell", theme: "light", keepScroll: true }],
  // The boost (rc.10, pick 3): the question, a wrong guess and the bar,
  // today's highest with a sixth Gradient, and the first Memes alone
  ["tdh-boost", "final", "/help/tdh", { act: "figbq", keepScroll: true }],
  ["tdh-boost-light", "final", "/help/tdh", { act: "figbq", theme: "light", keepScroll: true }],
  ["tdh-boost-max", "final", "/help/tdh", { act: "figbq,figbmax", keepScroll: true }],
  ["tdh-boost-first", "final", "/help/tdh", { act: "figbq,figbfirst", theme: "light", keepScroll: true }],
  // Sales and moves (rc.10, pick 4): the four states
  ["tdh-moves", "final", "/help/tdh", { act: "figmv", keepScroll: true }],
  ["tdh-moves-sell", "final", "/help/tdh", { act: "figmv,figmvsell", theme: "light", keepScroll: true }],
  ["tdh-moves-move", "final", "/help/tdh", { act: "figmv,figmvmove", keepScroll: true }],
  ["tdh-moves-both", "final", "/help/tdh", { act: "figmv,figmvboth", keepScroll: true }],
  ["tdh-moves-both-light", "final", "/help/tdh", { act: "figmv,figmvboth", theme: "light", keepScroll: true }],
  // Your wallets count as one (rc.10, pick 5): linked or apart, and the
  // grouping cases
  ["tdh-link", "final", "/help/tdh", { act: "figlk", keepScroll: true }],
  ["tdh-link-linked", "final", "/help/tdh", { act: "figlk,figlklinked", theme: "light", keepScroll: true }],
  ["tdh-groups", "final", "/help/tdh", { act: "figgr", keepScroll: true }],
  ["tdh-groups-missing", "final", "/help/tdh", { act: "figgr,figgrmissing", theme: "light", keepScroll: true }],
  ["tdh-groups-oldfour", "final", "/help/tdh", { act: "figgr,figgroldfour", keepScroll: true }],
  ["tdh-groups-add1", "final", "/help/tdh", { act: "figgr,figgradd", keepScroll: true }],
  ["tdh-groups-add2", "final", "/help/tdh", { act: "figgr,figgradd,figgrnext", theme: "light", keepScroll: true }],
  ["tdh-groups-five", "final", "/help/tdh", { act: "figgr,figgrfive", keepScroll: true }],
  // The whole calculation, by hand (rc.10, pick 8)
  ["tdh-calc", "final", "/help/tdh", { act: "figcalc", keepScroll: true }],
  ["tdh-calc-firstgm", "final", "/help/tdh", { act: "figcalc,figcalcgm", theme: "light", keepScroll: true }],
  ["tdh-calc-many", "final", "/help/tdh", { act: "figcalc,figcalcmany", keepScroll: true }],
  // Every edition earns about the same (rc.10, pick 7)
  ["tdh-curve", "final", "/help/tdh", { act: "figcv", keepScroll: true }],
  ["tdh-curve-first", "final", "/help/tdh", { act: "figcv,figcvfirst", theme: "light", keepScroll: true }],
  ["tdh-curve-minting", "final", "/help/tdh", { act: "figcv,figcvmint", keepScroll: true }],
  // Why did my number change? (rc.10, pick 6): an answer, another, a question open
  ["tdh-why", "final", "/help/tdh", { act: "figwhy", keepScroll: true }],
  ["tdh-why-newcard", "final", "/help/tdh", { act: "figwhy,figwhynew", theme: "light", keepScroll: true }],
  ["tdh-why-faq", "final", "/help/tdh", { act: "figwhy,figwhyfaq", keepScroll: true }],
  ["tdh-why-moved", "final", "/help/tdh", { act: "figwhy,figwhymoved", keepScroll: true }],
  // The top bar's menu, open where it shows (1180 px and under): the tabs and the time
  ["home-menu", "final", "/", { act: "menu" }],
  ["setup-menu", "welcome", "/setup/key", { act: "menu" }],
  ["home-final-pi", "final:pi", "/"],
  ["home-final-light", "final", "/", { theme: "light" }],
  ["welcome-default-light", "welcome", "/setup/welcome", { theme: "light" }],
  ["cert-final-light", "final", "/certificate/20771", { theme: "light" }],
  // The ring says who each piece is; the accounts made up
  // from the certificate the fake sends (o.ring, ringAccounts below)
  ["ring-cert-yours", "final", "/certificate/20771", { ring: true, act: "ringnext" }],
  ["ring-cert-other", "final", "/certificate/20771", { ring: true, act: "ringnext,ringnext,ringnext" }],
  ["ring-cert-thin", "final", "/certificate/20771", { ring: true, act: "ringthin", widths: [390] }],
  ["ring-cert-list", "final", "/certificate/20771", { ring: true, act: "ringall" }],
  ["ring-cert-other-light", "final", "/certificate/20771", { ring: true, theme: "light", act: "ringnext,ringnext,ringnext" }],
  ["ring-today", "final", "/", { ring: true, act: "ringnext,ringnext" }],
  // One TDH: the receipt of a day before the switch names no total,
  // a day from it does (views.js countsBurns)
  ["onetdh-receipt-pre", "final", "/certificate/20763", { act: "openfolds" }],
  ["onetdh-receipt-post", "final", "/certificate/20771", { act: "openfolds" }],
  // The Tor speed test on the Network page, each state
  ["tor-speed-idle", "final", "/network", { torspeed: TOR_SPEED.idle }],
  ["tor-speed-refused", "final", "/network", { torspeed: TOR_SPEED.idle, torctl: { reply: "tor_speed_refused", why: "SIGN_FIRST" }, act: "torstart" }],
  ["tor-speed-running", "final", "/network", { torspeed: TOR_SPEED.running }],
  ["tor-speed-done", "final", "/network", { torspeed: TOR_SPEED.done }],
  ["tor-speed-again-refused", "final", "/network", { torspeed: TOR_SPEED.done, torctl: { reply: "tor_speed_refused", why: "SIGN_FIRST" }, act: "torstart" }],
  // rc.15: the validator's own Tor goes through Snowflake; no obfs4 bridge answered
  ["tor-speed-partial", "final", "/network", { torspeed: TOR_SPEED.partial }],
  ["peak-default-light", "launch", "/setup/done", { theme: "light" }],
  // B40, B41, B46: the day's meter and the Network page as a validator
  // joins after day one: connecting, what peers report before the
  // history, and day one checked here (5 accounts, as every scenario)
  ["home-join-connecting", "join-connecting", "/"],
  ["home-join-reported", "join-reported", "/"],
  ["home-join-reported-light", "join-reported", "/", { theme: "light" }],
  ["home-solo", "solo", "/"],
  ["network-join-connecting", "join-connecting", "/network"],
  ["network-join-reported", "join-reported", "/network"],
  ["network-solo", "solo", "/network"],
  ["network-default-light", "final", "/network", { theme: "light" }],
  ["home-window-light", "window", "/", { theme: "light" }],
  ["home-differs-light", "differs", "/", { theme: "light" }],
  ["home-join-connecting-light", "join-connecting", "/", { theme: "light" }],
  ["network-join-reported-light", "join-reported", "/network", { theme: "light" }],
  // Ready to sign (2026-11-01): a holder joining a running network,
  // fresh, connecting, downloading at 40%, and ready (authorized).
  ["peak-join-connecting", "join-connecting", "/setup/done"],
  ["peak-join-reported", "join-reported", "/setup/done"],
  ["peak-join-downloading", "join-downloading", "/setup/done"],
  ["home-join-downloading", "join-downloading", "/"],
  // rc.6 (from a test of rc.5 on a Windows PC): the app's window signs in
  // the default browser, every other way listed at once; the browser keeps
  // its wallets first. Paused signing says so, with Resume, wherever
  // "Nothing to do." would stand.
  ["app-authorize", "empty:win", "/setup/authorize", { app: true, cta: true }],
  ["app-authorize-opened", "empty:win", "/setup/authorize", { app: true, act: "browser" }],
  ["app-authorize-ways", "empty:win", "/setup/authorize", { app: true, act: "openways" }],
  ["app-authorize-light", "empty:win", "/setup/authorize", { app: true, theme: "light" }],
  ["app-phone-address", "empty:win", "/setup/authorize", { app: true, act: "phoneopen" }],
  ["app-phone-review", "empty:win", "/setup/authorize", { app: true, act: "phone" }],
  ["app-phone-review-light", "empty:win", "/setup/authorize", { app: true, act: "phone", theme: "light" }],
  ["grant-add-phone", "addpc", "/keys/add", { wallet: { ...W2, mode: "ok" }, act: "opensign,phone,splitphone" }],
  ["app-grant-add", "addpc:win", "/keys/add", { app: true, act: "opensign" }],
  ["wallet-connect-win", "empty:win", "/setup/authorize", { wallet: { ...W2, mode: "ok" } }],
  ["wallet-nowallet-win", "empty:win", "/setup/authorize", { wallet: { wallets: [], mode: "ok" } }],
  ["peak-paused", "launch:win", "/setup/done", { paused: true }],
  ["peak-paused-light", "launch:win", "/setup/done", { paused: true, theme: "light" }],
  ["peak-paused-ready", "authorized:win", "/setup/done", { paused: true }],
  ["peak-default-win", "launch:win", "/setup/done"],
  ["peak-ready-win", "authorized:win", "/setup/done"],
  ["home-paused", "launch:win", "/", { paused: true }],
  ["this-paused", "launch:win", "/this", { paused: true }],
  // Lean screens (docs/ui-words.md): every How? opened, so a render checks
  // that what it folds still fits the page (S3, S10) when a holder opens it.
  ["welcome-default-how", "welcome", "/setup/welcome", { act: "openhow" }],
  // language round 6: the bridges How? holds the address and its QR code
  ["welcome-torblocked-how", "welcome-torblocked", "/setup/welcome", { act: "openhow" }],
  ["home-final-how", "final", "/", { act: "openhow" }],
  // merge, language round 6: Today's bridges How? is Welcome's, QR code and all
  ["home-torblocked-how", "torblocked", "/", { act: "openhow" }],
  ["home-join-downloading-how", "join-downloading", "/", { act: "openhow" }],
  ["keys-default-how", "final", "/keys", { act: "openhow" }],
  ["settings-default-how", "final", "/settings", { act: "openhow" }],
  ["keys-authorized", "authorized", "/keys"],
  // Where it lives, and the terminal in this system's words (B52)
  ["settings-where-win", "final:win", "/settings#where-it-lives"],
  ["help-win", "final:win", "/help"],
  // The machine chip's page (B59)
  ["this-default", "final", "/this"],
  ["this-join-reported-win", "join-reported:win", "/this"],
  // The release check: the Update page in each state, a newer release's
  // dot and words in the bar and the menu, the red strip on other pages,
  // the alerts in History, the Settings switch.
  ["update-current", "final", "/update"],
  ["update-available", "update-available", "/update"],
  ["update-available-win", "update-available:win", "/update"],
  ["update-available-pi", "update-available:pi", "/update"],
  ["update-available-light", "update-available", "/update", { theme: "light" }],
  ["update-urgent", "update-urgent", "/update"],
  ["update-urgent-light", "update-urgent", "/update", { theme: "light" }],
  ["update-unsafe", "update-unsafe", "/update"],
  // rc.10: unsafe for another reason than signing wrong (update, never
  // pause), and an urgent update with the list's deadline.
  ["update-unsafe-switch", "update-unsafe", "/update", { patch: { status: { update: { unsafe_reason: "It can't follow the chain switch, so it stops counting from then.", deadline_unix: "now+16200", deadline_reason: "Older releases can't follow the chain switch." } } } }],
  ["update-unsafe-switch-light", "update-unsafe", "/update", { theme: "light", patch: { status: { update: { unsafe_reason: "It can't follow the chain switch, so it stops counting from then.", deadline_unix: "now+16200", deadline_reason: "Older releases can't follow the chain switch." } } } }],
  ["home-unsafe-switch", "update-unsafe", "/", { patch: { status: { update: { unsafe_reason: "It can't follow the chain switch, so it stops counting from then.", deadline_unix: "now+16200", deadline_reason: "Older releases can't follow the chain switch." } } } }],
  ["history-unsafe-switch", "update-unsafe", "/history", { patch: { status: { update: { unsafe_reason: "It can't follow the chain switch, so it stops counting from then.", deadline_unix: "now+16200", deadline_reason: "Older releases can't follow the chain switch." } } } }],
  ["update-urgent-due", "update-urgent", "/update", { patch: { status: { update: { deadline_unix: "now+16200", deadline_reason: "Older releases can't follow the chain switch." } } } }],
  ["home-urgent-due", "update-urgent", "/", { patch: { status: { update: { deadline_unix: "now+16200", deadline_reason: "Older releases can't follow the chain switch." } } } }],
  ["home-urgent-due-light", "update-urgent", "/", { theme: "light", patch: { status: { update: { deadline_unix: "now+16200", deadline_reason: "Older releases can't follow the chain switch." } } } }],
  ["update-failed", "update-failed", "/update"],
  ["update-off", "update-off", "/update"],
  ["update-checknow", "update-urgent:win", "/update", { act: "checknow" }],
  // Update now (node_api::install; 2026-11-06): the button in the
  // app's window and in a browser, the download, the checked file with
  // what's new and the known issues, Install (and after today's vote),
  // what the app says back (told: window.appUpdate), Go back.
  ["update-now", "update-available", "/update", { app: true }],
  ["update-now-win", "update-available:win", "/update", { app: true }],
  ["update-now-browser", "update-available", "/update"],
  ["update-now-light", "update-available", "/update", { app: true, theme: "light" }],
  ["update-downloading", "update-available", "/update", { app: true, patch: { status: { update: { download: UPD.downloading } } } }],
  ["update-dl-failed", "update-available:win", "/update", { app: true, patch: { status: { update: { download: UPD.failed } } } }],
  ["update-ready", "update-available", "/update", { app: true, patch: { status: { update: { download: UPD.readyMac } } } }],
  ["update-ready-light", "update-available", "/update", { app: true, theme: "light", patch: { status: { update: { download: UPD.readyMac } } } }],
  ["update-ready-win", "update-available:win", "/update", { app: true, patch: { status: { update: { download: UPD.readyWin } } } }],
  ["update-ready-browser", "update-available", "/update", { patch: { status: { update: { download: UPD.readyMac } } } }],
  ["update-ready-pi", "update-available:pi", "/update", { patch: { status: { update: { download: UPD.readyPi } } } }],
  ["update-ready-vote", "update-available", "/update", { app: true, patch: { status: { now_unix: "now+15600", update: { download: UPD.readyMac } } } }],
  ["update-ready-waiting", "update-available:win", "/update", { app: true, told: { waiting_vote: true }, patch: { status: { now_unix: "now+15600", update: { download: UPD.readyWin } } } }],
  ["update-installing", "update-available", "/update", { app: true, told: { installing: true }, patch: { status: { update: { download: UPD.readyMac } } } }],
  ["update-install-refused", "update-available:win", "/update", { app: true, told: { error: "The installer has no signature, so it wasn't opened." }, patch: { status: { update: { download: UPD.readyWin } } } }],
  ["update-opened-win", "update-available:win", "/update", { app: true, told: { opened: true }, patch: { status: { update: { download: UPD.readyWin } } } }],
  ["update-goback", "final", "/update", { app: true, told: { previous: "0.1.0-rc.4" }, patch: { status: { update: { go_back: "0.1.0-rc.4" } } } }],
  // Automatic updates: Today's line from the updater above What's new,
  // gone back too; the Settings switch; the Update page's line on what
  // happens next, and off.
  ["home-update-auto", "update-auto", "/"],
  ["home-update-auto-light", "update-auto", "/", { theme: "light" }],
  ["home-update-auto-back", "update-auto", "/", { patch: { status: { update: { auto: AUTO.rolledBack } } } }],
  ["settings-update-auto", "update-auto", "/settings#about"],
  ["update-auto-waiting", "update-available", "/update", { app: true, patch: { status: { update: { auto: AUTO.waiting } } } }],
  ["update-auto-ready", "update-available", "/update", { app: true, patch: { status: { update: { download: UPD.readyMac, auto: AUTO.ready } } } }],
  ["update-auto-off", "update-available:win", "/update", { app: true, patch: { status: { update: { auto: AUTO.off } } } }],
  ["home-update-available", "update-available", "/"],
  ["home-update-available-menu", "update-available", "/", { act: "menu" }],
  ["home-update-urgent", "update-urgent", "/"],
  ["home-update-unsafe", "update-unsafe", "/"],
  ["home-update-unsafe-light", "update-unsafe", "/", { theme: "light" }],
  ["history-update-unsafe", "update-unsafe", "/history"],
  ["network-update-urgent", "update-urgent", "/network"],
  ["settings-update", "update-off:win", "/settings", { act: "updatetoggle" }],
  // Help (rc.18): the home with its drawing of a day, a page a group, the
  // glossary, and an older address that lands on its answer
  ["help-start", "final", "/help/start"],
  ["help-day", "final", "/help/day"],
  ["help-chain", "final", "/help/chain"],
  ["help-awards", "final", "/help/awards"],
  ["help-keys", "final", "/help/keys"],
  // the chain story: the privacy page reads the chain for its upload figure
  ["help-privacy", "final+awards", "/help/privacy"],
  ["help-problems", "final", "/help/problems"],
  ["help-glossary", "final", "/help/glossary"],
  ["help-default-light", "final", "/help", { theme: "light" }],
  ["help-chain-light", "final", "/help/chain", { theme: "light" }],
  ["help-glossary-light", "final", "/help/glossary", { theme: "light" }],
  ["help-certificate-moved", "final", "/help/certificate#strong"],
  ["help-problems-win", "final:win", "/help/problems"],
  // B96: the Network page shows the network. A small one being signed
  // (3 accounts, 6 validators at home, in an office and in data centers),
  // one account as on mainnet's first days, and a joiner before and after
  // it has checked a day.
  ["network-small", "window+small", "/network"],
  ["network-small-light", "window+small", "/network", { theme: "light" }],
  ["network-small-open", "window+small", "/network", { act: "netopen" }],
  ["network-single", "authorized+single:win", "/network"],
  // A validator whose lease holds part of the week: the network's size as
  // other validators report it, and its own list's count.
  ["network-short", "window+small+short", "/network"],
  ["network-single-light", "authorized+single:win", "/network", { theme: "light" }],
  ["network-joiner", "join-downloading+small", "/network"],
  ["network-joiner-light", "join-downloading+small", "/network", { theme: "light" }],
  // rc.10: Validators by location, folded while it joins, opened
  ["network-joiner-where", "join-downloading+small", "/network", { act: "served" }],
  ["network-joiner-blind", "join-reported+small", "/network"],
  // rc.6 (B82, B90-B93): a PC just authorized beside the account's three
  // other computers, which signed under the authorization before; while it
  // downloads the history, once it reads the blocks since the agreed day,
  // and once it holds the history.
  ["peak-joinchain", "join-chain:win", "/setup/done"],
  ["peak-joinchain-light", "join-chain:win", "/setup/done", { theme: "light" }],
  ["home-joinchain", "join-chain:win", "/"],
  ["home-joinchain-light", "join-chain:win", "/", { theme: "light" }],
  ["keys-joinchain", "join-chain:win", "/keys"],
  ["keys-joinchain-light", "join-chain:win", "/keys", { theme: "light" }],
  ["cert-joinchain", "join-chain:win", "/certificate/20760"],
  ["peak-joinblocks", "join-blocks:win", "/setup/done"],
  ["peak-joinblocks-light", "join-blocks:win", "/setup/done", { theme: "light" }],
  ["home-joinblocks", "join-blocks:win", "/"],
  ["peak-joinheaders", "join-headers:win", "/setup/done"],
  ["home-joinheaders", "join-headers:win", "/"],
  ["keys-added", "added:win", "/keys"],
  ["home-added", "added:win", "/"],
  // rc.7 (UI-03): a Windows, a Mac and a Linux server in a data center
  // (+rack), each with its own file, checksum command and restart words;
  // and Linux's check, which is the holder's (UI-02).
  ["update-rack-win", "update-available+rack:win", "/update", { act: "openfolds" }],
  ["update-rack-mac", "update-available+rack:mac", "/update", { act: "openfolds" }],
  ["update-rack-linux", "update-available+rack:pi", "/update", { act: "openfolds" }],
  ["update-linux-check", "update-available:pi", "/update", { act: "openfolds" }],
  ["settings-rack-win", "empty+rack:win", "/settings", { act: "country,typegr,pickgr" }],
  // The same, as a patch over a Windows PC (rack mode in the status), so a
  // build from before +rack existed draws it too: UI-03's before and after.
  ["ui03-win-update", "update-available:win", "/update", { act: "openfolds", patch: { status: { mode: "rack" }, setup: { detected_mode: "rack" } } }],
  ["ui03-win-settings", "empty:win", "/settings", { act: "country,typegr,pickgr", patch: { status: { mode: "rack" }, setup: { detected_mode: "rack" } } }],
  // rc.7 (UI-01): the keyboard focus across redraws (S13).
  ["focus-switch", "final", "/settings", { focus: "switch" }],
  ["focus-field", "final", "/settings", { act: "addpeer", focus: "field" }],
  // rc.7 direction ("beautiful handling of Tor issues, automatically
  // work through different options, with good status and progress reports"):
  // the getting-ready and Tor states in order, with the fields a newer node
  // and its run/progress.json send (DIR above), over the fake's scenarios.
  ["dir-0-offline", "join-connecting", "/", { patch: DIR.offline }],
  ["dir-0-portal", "join-connecting", "/", { patch: DIR.portal }],
  ["dir-1-tor", "join-connecting", "/", { patch: DIR.tor }],
  ["dir-1-remembered", "join-connecting", "/", { patch: DIR.remembered }],
  ["dir-2-bridges", "torblocked", "/", { patch: DIR.bridges }],
  ["dir-2-bridges-welcome", "welcome-torblocked", "/setup/welcome", { patch: DIR.bridges }],
  ["dir-2-moat", "torblocked", "/", { patch: DIR.moat }],
  ["dir-3-bridge-ok", "join-connecting", "/", { patch: DIR.bridgeOk }],
  ["dir-4-failed", "torblocked", "/", { patch: DIR.failed }],
  ["dir-4-failed-confirm", "torblocked", "/", { patch: DIR.failed, act: "direct" }],
  ["dir-4-failed-welcome", "welcome-torblocked", "/setup/welcome", { patch: DIR.failed, act: "toropts" }],
  ["dir-5-ethereum", "join-connecting", "/", { patch: DIR.ethereum }],
  ["dir-6-peers", "join-connecting", "/", { patch: DIR.peers }],
  ["dir-7-history", "join-downloading", "/", { patch: DIR.history }],
  ["dir-8-ready", "ready", "/"],
  ["dir-9-elsewhere", "waiting", "/", { patch: DIR.elsewhere }],
  ["dir-9-elsewhere-history", "waiting", "/history", { patch: DIR.elsewhere }],
  // B145: a step at work says when it last moved; a restart
  // during the join is said on Today, the peak, Network and This computer.
  ["b145-blocks", "join-blocks:win", "/", { patch: B145(1204, "stopped") }],
  ["b145-blocks-peak", "join-blocks:win", "/setup/done", { patch: B145(1204, "failed") }],
  ["b145-blocks-network", "join-blocks:win", "/network", { patch: B145(1204, "stopped") }],
  ["b145-blocks-this", "join-blocks:win", "/this", { patch: B145(1204, "stopped") }],
  ["b145-download", "join-downloading", "/", { patch: { status: { data: { stage_since_unix: "now-400", moved_unix: "now-3" } } } }],
  // rc.8: the key seen on another computer, by what showed it,
  // asking first, and a server's command; a mixed install; the app's Show
  // the log and Report a problem from the page.
  ["elsewhere-vote", "waiting:win", "/", { patch: ELSEWHERE("VOTE") }],
  ["elsewhere-second", "waiting", "/", { patch: ELSEWHERE("SECOND_VOTE") }],
  ["elsewhere-peer", "waiting", "/", { patch: ELSEWHERE("PEER") }],
  ["elsewhere-confirm", "waiting:win", "/", { patch: ELSEWHERE("VOTE"), act: "resume" }],
  ["elsewhere-server", "waiting:win", "/", { patch: { ...ELSEWHERE("CERTIFICATE"), status: { ...ELSEWHERE("CERTIFICATE").status, mode: "rack" }, setup: { detected_mode: "rack" } } }],
  ["elsewhere-this", "waiting:win", "/this", { patch: ELSEWHERE("VOTE") }],
  // rc.11 (safety lane's SETTINGS): the node couldn't read its record of
  // which keys are stopped and paused signing itself; then a held NO_MESH
  // while the holder paused.
  ["home-paused-settings", "waiting", "/", { patch: { status: { signing_paused: true, paused_unix: "now-60", alerts: [SETTINGS_ALERT] }, alerts: [SETTINGS_ALERT] } }],
  ["home-paused-alert", "waiting", "/", { patch: { status: { signing_paused: true, paused_unix: "now-600", alerts: [NO_MESH_HELD] }, alerts: [NO_MESH_HELD] } }],
  // The safety lane's GRANT_CHANGED leads Today over a day signed, and
  // when none counts; History's row offers That was me.
  ["home-grant-changed", "final", "/", { patch: { status: { alerts: [GRANT_CHANGED_ALERT] }, alerts: [GRANT_CHANGED_ALERT] } }],
  ["home-grant-gone", "waiting", "/", { patch: { status: { alerts: [GRANT_GONE_ALERT] }, alerts: [GRANT_GONE_ALERT] } }],
  ["home-grant-twice", "final", "/", { patch: { status: { alerts: [GRANT_TWICE_ALERT] }, alerts: [GRANT_TWICE_ALERT] } }],
  ["home-grant-back-keys", "final", "/", { patch: { status: { alerts: [GRANT_BACK_KEYS_ALERT] }, alerts: [GRANT_BACK_KEYS_ALERT] } }],
  ["home-grant-removal", "final", "/", { patch: { status: { alerts: [GRANT_REMOVAL_ALERT] }, alerts: [GRANT_REMOVAL_ALERT] } }],
  ["home-grant-account", "final", "/", { patch: { status: { alerts: [GRANT_ACCOUNT_ALERT] }, alerts: [GRANT_ACCOUNT_ALERT] } }],
  ["home-grant-split", "final", "/", { patch: { status: { alerts: [GRANT_SPLIT_ALERT] }, alerts: [GRANT_SPLIT_ALERT] } }],
  ["home-grant-left", "final", "/", { patch: { status: { alerts: [GRANT_LEFT_ALERT] }, alerts: [GRANT_LEFT_ALERT] } }],
  ["history-grant-split", "final", "/history", { patch: { status: { alerts: [GRANT_SPLIT_ALERT] }, alerts: [GRANT_SPLIT_ALERT] } }],
  ["home-grant-back", "final", "/", { patch: { status: { alerts: [GRANT_BACK_ALERT] }, alerts: [GRANT_BACK_ALERT] } }],
  ["history-grant-changed", "final", "/history", { patch: { status: { alerts: [GRANT_CHANGED_ALERT] }, alerts: [GRANT_CHANGED_ALERT] } }],
  ["mixed-today-win", "final:win", "/", { patch: MIXED }],
  ["mixed-today-mac", "final", "/", { patch: MIXED }],
  ["mixed-network", "final:win", "/network", { patch: MIXED }],
  ["app-menu", "final:win", "/", { app: true, act: "menu" }],
  // rc.9: in the app's window at every width, the three are one press away
  ["app-more", "final:win", "/", { app: true, act: "more" }],
  ["app-more-light", "final:win", "/network", { app: true, act: "more", theme: "light" }],
  // rc.10: the release under the logo; the app's own (its login header)
  // and the service's when they differ; in the ≡ menu where the bar shows
  // the mark alone. appRelease "same": the service's own release.
  ["app-version", "final:win", "/", { app: true, appRelease: "same" }],
  ["app-version-light", "final:win", "/", { app: true, appRelease: "same", theme: "light" }],
  ["app-version-differs", "final:win", "/", { app: true, appRelease: "0.1.0-rc.11" }],
  ["app-version-differs-light", "final:win", "/", { app: true, appRelease: "0.1.0-rc.11", theme: "light" }],
  ["app-version-differs-menu", "final:win", "/", { app: true, appRelease: "0.1.0-rc.11", act: "menu" }],
  ["app-torfailed", "torblocked", "/", { app: true, patch: DIR.failed }],
  // B78: a data center's Network page, the members it reaches directly
  // named by their region (MemberMachine.place).
  ["network-rack-place", "window+small+rack:win", "/network"],
  ["network-rack-place-open", "window+small+rack:win", "/network", { act: "netopen" }],
  // Who sent this computer the history (rc.8): 6529's Bootstraps by
  // name, at home through Tor and in a data center by place.
  ["this-sources", "final:win", "/this", { act: "served" }],
  ["this-sources-rack", "final+rack:win", "/this", { act: "served" }],
  ["network-sources", "final:win", "/network", { act: "served" }],
  ["network-sources-rack", "window+small+rack:win", "/network", { act: "served" }],
  // B134: every time in UTC by default (the renders' machine is in Paris);
  // Settings › Appearance's switch, and the same screens with it on.
  ["settings-appearance", "final", "/settings#appearance"],
  ["settings-localtime", "final", "/settings#appearance", { localTime: true }],
  ["home-authorized-localtime", "authorized", "/", { localTime: true }],
  // rc.10, a tester: Keys › Add a computer signed on the laptop; this
  // computer holds the authorization (from tomorrow) and its page opens on
  // the Authorize step: it moves on, never asks to authorize again.
  // rc.10, a tester: one PC holding two keys (two presses of Make my key),
  // both in its first authorization at 50%: Keys calls both This computer's, each
  // with its own days; setup's Authorize drafts only the key shown.
  ["keys-twokeys", "final+twokeys:win", "/keys"],
  ["keys-twokeys-light", "final+twokeys:win", "/keys", { theme: "light" }],
  ["authorize-twokeys", "empty+twokeys:win", "/setup/authorize"],
  ["authorize-held", "authorized", "/setup/authorize"],
  ["authorize-held-light", "authorized", "/setup/authorize", { theme: "light" }],
  // rc.10: why an authorization doesn't count today, and from when
  // it does, as the node says it (KeyView.authorization_note).
  ["home-note-joined", "authorized", "/", { act: "openhow", patch: { status: { keys: { "[0]": { authorization_note: { why: "JOINED_AFTER_CUTOFF", wallet: WRONG, cutoff_day: "today-1", counts_from_day: "today+1" } } } } } }],
  ["home-note-notinaccount", "authorized", "/", { patch: { status: { keys: { "[0]": { standing: "NOT_COUNTED", counts_from_day: null, authorization_note: { why: "NOT_IN_ACCOUNT", wallet: WRONG } } } } } }],
  ["home-note-notinaccount-light", "authorized", "/", { theme: "light", patch: { status: { keys: { "[0]": { standing: "NOT_COUNTED", counts_from_day: null, authorization_note: { why: "NOT_IN_ACCOUNT", wallet: WRONG } } } } } }],
  ["home-note-full", "authorized", "/", { patch: { status: { keys: { "[0]": { standing: "NOT_COUNTED", counts_from_day: null, authorization_note: { why: "ACCOUNT_FULL", wallet: WRONG, account_wallets: 4 } } } } } }],
  ["home-note-replaced", "authorized", "/", { patch: { status: { keys: { "[0]": { standing: "NOT_COUNTED", counts_from_day: null, authorization_note: { why: "REPLACED", wallet: WRONG } } } } } }],
  ["keys-note-notinaccount", "authorized", "/keys", { patch: { status: { keys: { "[0]": { standing: "NOT_COUNTED", counts_from_day: null, authorization_note: { why: "NOT_IN_ACCOUNT", wallet: WRONG } } } } } }],
  // B133: after authorizing, This computer says what Today says.
  ["this-authorized", "authorized", "/this"],
  // rc.8: the validators first on Network, the first 10 by weight,
  // then all of them; 240 accounts.
  // rc.9: one card per account, the holder's four validators on a tree's
  // line under it.
  ["network-cards", "final", "/network", { patch: CARDS_PATCH }],
  ["network-cards-light", "final", "/network", { theme: "light", patch: CARDS_PATCH }],
  ["network-cards-all", "final", "/network", { act: "showall", patch: CARDS_PATCH }],
  ["network-runs", "final", "/network", { patch: RUNS_PATCH }],
  ["network-runs-light", "final", "/network", { theme: "light", patch: RUNS_PATCH }],
  // rc.9 (D168): the day before signed TDH starts, Today's quiet line,
  // and the past-days How?s before and after that day.
  ["home-switch-window", "window", "/", { patch: { status: { network: { signed_tdh_from: "today+1" } } } }],
  ["home-switch-final", "final", "/", { patch: { status: { network: { signed_tdh_from: "today+1" } } } }],
  ["home-switch-sending", "sending", "/", { patch: { status: { network: { signed_tdh_from: "today+1" } } } }],
  ["home-switch-joinblocks", "join-blocks:win", "/", { patch: { status: { network: { signed_tdh_from: "today+1" } } } }],
  ["home-switch-light", "final", "/", { theme: "light", patch: { status: { network: { signed_tdh_from: "today+1" } } } }],
  ["history-switch-before", "final", "/history", { patch: { status: { network: { signed_tdh_from: "today+1" } } } }],
  // On chain 2 (a fake node after its first chain-2 start): no day before
  // Sun 8 Nov, the network's first day that day.
  ["history-chain2", "final+chain2", "/history"],
  ["history-chain2-light", "final+chain2", "/history", { theme: "light" }],
  ["home-chain2", "final+chain2", "/"],
  ["network-chain2", "final+chain2", "/network"],
  ["keys-chain2", "final+chain2", "/keys"],
  ["this-chain2", "final+chain2", "/this"],
  ["history-switch-after", "final", "/history", { patch: { status: { network: { signed_tdh_from: "today-6" } } } }],
  ["history-switch-after-light", "final", "/history", { theme: "light", patch: { status: { network: { signed_tdh_from: "today-6" } } } }],
  ["network-switch-before", "final", "/network", { patch: { status: { network: { signed_tdh_from: "today+1" } } } }],
  ["network-switch-after", "final", "/network", { patch: { status: { network: { signed_tdh_from: "today-6" } } } }],
  ["cert-switch-chain1", "final", "/certificate/20764", { patch: { status: { network: { signed_tdh_from: 20765 } } } }],
  ["cert-switch-dayone", "final", "/certificate/20765", { patch: { status: { network: { signed_tdh_from: 20765 } } } }],
  ["cert-switch-chain1-open", "final", "/certificate/20764", { act: "openfolds", patch: { status: { network: { signed_tdh_from: 20765 } } } }],
  ["cert-switch-dayone-open", "final", "/certificate/20765", { act: "openfolds", patch: { status: { network: { signed_tdh_from: 20765 } } } }],
  ["network-switch-after-open", "final", "/network", { act: "openfolds", patch: { status: { network: { signed_tdh_from: "today-6" } } } }],
  ["network-many", "final", "/network", { patch: { network: { members: MANY } } }],
  ["network-many-all", "final", "/network", { act: "showall", patch: { network: { members: MANY } } }],
  ["network-tomorrow", "final", "/network"],
  ["network-tomorrow-many", "final", "/network", { act: "tomorrow", patch: { network: { members: MANY } } }],
  // A bridge line Tor cannot use needs the holder: the pill says so.
  ["home-bridgeline", "final", "/", { patch: { status: { alerts: [{ id: "bl1", code: "BRIDGE_LINE", level: "AL2", message: "Tor skips a bridge line it cannot use", raised_unix: 0, acknowledged: false }] } } }],
  ["help-day-localtime", "final", "/help/day", { localTime: true }],
  ["dir-10-settings", "final", "/settings#privacy", { patch: DIR.settings }],
  ["dir-10-settings-direct", "final", "/settings#privacy", { patch: DIR.settingsDirect }],
  // rc.7 (B118): the page-first fields as the fake node fills them, no
  // patch: connecting to Tor, blocked and still trying, every way failed,
  // no internet, and the Ethereum servers asked. Today's Tor screens on a
  // day not signed yet: a day already signed stays its own state when Tor
  // drops later (rc.11 LB3), its Tor in the machine's lines.
  ["tor-wait", "join-connecting+torwait", "/"],
  ["tor-stuck", "waiting+torstuck", "/"],
  ["tor-failed", "waiting+torfailed", "/"],
  // B119: on a network where the holder chose Connect without Tor.
  ["tor-notor", "final+notor", "/"],
  ["tor-notor-settings", "final+notor", "/settings"],
  ["tor-offline", "join-connecting+offline", "/"],
  ["eth-ask", "join-connecting+ethask", "/"],
  ["welcome-torstuck", "welcome+torstuck", "/setup/welcome"],
  // rc.13: this computer's proxy offered, and the proxy for Tor not
  // answering, on Today, Welcome and Settings › Privacy.
  ["tor-proxy", "waiting+torproxy", "/"],
  ["tor-proxydown", "waiting+torproxydown", "/"],
  ["welcome-torproxydown", "welcome+torproxydown", "/setup/welcome"],
  ["settings-torproxy", "final+torproxy", "/settings"],
  // rc.8 (B119): a node that offers Connect without Tor on this network
  // (tor.without_tor_here false): the three options, each in one line.
  ["tor-stuck-direct", "waiting+torstuck", "/", { patch: { status: { tor: { without_tor_here: false } } } }],
  ["tor-failed-direct", "waiting+torfailed", "/", { patch: { status: { tor: { without_tor_here: false } } } }],
  // rc.10: the Tor report. Failed is past the 10 minutes, so the status
  // carries the node's own; Stuck is not yet, so one press makes one; and
  // Settings › Privacy's.
  ["tor-failed-report", "waiting+torfailed", "/", { act: "torreport" }],
  ["tor-failed-report-light", "waiting+torfailed", "/", { act: "torreport", theme: "light" }],
  ["tor-stuck-report", "waiting+torstuck", "/", { act: "torreport,maketor" }],
  ["settings-torreport", "final+torstuck", "/settings", { act: "maketor" }],
  ["settings-torreport-light", "final+torstuck", "/settings", { act: "maketor", theme: "light" }],
  ["welcome-torstuck-direct", "welcome+torstuck", "/setup/welcome", { patch: { status: { tor: { without_tor_here: false } } } }],
];

// What each view must say (the copy of UI-SPEC §5, from the fake's data).
const EXPECT = {
  "home-paused-settings": "Resume once they look right.", "home-paused-alert": "See what needs you",
  "home-grant-changed": "That was me", "home-grant-gone": "No authorization counts from", "history-grant-changed": "That was me", "home-grant-back": "An earlier authorization counts again.", "home-grant-split": "This computer's key counts for the first.", "home-grant-removal": "No authorization counts for the first.", "home-grant-account": "This is the account of wallets", "home-grant-left": "It is now wallets", "history-grant-split": "Your account split. One has wallets", "home-grant-back-keys": "It adds key 9f3a2c71 and removes this computer's key.", "home-grant-twice": "See every change",
  // rc.10: on your phone.
  "phone-address": "Your wallet's address, from your phone", "phone-address-none": "Your wallet's address, from your phone", "app-phone-address": "Your wallet's address, from your phone",
  "phone-review": "Scan with your phone, sign there, then paste the signature here.", "phone-badsig": "A signature is 0x and 130 characters.",
  "phone-signed": "You're a validator.", "app-phone-review": "Scan with your phone, sign there, then paste the signature here.",
  "app-phone-review-light": "Scan with your phone, sign there, then paste the signature here.", "grant-add-phone": "Scan with your phone, sign there, then paste the signature here.",
  // B134: UTC alone by default; the local form only with the switch on.
  "settings-appearance": "Off by default, so a screenshot doesn't show your time zone.", "settings-localtime": "Show this computer's time",
  "home-authorized-localtime": "your time (00:15 UTC)", "help-day-localtime": "your time (19:00 UTC)",
  "welcome-default": "Use this computer to help run the 6529 network.", "welcome-datacenter": "Use this server to help run the 6529 network.", "welcome-default-win": "Use this computer to help run the 6529 network.",
  "welcome-dcauto": "It chose this by itself, since this is a cloud server.", "welcome-dcoffer": "This computer's address is in Hetzner's data center.",
  "this-dcauto": "It chose this by itself, since this is a cloud server.", "this-dcoffer": "This computer's address is in Hetzner's data center.",
  "welcome-tightmem": "This server's memory is nearly full at its daily peak.", "this-tightmem": "4 GB, daily peak 3.5 GB",
  "welcome-default-pi": "Use this computer to help run the 6529 network.", "welcome-torblocked": "Tor can't get through on this network yet.", "password-empty": "Make this computer's key.", "password-made": "This computer has its validator key.",
  "password-made-win": "File History and OneDrive are fine.", "wallet-connect": "Your phone", "wallet-review": "Open MetaMask to sign",
  "wallet-signing": "Waiting for MetaMask", "wallet-rejected": "You cancelled in MetaMask. Nothing was signed.", "wallet-wrongacct": "Try a wallet in your account.",
  "wallet-nowallet": "No wallet in this browser", "wallet-signed": "You're a validator.", "peak-default": "So far 7 computers, yours among them, are set up for the network's first day.",
  "peak-later": "You're a validator from", "home-empty": "Authorize your key to start signing.", "home-launch": "Waiting for the network's first day.", "network-launch": "Day one starts",
  "home-netfirst": "Day one is agreed.", "home-syncing": "Getting ready to sign.", "home-ready": "Your first signature is on", "moment-default": "is final, with your signature.",
  "home-waiting": "Waiting for Ethereum.", "home-computing": "Computing Sat 14 Nov's TDH.", "home-sending": "This computer signed Sat 14 Nov's result.", "home-window": "Sat 14 Nov is being signed.",
  "home-final": "Sat 14 Nov is agreed.", "home-update": "Sat 21 Nov is agreed.", "card-default": "I helped check everyone's TDH on 6529.",
  "home-missed": "This computer didn't sign Thu 5 Nov.", "home-error": "This computer didn't sign today.", "home-differs": "Agreed on a result this computer didn't sign.",
  "home-torblocked": "Tor is blocked on this network.", "home-excluded": "isn't counted until",
  "home-wrongnet": "Test network “local”", "cert-window": "Not agreed yet", "cert-final": "29 accounts signed today's result.",
  "network-default": "Sat 14 Nov is agreed.", "network-early": "5 accounts signed the same result.", "home-join-connecting": "Connecting", "home-join-reported": "Two validators this computer reached report it.", "home-solo": "Agreed",
  "network-join-connecting": "Connecting to the network.", "network-join-reported": "Day one is agreed, as reported.", "network-solo": "Day one is agreed.", "keys-default": "signs for your account.", "keys-rotate": "d07e51a9",
  "keys-revoke": "Stop your keys.", "keys-add": "Add a computer.", "keys-how": "Your validator key.", "keys-split": "Your account's keys", "keys-split-edit": "Review and sign",
  "keys-add-paste": "Add this key", "keys-dayone": "Why that day", "keys-rotate-other": "Use this computer for a different 6529 account.",
 "grant-add": "4c1b77e0", "grant-revoke": "no key signs for your account",
  "grant-done": "sign from", "grant-add-review": "Adjust shares", "grant-revoke-done": "keys stop signing on", "history-default": "What your validator did each day.", "history-alerts": "needs you", "settings-default": "This computer's validator.",
  "settings-bridges": "Paste the lines the bridge page gave you", "settings-bridges-light": "Paste the lines the bridge page gave you", "settings-bridges-url": "That's the address of the page that gives bridge lines", "settings-bridges-url-light": "That's the address of the page that gives bridge lines", "settings-bridges-skipped": "Tor skips a bridge line it can't use.", "settings-bridges-skipped-light": "Tor skips a bridge line it can't use.",
  "settings-access": "Open this page from your phone", "update-default": "When a newer one is out, this page says so.",
  "settings-peers": "Paste the address you were sent", "settings-peers-bad": "That isn't a validator's address.",
  "settings-peers-added": "Added. Connecting to it now.", "settings-peers-twolines": "Connecting…", "settings-peers-name": "Use up to 64 characters",
  "settings-peers-link": "Paste the address you were sent", "settings-peers-wait": "Connected to 6 validators",
  "settings-peerlink": "Paste the address you were sent",
  "welcome-nocountry-win": "Its country wasn't found.", "settings-nocountry": "home (no continent yet)", "settings-country": "Europe · GR", "settings-country-saved": "Greece from the next start",
  "settings-servers": "Older Ethereum data",
  "leave-default": "Pause, stop your keys or uninstall.", "leave-uninstall": "Uninstall in two steps.", "help-default": "Your validator does two jobs.", "home-menu": "Sat 14 Nov is agreed.", "setup-menu": "Make this computer's key.", "home-final-pi": "This computer",
  "home-authorized": "Authorized. It starts signing", "home-authorized-test": "Authorized. It starts signing", "home-nopeers": "Add a validator's address", "welcome-test": "Test network “local”",
  "password-test": "Test network “local”", "wallet-unknown": "Can't check this wallet yet.", "home-final-test": "Test network “local”", "card-test": "I helped check a practice day",
  "cert-final-test": "Test network “local”", "peak-test": "Test network “local”",
  "wallet-review-test": "Open MetaMask to sign", "cert-launch": "Day one isn't signed yet.", "history-launch": "Network\nbegan",
  "peak-join-connecting": "of 8 steps done", "peak-join-reported": "of 8 steps done", "peak-join-downloading": "40%",
  "home-join-downloading": "40%",
  "keys-authorized": "signs tomorrow, Sun 15 Nov, at about",
  "settings-where-win": "Where it lives", "help-win": "Do I need a terminal?",
  "this-default": "Pause signing", "this-join-reported-win": "This computer runs the validator.",
  "update-current": "You're on the newest release.", "update-available": "0.1.1 is available.", "update-available-win": "Check the download (optional, needs PowerShell)",
  "update-available-pi": "Check the download (needs a terminal)", "update-urgent": "0.1.1 is an urgent update.", "update-unsafe": "is listed as unsafe.",
  "update-failed": "Couldn't check for updates.", "update-off": "The check of 6529.io is off.", "update-checknow": "Checked just now. 0.1.1 is an urgent update.",
  "home-update-available": "0.1.1 is available", "home-update-available-menu": "0.1.1 is available", "home-update-urgent": "0.1.1 is an urgent update.",
  "home-update-unsafe": "is listed as unsafe.", "history-update-unsafe": "is listed as unsafe.", "network-update-urgent": "0.1.1 is an urgent update.",
  "settings-update": "Check for new releases",
  "app-authorize": "Sign in your browser", "app-authorize-opened": "Finish in your browser.", "app-authorize-ways": "Save the message", "app-grant-add": "Keys opens in your default browser.",
  "wallet-connect-win": "Other ways to sign", "wallet-nowallet-win": "No wallet in this browser",
  "peak-paused": "Signing is paused. This computer signs nothing until you resume.", "peak-paused-ready": "Signing is paused.", "peak-default-win": "Nothing to do.", "peak-ready-win": "You're a validator from",
  "home-paused": "Signing is paused.", "this-paused": "Signing is paused.",
  "help-start": "What does my validator do?", "help-day": "When does it sign?", "help-chain": "What is the 6529 chain?", "help-awards": "How do I earn awards?",
  "help-keys": "What is the validator key?", "help-privacy": "What leaves my computer?", "help-problems": "What does an alert mean?", "help-glossary": "Chain's validator list",
  "help-default-light": "A day on your validator", "help-chain-light": "What is the 6529 chain?", "help-glossary-light": "Chain's validator list",
  "help-certificate-moved": "When is a day agreed?", "help-problems-win": "restart this computer, which starts it again",
  "network-small": "This computer knows 6 validators from 3 accounts.", "network-small-open": "Its own Ethereum node", "network-single": "This computer knows 3 validators from 1 account.",
  "network-joiner": "the newest day it has checked", "network-joiner-blind": "lists each account and validator once it has checked a day",
  "peak-joinchain": "Yesterday is the network's newest agreed day.", "home-joinchain": "Why that day", "keys-joinchain": "Data center · Germany",
  "update-now": "Update now", "update-now-win": "You choose when it installs.", "update-now-browser": "Update now",
  "home-update-auto": "Updated to", "home-update-auto-light": "Updated to", "home-update-auto-back": "didn't run properly",
  "settings-update-auto": "Install updates automatically", "update-auto-waiting": "by itself at about", "update-auto-ready": "It installs once the day's vote is sent.",
  "update-auto-off": "Automatic updates are off",
  "update-downloading": "Downloading…", "update-dl-failed": "Not downloaded: 6529.io could not be reached",
  "update-ready": "0.1.1 is ready to install.", "update-ready-win": "Windows asks for permission, then the installer opens.",
  "update-ready-browser": "Open the 6529 Validator app on this computer to install it.", "update-ready-pi": "sudo apt install --reinstall /var/lib/6529-validator/run/update/6529-validator_0.1.1_arm64.deb",
  "update-ready-vote": "Install after today's vote", "update-ready-waiting": "Installs once today's vote is out.", "update-installing": "Installing…",
  "update-install-refused": "The installer has no signature, so it wasn't opened.", "update-goback": "Go back to 0.1.0-rc.4", "update-opened-win": "The installer is open.",
  "update-rack-win": "certutil -hashfile", "update-rack-mac": "shasum -a 256", "update-rack-linux": "sha256sum 6529-validator_0.1.1_",
  "update-linux-check": "Linux doesn't check who made the package",
  "tor-wait": "Connecting to Tor: 40%", "tor-stuck": "Every connection to Tor timed out.", "tor-failed": "Trying again in 4 min",
  "tor-offline": "No internet connection.", "eth-ask": "2 of 4 tried", "welcome-torstuck": "Tor can't get through on this network yet.", "ui03-win-update": "certutil -hashfile", "ui03-win-settings": "right-click 6529 Validator service", "settings-rack-win": "right-click 6529 Validator service",
  "focus-switch": "This computer's validator.", "focus-field": "Paste the address you were sent",
  "cert-joinchain": "Checked on this computer.", "peak-joinblocks": "Ethereum blocks", "home-joinblocks": "minutes left", "keys-added": "Home · Europe", "home-added": "Why that day",
};

// Steps a person takes after the page draws.
const STEP = {
  torstart: `(() => { const b = [...document.querySelectorAll(".tspeedbox button")].find((x) => /Test Tor speed|Test again/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  ringnext: `(() => { const v = document.querySelector(".ring svg"); if (!v) return false; v.focus(); v.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true })); return true; })()`,
  ringthin: `(() => { const v = document.querySelector(".ring svg"); const b = v && v.querySelector("[data-run]"); if (!b) return false; b.dispatchEvent(new MouseEvent("click", { bubbles: true })); return true; })()`,
  ringall: `(() => { const b = document.querySelector("p.ringlinks button.ringall"); if (b) b.click(); return !!b; })()`,
  type: `(() => { const set = (id, v) => { const i = document.getElementById(id); i.focus(); i.value = v; i.dispatchEvent(new Event("input", { bubbles: true })); };
    set("pw1", "copper lantern quietly"); set("pw2", "copper lantern quietly"); return true; })()`,
  connect: `(() => { const b = [...document.querySelectorAll("button.wallet")].find((x) => /MetaMask/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  sign: `(() => { const b = [...document.querySelectorAll("button.btn")].find((x) => /to sign|Continue to your wallet/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  another: `(() => { const b = [...document.querySelectorAll("button")].find((x) => /Other ways to sign|another place|Another way|Elsewhere/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  newkey: `(() => { const b = [...document.querySelectorAll("button.btn")].find((x) => /Make the new key/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  opensign: `(() => { const b = [...document.querySelectorAll("button.btn")].find((x) => /to sign|Continue to your wallet/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  netopen: `(() => { const b = [...document.querySelectorAll("button.mopen")].slice(0, 1); b.forEach((x) => x.click()); const f = document.querySelector("details.netfold"); if (f) f.open = true; return b.length > 0; })()`,
  menu: `(() => { const b = document.querySelector(".menubtn"); if (b && b.offsetParent) b.click(); return !!b; })()`,
  // ≡ on every bar (9 Nov 2026): the app's items are in its list at every width
  more: `(() => { const b = document.querySelector(".menubtn"); if (b && b.offsetParent) b.click(); return !!b; })()`,
  // The app's "Sign in your browser": the press as the window takes it,
  // without opening a tab here (the app hands the link to the default
  // browser; its own test follows it, crates/app).
  browser: `(() => { const a = document.getElementById("signbrowser"); if (!a || !/[?&]token=/.test(a.href)) return false; a.addEventListener("click", (e) => e.preventDefault(), { once: true }); a.click(); return true; })()`,
  // Every way on the wallet step opened: the device form and the terminal.
  openways: `(() => { const d = [...document.querySelectorAll(".wayscard details.ways")]; d.forEach((x) => { x.open = true; }); return d.length === 2; })()`,
  openhow: `(() => { const d = [...document.querySelectorAll("main details.how")]; d.forEach((x) => { x.open = true; }); return d.length > 0; })()`,
  // Every fold of the page opened (the Update page's install and check folds).
  tomorrow: `(() => { const b = [...document.querySelectorAll("main .vday button")].find((x) => x.textContent === "Tomorrow"); if (b) b.click(); return !!b; })()`,
  showall: `(() => { const b = document.querySelector("main .vmore button"); if (b) b.click(); return !!b; })()`,
  served: `(() => { const d = [...document.querySelectorAll("main details.servedcard, main details.netfold, main details.wherefold")]; d.forEach((x) => { x.open = true; }); return d.length > 0; })()`,
  openfolds: `(() => { const d = [...document.querySelectorAll("main details")]; d.forEach((x) => { x.open = true; }); return d.length > 0; })()`,
  // rc.10: the wallet on the phone, its address pasted and Continue.
  phone: `(async () => { const o = [...document.querySelectorAll("button")].find((x) => /^(Your phone|Use your phone)$/.test(x.textContent.trim())); if (!o) return false; o.click();
    await new Promise((r) => setTimeout(r, 300)); const i = document.getElementById("phoneaddr"); if (!i) return false; i.focus(); i.value = "${ACCOUNT}"; i.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll(".phoneform button.btn")].find((x) => /Continue/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  // the box for the address open, nothing typed yet
  phoneopen: `(() => { const o = [...document.querySelectorAll("button")].find((x) => /^(Your phone|Use your phone)$/.test(x.textContent.trim())); if (o) o.click(); return !!o; })()`,
  phonepaste: `(() => { const t = document.getElementById("phonesig"); if (!t) return false; t.value = "0x" + "1b".repeat(65); t.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll(".phonesign button.btn")].find((x) => /Send the signature/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  phonebad: `(() => { const t = document.getElementById("phonesig"); if (!t) return false; t.value = "0x1b1b"; t.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll(".phonesign button.btn")].find((x) => /Send the signature/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  splitphone: `(() => { const b = [...document.querySelectorAll("button.btn")].find((x) => /Continue to your phone/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  splitgo: `(() => { const b = [...document.querySelectorAll("button.btn")].find((x) => /Continue to MetaMask/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  editsplit: `(() => { const b = [...document.querySelectorAll("button.btn")].find((x) => /Change shares/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  pastecode: `(() => { const t = document.getElementById("keycode-add"); if (!t) return false; t.value = JSON.stringify({ pubkey: "0x" + "c4".repeat(44) + "4c1b77e0", pop: "0x" + "ab".repeat(96), account: "${ACCOUNT}" }); t.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll("button.btn")].find((x) => /Add this key/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  bridges: `(() => { const b = [...document.querySelectorAll("button")].find((x) => /Add bridges/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  // B139: the bridge page's address typed into the box, as a tester pasted it.
  bridgeurl: `(() => { const t = document.getElementById("bridgelines"); if (!t) return false; t.focus(); t.value = "bridges.torproject.org/bridges?transport=vanilla"; t.dispatchEvent(new Event("input", { bubbles: true })); return !!document.querySelector("#bridgecheck .fielderr"); })()`,
  // "Connect without Tor on this network", which asks first.
  direct: `(() => { const b = [...document.querySelectorAll("button")].find((x) => /Connect without Tor on this network/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  resume: `(() => { const b = [...document.querySelectorAll("button")].find((x) => /^Sign again here$/.test(x.textContent.trim())); if (b) b.click(); return !!b; })()`,
  // a figure of What TDH is on screen, and its controls moved
  figarea: `(() => { const f = document.getElementById("fig-area"); if (!f) return false; const y = f.getBoundingClientRect().top + window.scrollY - 72; window.scrollTo(0, y); return true; })()`,
  figboost: `(() => { const f = document.getElementById("fig-area"); const b = f && f.querySelector("[data-k=boost]"); const d = f && f.querySelector("[data-k=days]"); if (!b || !d) return false; b.value = "180"; d.value = "300"; b.dispatchEvent(new Event("change", { bubbles: true })); d.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`,
  figsell: `(() => { const b = document.querySelector("#fig-area [data-k=sell]"); if (b) b.click(); return !!b; })()`,
  figfirst: `(() => { const f = document.getElementById("fig-first"); if (!f) return false; const y = f.getBoundingClientRect().top + window.scrollY - 72; window.scrollTo(0, y); return true; })()`,
  figguess: `(() => { const b = document.querySelector('#fig-first [data-guess="A minute later"]'); if (b) b.click(); const f = document.getElementById("fig-first"); if (f) window.scrollTo(0, f.querySelector(".answer").getBoundingClientRect().top + window.scrollY - 160); return !!b; })()`,
  figlate: `(() => { const r = document.querySelector('#fig-first [data-k=at][value="b"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figbq: `(() => { const f = document.getElementById("fig-boost"); if (!f) return false; window.scrollTo(0, f.getBoundingClientRect().top + window.scrollY - 72); return true; })()`,
  figbguess: `(() => { const b = document.querySelector('#fig-boost [data-guess="Yes, a little"]'); if (b) b.click(); const f = document.getElementById("fig-boost"); if (f) window.scrollTo(0, f.querySelector(".answer").getBoundingClientRect().top + window.scrollY - 160); return !!b; })()`,
  figbmax: `(() => { const f = document.getElementById("fig-boost"); const s = f && f.querySelector("[data-k=sets]"); if (!s) return false; s.value = "33"; s.dispatchEvent(new Event("change", { bubbles: true })); const up = f.querySelector('.step[data-k=g] [data-d="1"]'); for (let i = 0; i < 5; i++) up.click(); return f.querySelector("[data-o=g]").textContent === "6"; })()`,
  figbfirst: `(() => { const f = document.getElementById("fig-boost"); if (!f) return false; const s1 = f.querySelector("[data-k=s1]"); s1.checked = false; s1.dispatchEvent(new Event("change", { bubbles: true })); for (const k of ["g13", "m4"]) { const c = f.querySelector("[data-k=" + k + "]"); c.checked = true; c.dispatchEvent(new Event("change", { bubbles: true })); } return !f.querySelector("[data-k=g13]").disabled && f.querySelector("[data-o=s]").textContent === "1"; })()`,
  figmv: `(() => { const f = document.getElementById("fig-moves"); if (!f) return false; window.scrollTo(0, f.getBoundingClientRect().top + window.scrollY - 72); return true; })()`,
  figmvsell: `(() => { const r = document.querySelector('#fig-moves [data-k=mv][value="sell"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figmvmove: `(() => { const r = document.querySelector('#fig-moves [data-k=mv][value="move"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figmvboth: `(() => { const r = document.querySelector('#fig-moves [data-k=mv][value="both"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figlk: `(() => { const f = document.getElementById("fig-link"); if (!f) return false; window.scrollTo(0, f.getBoundingClientRect().top + window.scrollY - 72); return true; })()`,
  figlklinked: `(() => { const r = document.querySelector('#fig-link [data-k=lk][value="linked"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figgr: `(() => { const f = document.getElementById("fig-groups"); if (!f) return false; window.scrollTo(0, f.getBoundingClientRect().top + window.scrollY - 72); return true; })()`,
  figgrmissing: `(() => { const s = document.querySelector("#fig-groups [data-k=case]"); if (!s) return false; s.value = "missing"; s.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figgroldfour: `(() => { const s = document.querySelector("#fig-groups [data-k=case]"); if (!s) return false; s.value = "oldfour"; s.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figgradd: `(() => { const s = document.querySelector("#fig-groups [data-k=case]"); if (!s) return false; s.value = "add"; s.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figgrfive: `(() => { const s = document.querySelector("#fig-groups [data-k=case]"); if (!s) return false; s.value = "five"; s.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figgrnext: `(() => { const b = document.querySelector("#fig-groups [data-k=next]"); if (b) b.click(); return !!b && !b.hidden; })()`,
  figcalc: `(() => { const f = document.getElementById("fig-calc"); if (!f) return false; window.scrollTo(0, f.getBoundingClientRect().top + window.scrollY - 72); return true; })()`,
  figcalcgm: `(() => { const f = document.getElementById("fig-calc"); if (!f) return false; const e = f.querySelector("[data-k=ed]"), b = f.querySelector("[data-k=beta]"); e.value = "3941"; b.value = "180"; e.dispatchEvent(new Event("change", { bubbles: true })); b.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figcalcmany: `(() => { const f = document.getElementById("fig-calc"); if (!f) return false; const up = f.querySelector('.step[data-k=n] [data-d="1"]'); up.click(); up.click(); const d = f.querySelector("[data-k=d]"), b = f.querySelector("[data-k=beta]"); d.value = "365"; b.value = "204"; d.dispatchEvent(new Event("input", { bubbles: true })); b.dispatchEvent(new Event("change", { bubbles: true })); return f.querySelector("[data-o=n]").textContent === "3"; })()`,
  figcv: `(() => { const f = document.getElementById("fig-curve"); if (!f) return false; window.scrollTo(0, f.getBoundingClientRect().top + window.scrollY - 72); return true; })()`,
  figcvfirst: `(() => { const r = document.querySelector('#fig-curve [data-k=ed][value="1000"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figcvmint: `(() => { const b = document.querySelector("#fig-curve [data-k=minting]"); if (b) b.click(); return !!b; })()`,
  figwhy: `(() => { const f = document.getElementById("fig-why"); if (!f) return false; window.scrollTo(0, f.getBoundingClientRect().top + window.scrollY - 72); return true; })()`,
  figwhymoved: `(() => { const r = document.querySelector('#fig-why [data-k=why][value="moved"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figwhynew: `(() => { const r = document.querySelector('#fig-why [data-k=why][value="newcard"]'); if (!r) return false; r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
  figwhyfaq: `(() => { const d = document.querySelectorAll("#fig-why details.faq"); if (d.length < 3) return false; d[2].open = true; const f = document.getElementById("fig-why"); window.scrollTo(0, f.querySelector(".faqs").getBoundingClientRect().top + window.scrollY - 200); return true; })()`,
  figfirstsell: `(() => { const b = document.querySelector("#fig-first [data-k=sell]"); if (b) b.click(); return !!b; })()`,
  // the algorithm's section 4 and its summary in plain English, on screen
  tdhsum: `(() => { const a = document.querySelector('[aria-label="Section 4 in plain English"]'); const h = document.getElementById("s4-h"); if (!a || !h) return false; const y = a.getBoundingClientRect().bottom + window.scrollY - window.innerHeight + 48; document.scrollingElement.scrollTop = y; window.scrollTo(0, y); return true; })()`,
  toropts: `(() => { const d = document.querySelector("details[data-key=toropts]"); if (d) d.open = true; return !!d; })()`,
  // rc.10: the Tor report's fold opened, and one made by a press
  torreport: `(() => { const d = document.querySelector("details[data-key=torreport]"); if (d) d.open = true; return !!d; })()`,
  maketor: `(() => { const b = [...document.querySelectorAll("main button")].find((x) => /^Make (the|a) report$/.test(x.textContent.trim())); if (b) b.click(); return !!b; })()`,
  // "Save as image": the PNG is made on this machine; record it instead of downloading
  savecard: `(() => { window.__png = null; window.__pngBlob = null; const mk = URL.createObjectURL; URL.createObjectURL = (b) => { window.__pngBlob = b; return mk.call(URL, b); }; const orig = HTMLAnchorElement.prototype.click; HTMLAnchorElement.prototype.click = function () { if (this.download) { window.__png = this.href; return; } return orig.call(this); };
    const b = [...document.querySelectorAll("button.btn")].find((x) => /Save as image/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  // rc.10: the card saves through a blob: URL of the page's own origin
  // (the app's window saves nothing else); read back here as a data URL
  // to keep the file beside the pictures.
  pngok: `(async () => { const u = window.__png; if (typeof u !== "string" || !u.startsWith("blob:" + location.origin + "/")) return false; const b = window.__pngBlob; if (!b) return false; window.__pngData = await new Promise((r) => { const f = new FileReader(); f.onload = () => r(f.result); f.readAsDataURL(b); }); return b.type === "image/png" && b.size > 15000; })()`,
  country: `(() => { const b = [...document.querySelectorAll("button")].find((x) => /^(Pick your country|Change)$/.test(x.textContent.trim())); if (b) b.click(); return !!b; })()`,
  typegr: `(() => { const i = document.getElementById("countryq"); if (!i) return false; i.value = "gre"; i.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`,
  pickgr: `(() => { const b = document.querySelector('button[aria-label="Choose Greece"]'); if (b) b.click(); return !!b; })()`,
  // the folded list of servers opened, then the editor (language round 3)
  ownservers: `(() => { document.querySelectorAll("details.srvfold").forEach((d) => { d.open = true; }); const b = [...document.querySelectorAll("button")].find((x) => /Use my own servers/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  // The Update page's "Check now"; Settings' "Check for new releases" switch.
  checknow: `(() => { const b = [...document.querySelectorAll("button.btn")].find((x) => /Check now/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  updatetoggle: `(() => { const b = document.querySelector("#update-check button[role=switch]"); if (b) b.click(); return !!b; })()`,
  addpeer: `(() => { const b = [...document.querySelectorAll("button")].find((x) => /Add a peer/.test(x.textContent)); if (b) b.click(); return !!b; })()`,
  badpeer: `(() => { const i = document.getElementById("peeraddr"); if (!i) return false; i.value = "hello"; i.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll("button.btn")].find((x) => x.textContent.trim() === "Add peer"); if (b) b.click(); return !!b; })()`,
  // A name the validator can't keep: its error under the name field.
  badname: `(() => { const i = document.getElementById("peeraddr"), n = document.getElementById("peername"); if (!i || !n) return false;
    i.value = "/ip4/198.51.100.7/tcp/6530/p2p/12D3KooWExamp1eFakeNodeOnlyPeerD"; i.dispatchEvent(new Event("input", { bubbles: true }));
    n.value = "x".repeat(65); n.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll("button.btn")].find((x) => x.textContent.trim() === "Add peer"); if (b) b.click(); return !!b && !!document.getElementById("peernameerr"); })()`,
  // A new peer ID each time: the fake keeps its list across widths.
  goodpeer: `(() => { const i = document.getElementById("peeraddr"), n = document.getElementById("peername"); if (!i || !n) return false;
    i.value = "/ip4/198.51.100.7/tcp/6530/p2p/12D3KooWExamp1eFakeNodeOnlyPeerC" + Date.now(); i.dispatchEvent(new Event("input", { bubbles: true }));
    n.value = "a friend's validator"; n.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll("button.btn")].find((x) => x.textContent.trim() === "Add peer"); if (b) b.click(); return !!b; })()`,
  twolines: `(() => { const i = document.getElementById("peeraddr"); if (!i) return false; const id = "12D3KooWExamp1eFakeNodeOnlyPeerE" + Date.now();
    i.value = "/onion3/" + "c".repeat(56) + ":6529/p2p/" + id + "\\n/ip4/127.0.0.1/tcp/47001/p2p/" + id; i.dispatchEvent(new Event("input", { bubbles: true }));
    const b = [...document.querySelectorAll("button.btn")].find((x) => x.textContent.trim() === "Add peer"); if (b) b.click(); return !!b; })()`,
};

// A stand-in wallet: announced by EIP-6963, answering only the two calls
// the page makes. Icons are plain coloured squares (data: SVG).
const walletScript = (cfg) => `(() => {
  const cfg = ${JSON.stringify(cfg)};
  const icon = (c, l) => "data:image/svg+xml;base64," + btoa('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="9" fill="' + c + '"/><text x="16" y="22" font-family="sans-serif" font-size="16" font-weight="700" text-anchor="middle" fill="#131316">' + l + '</text></svg>');
  const colors = { MetaMask: "#f6851b", Rabby: "#8697ff" };
  const provider = () => ({ request: async ({ method }) => {
    if (method === "eth_requestAccounts") return [cfg.account || "${ACCOUNT}"];
    if (method === "eth_signTypedData_v4") {
      if (cfg.mode === "reject") throw Object.assign(new Error("User rejected the request."), { code: 4001 });
      if (cfg.mode === "hang") return new Promise(() => {});
      return "0x" + "1b".repeat(65);
    }
    throw Object.assign(new Error("Unsupported method"), { code: 4200 });
  } });
  const list = cfg.wallets.map((n, i) => Object.freeze({ info: Object.freeze({ uuid: "w" + i, name: n, icon: icon(colors[n] || "#888", n[0]), rdns: "test." + n.toLowerCase() }), provider: provider() }));
  const announce = () => list.forEach((d) => window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: d })));
  window.addEventListener("eip6963:requestProvider", announce);
})();`;

// SCORECARD S1-S6 and S7 (no-break runs), measured in the page.
const PROBE_OF = (asked) => `(() => {
  const vw = Math.min(window.innerWidth, ${asked});
  const wide = document.documentElement.scrollWidth > vw + 1;
  let small = 99, smallWhat = "";
  const shown = (el) => { const r = el.getBoundingClientRect(); return r.width > 1 && r.height > 1 && getComputedStyle(el).visibility !== "hidden"; };
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!n.textContent.trim()) continue;
    const el = n.parentElement;
    // a mathematical exponent or index is set smaller, as in print (the
    // TDH page's 10<sup>-6</sup>, rc.10)
    if (!el || el.closest(".vh") || el.closest("sup, sub, msub > :not(:first-child), msup > :not(:first-child), msubsup > :not(:first-child), munder > :not(:first-child), mover > :not(:first-child), munderover > :not(:first-child)") || !shown(el)) continue;
    let px = parseFloat(getComputedStyle(el).fontSize);
    if (el instanceof SVGElement) { const m = el.getScreenCTM(); if (m) px = px * Math.hypot(m.a, m.b); }
    if (px < small) { small = px; smallWhat = (el.getAttribute("class") || el.tagName) + ": " + n.textContent.trim().slice(0, 30); }
  }
  const styled = document.querySelectorAll("[style]").length;
  const cta = [...document.querySelectorAll("main .btn-primary, main .btn-danger")].find((b) => b.getBoundingClientRect().width > 0);
  const ctaBottom = cta ? Math.round(cta.getBoundingClientRect().bottom + window.scrollY) : null;
  const loading = !!document.querySelector(".loading");
  // S8: each SVG text of a Help drawing inside its drawing and its card
  const boxed = [], overlaps = [];
  if (location.pathname.startsWith("/help")) {
    for (const svg of document.querySelectorAll("main svg.xsvg, main svg.hp-svg")) {
      if (!shown(svg)) continue;
      const vb = svg.viewBox.baseVal;
      const cards = [...svg.querySelectorAll("rect")].filter((r) => /\\b(xf-card|xf-house|xf-panel|xf-blk|xf-tunnel)\\b/.test(r.getAttribute("class") || "") && !/\\bback\\b/.test(r.getAttribute("class") || ""))
        .map((r) => ({ x: +r.getAttribute("x"), y: +r.getAttribute("y"), w: +r.getAttribute("width"), h: +r.getAttribute("height") }));
      for (const t of svg.querySelectorAll("text")) {
        if (t.closest("g[transform]")) continue;
        let b; try { b = t.getBBox(); } catch (_) { continue; }
        if (!b.width) continue;
        const what = t.textContent.trim().slice(0, 32);
        if (b.x < vb.x - 2 || b.x + b.width > vb.x + vb.width + 1) { boxed.push("off the drawing: " + what + " [" + Math.round(b.x) + "+" + Math.round(b.width) + " of " + Math.round(vb.width) + "]"); continue; }
        const px = b.x + 2, py = b.y + b.height / 2;
        const r = cards.filter((c) => px >= c.x && px <= c.x + c.w && py >= c.y && py <= c.y + c.h).sort((a, c) => a.w * a.h - c.w * c.h)[0];
        if (r && (b.x + b.width > r.x + r.w - 2 || b.y + b.height > r.y + r.h - 2)) boxed.push(what);
      }
    }
    // S9: no two texts of one drawing overlapping (each box shrunk by 1)
    for (const svg of document.querySelectorAll("main svg.xsvg, main svg.hp-svg, main svg.shield")) {
      if (!shown(svg)) continue;
      const bs = [];
      for (const t of svg.querySelectorAll("text")) {
        if (t.closest("g[transform]") || !t.textContent.trim()) continue;
        let b; try { b = t.getBBox(); } catch (_) { continue; }
        if (b.width) bs.push([b.x + 1, b.y + 1, b.x + b.width - 1, b.y + b.height - 1, t.textContent.trim().slice(0, 24)]);
      }
      for (let i = 0; i < bs.length; i++) for (let j = i + 1; j < bs.length; j++) {
        const [a, c] = [bs[i], bs[j]];
        const w = Math.min(a[2], c[2]) - Math.max(a[0], c[0]), hh = Math.min(a[3], c[3]) - Math.max(a[1], c[1]);
        if (w > 1 && hh > 2) overlaps.push(a[4] + " / " + c[4]);
      }
      // a line or connector through a word: sample each stroke every 2
      // units against each word's box, shrunk by 2. A word on a background
      // of its own (a line's label, the "now" pill, a Bootstrap's disc, a
      // chip) sits on its line by design.
      if (svg.classList.contains("xsvg")) {
        const backs = [...svg.querySelectorAll("rect, circle")].filter((r) => /\\b(xf-linelabel|xf-lab|xf-nowpill|xf-boot|xf-chip)\\b/.test(r.getAttribute("class") || "")).map((r) => { const b = r.getBBox(); return [b.x, b.y, b.x + b.width, b.y + b.height]; });
        const words = bs.filter((b) => { const cx = (b[0] + b[2]) / 2, cy = (b[1] + b[3]) / 2; return !backs.some((k) => cx >= k[0] && cx <= k[2] && cy >= k[1] && cy <= k[3]); });
        const strokes = [...svg.querySelectorAll("line, path")].filter((el) => !el.closest("g[transform]") && (el.tagName.toLowerCase() === "line" ? !/\\bxs-(glyph|never|tick2|wallet|lock|break)\\b/.test(el.getAttribute("class") || "") : /\\bxs-(arrow|tor|link|vote|bracket|callout|zoom|more|mesh)\\b/.test(el.getAttribute("class") || "")));
        for (const el of strokes) {
          let len = 0; try { len = el.getTotalLength(); } catch (_) { continue; }
          for (let d = 0; d <= len; d += 2) {
            const pt = el.getPointAtLength(d);
            const hit = words.find((b) => pt.x > b[0] + 1 && pt.x < b[2] - 1 && pt.y > b[1] + 1 && pt.y < b[3] - 1);
            if (hit) { overlaps.push("a line through " + hit[4]); break; }
          }
        }
      }
    }
  }
  // S10: each line of a text inside a card within the card's sides. A
  // container between them that scrolls, clips or ends its text in an
  // ellipsis keeps its text inside by design; code and drawings are their
  // own, and a closed part is not shown.
  const past = [];
  const keeps = (el, card) => { for (let x = el; x && x !== card; x = x.parentElement) { const cs = getComputedStyle(x); if (cs.textOverflow === "ellipsis" || cs.overflowX !== "visible") return true; } return false; };
  const tw = document.createTreeWalker(document.querySelector("main") || document.body, NodeFilter.SHOW_TEXT);
  for (let n = tw.nextNode(); n; n = tw.nextNode()) {
    if (!n.textContent.trim()) continue;
    const el = n.parentElement;
    if (!el || el instanceof SVGElement || el.closest("svg, code, pre, .cmd, .codebox, textarea, .vh, details:not([open])") || !shown(el)) continue;
    const card = el.closest(".card, .record, .sheet");
    if (!card || keeps(el, card)) continue;
    const cr = card.getBoundingClientRect();
    const rg = document.createRange();
    rg.selectNodeContents(n);
    if ([...rg.getClientRects()].some((r) => r.width >= 1 && (r.right > cr.right + 1 || r.left < cr.left - 1))) past.push(n.textContent.trim().slice(0, 32));
  }
  // S12: no text of three or more words on three or more lines within 40 px
  const squeezed = [];
  const tw2 = document.createTreeWalker(document.querySelector("main") || document.body, NodeFilter.SHOW_TEXT);
  for (let n = tw2.nextNode(); n; n = tw2.nextNode()) {
    if (n.textContent.trim().split(/\\s+/).filter(Boolean).length < 3) continue;
    const el = n.parentElement;
    if (!el || el instanceof SVGElement || el.closest("svg, details:not([open])") || !shown(el)) continue;
    const rg = document.createRange();
    rg.selectNodeContents(n);
    const rs = [...rg.getClientRects()].filter((r) => r.width >= 1);
    if (rs.length < 3) continue;
    const lines = new Set(rs.map((r) => Math.round(r.top)));
    const wide = Math.max(...rs.map((r) => r.right)) - Math.min(...rs.map((r) => r.left));
    if (lines.size >= 3 && wide < 40) squeezed.push(n.textContent.trim().slice(0, 32));
  }
  // S11: no switch knob (.sw::after) outside a switch
  const knobs = [...document.querySelectorAll("main .sw")].filter((x) => !x.closest('[role="switch"]') && getComputedStyle(x, "::after").content !== "none" && shown(x)).length;
  const nw = [...document.querySelectorAll("span.nw")].filter((x) => { const a = getComputedStyle(x), b = getComputedStyle(x.parentElement); return a.fontSize !== b.fontSize || a.color !== b.color || a.fontWeight !== b.fontWeight || a.display !== "inline"; }).map((x) => x.textContent.slice(0, 20));
  return JSON.stringify({ wide, sw: document.documentElement.scrollWidth, small: Math.round(small * 10) / 10, smallWhat, styled, ctaBottom, loading, nw, boxed, overlaps, past, squeezed, knobs, csp: window.__csp || [], h: document.documentElement.scrollHeight, text: document.body.innerText.length });
})()`;

// --words: the words a holder reads on each render, for the word budget
// (docs/ui-words.md): the page's main area only (the top bar, the footer
// and Settings' section list are navigation), visible words only (a closed
// "How?" holds words nobody has opened yet, counted apart as `folded`),
// and of those, the ones on the first screen (above `height`). A word is
// a run of characters with a letter or a digit: "76.4%" and "01:16" are
// one word each, "·" and arrows none. SVG text counts: the ring's words
// are read too. Rows of data (data-words="data") are counted apart.
const WORDS_OF = (height) => `(() => {
  const main = document.querySelector("main");
  if (!main) return JSON.stringify({ answer: 0, first: 0, page: 0, folded: 0, firstText: "" });
  const RX = /[^\\s\\u00a0]+/g;
  const isWord = (w) => /[\\p{L}\\p{N}]/u.test(w);
  let first = 0, page = 0, folded = 0, answer = 0, data = 0;
  // A named exception (budgets.mjs EXEMPT), counted apart only while its
  // own day says it applies (data-today before data-until).
  const exempt = {};
  const exemptOf = (el) => {
    const x = el.closest("[data-words-exempt]");
    if (!x) return null;
    const today = x.getAttribute("data-today"), until = x.getAttribute("data-until");
    // Missing or blank attributes coerce to zero with Number(). Count the
    // notice normally unless both day numbers are explicit and valid.
    if (!/^[0-9]+$/.test(today || "") || !/^[0-9]+$/.test(until || "")) return null;
    const day = Number(today), expiry = Number(until);
    if (!Number.isSafeInteger(day) || !Number.isSafeInteger(expiry) || day >= expiry) return null;
    const k = x.getAttribute("data-words-exempt");
    return exempt[k] || (exempt[k] = { answer: 0, first: 0, page: 0 });
  };
  const firstText = [];
  // every counted text, in order (rc.10: to see what a page's words are)
  const pageText = [];
  const w = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) {
    const el = n.parentElement;
    if (!el || el.closest("nav, script, style")) continue;
    const words = (n.nodeValue.match(RX) || []).filter(isWord);
    if (!words.length) continue;
    // Behind a closed "How?" (or any closed details): folded, whatever its
    // boxes say (Chrome lays out a closed details' content, unseen).
    // Seen only inside the summary of every closed details around it
    // (round 6, setup lane: a closed fold inside a closed fold counted its
    // summary as seen).
    let shut = false;
    for (let d = el.closest("details:not([open])"); d; d = d.parentElement ? d.parentElement.closest("details:not([open])") : null) {
      const s = [...d.children].find((c) => c.tagName === "SUMMARY");
      if (!s || !s.contains(el)) { shut = true; break; }
    }
    if (shut) { folded += words.length; continue; }
    // Data a holder scans, a table's rows or a calendar's days (marked
    // data-words="data", docs/ui-words.md): counted apart, as "data".
    if (el.closest('[data-words="data"]')) { data += words.length; continue; }
    const cs = getComputedStyle(el);
    let rects;
    if (el instanceof SVGElement) { const b = el.getBoundingClientRect(); rects = b.width > 0 && b.height > 0 ? [b] : []; }
    else { const r = document.createRange(); r.selectNodeContents(n); rects = [...r.getClientRects()].filter((x) => x.width > 1 && x.height > 1); }
    // Hidden at this width (the phone's own line, say): not read, not
    // counted.
    if (!rects.length || cs.visibility === "hidden" || Number(cs.opacity) === 0) continue;
    page += words.length;
    pageText.push(n.nodeValue.trim());
    const ex = exemptOf(el);
    if (ex) ex.page += words.length;
    if (el.closest("[data-answer]")) { answer += words.length; if (ex) ex.answer += words.length; }
    const top = Math.min(...rects.map((x) => x.top)) + window.scrollY, bottom = Math.max(...rects.map((x) => x.bottom)) + window.scrollY;
    if (bottom <= ${height}) { first += words.length; if (ex) ex.first += words.length; firstText.push(n.nodeValue.trim()); continue; }
    if (top >= ${height}) continue;
    // A text across the fold: word by word.
    const kept = [];
    for (const m of n.nodeValue.matchAll(RX)) {
      if (!isWord(m[0])) continue;
      const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
      const b = r.getBoundingClientRect();
      if (b.top + window.scrollY < ${height}) { first++; if (ex) ex.first++; kept.push(m[0]); }
    }
    if (kept.length) firstText.push(kept.join(" "));
  }
  // The rest of the budgets (docs/ui-words.md): the headline, the lede,
  // and each How?'s words before its Help link, whether it is open or not.
  const count = (t) => (String(t || "").match(RX) || []).filter(isWord).length;
  const h1 = main.querySelector("h1");
  const lede = main.querySelector("p.lede");
  const hows = [...main.querySelectorAll("details.how")].map((d) => {
    const p = d.querySelector("p");
    const link = p && p.querySelector("a.howmore");
    const text = p ? p.textContent.replace(link ? link.textContent : "", "").trim() : "";
    return { summary: (d.querySelector("summary") || {}).textContent || "", words: count(text), text };
  });
  const howMax = hows.reduce((a, x) => Math.max(a, x.words), 0);
  return JSON.stringify({ answer, first, page, folded, data, exempt, headline: h1 ? count(h1.textContent) : 0, lede: lede ? count(lede.textContent) : 0, howMax, hows, firstText: firstText.join(" | "), pageText: pageText.join(" | ") });
})()`;

// S13's two controls: the page's first switch with no id (Settings' Tor
// switch, the one UI-01 lost), and the peer address box with "abcdef"
// selected in its text.
const FOCUS_SET = {
  switch: `(() => { const b = [...document.querySelectorAll("main button[role=switch]")].find((x) => !x.id && x.getClientRects().length && x.getAttribute("aria-disabled") !== "true");
    if (!b) return null; b.focus(); window.__focused = b; return document.activeElement === b ? b.getAttribute("aria-label") : null; })()`,
  field: `(() => { const t = document.getElementById("peeraddr"); if (!t) return null; t.value = "/onion3/abcdef"; t.dispatchEvent(new Event("input", { bubbles: true }));
    t.focus(); t.setSelectionRange(3, 9); window.__focused = t; return document.activeElement === t ? t.id : null; })()`,
};
const FOCUS_AFTER = `JSON.stringify((() => { const a = document.activeElement; return { tag: a.tagName, id: a.id, label: a.getAttribute("aria-label"), s: a.selectionStart, e: a.selectionEnd, connected: !!window.__focused && window.__focused.isConnected }; })())`;

// o.patch's helpers: a deep merge (arrays replaced), and "now-SECS" or
// "now+SECS" strings as times against the status's now (x scale: 1 for
// seconds, 1000 for the progress file's milliseconds).
// An object of "[i]" keys merges into an array's items ({ keys: { "[0]":
// { elsewhere } } }).
// CycleDetail.accounts for a day the fake sends, made up from its
// certificates (each signer weight one account, each unsigned weight one,
// yours from own_weight), so the ring's card can be drawn before the node
// sends them; the heaviest, past the limit, cut by it.
function ringAccounts(det) {
  const r = det && det.record;
  const c = r && r.certificate;
  if (!c || !(c.signer_weights || []).length) return null;
  const certs = [c, ...(r.other_roots || [])].sort((a, b) => b.signed_weight - a.signed_weight);
  const lead = certs[0], others = certs.slice(1);
  const day0 = lead.cycle_day * 86400;
  let n = 0;
  const wallet = () => "0x" + ((0x51a2b3c + (n++) * 7919) >>> 0).toString(16).padStart(8, "0").repeat(5);
  const accs = [];
  lead.signer_weights.forEach((w, i) => accs.push({ wallet: wallet(), tdh: w, weight: w, limit: "NONE", own: false, keys: 1 + (i % 3), signed: [{ root: lead.cycle_root, keys: 1 + (i % 3), weight: w, first_unix: day0 + 600 + i * 137 }] }));
  const uns = [...(lead.unsigned_weights || [])];
  for (const o of others) for (const w of o.signer_weights || []) {
    const k = uns.indexOf(w);
    if (k >= 0) uns.splice(k, 1);
    accs.push({ wallet: wallet(), tdh: w, weight: w, limit: "NONE", own: false, keys: 1, signed: [{ root: o.cycle_root, keys: 1, weight: w, first_unix: day0 + 3000 }] });
  }
  uns.forEach((w) => accs.push({ wallet: wallet(), tdh: w, weight: w, limit: "NONE", own: false, keys: 1, signed: [] }));
  if (lead.own_weight) {
    const oo = others.find((o) => o.own_signed > 0);
    const root = lead.own_signed ? lead : oo;
    accs.push({ wallet: wallet(), tdh: lead.own_weight, weight: lead.own_weight, limit: "NONE", own: true, keys: 1, signed: root ? [{ root: root.cycle_root, keys: 1, weight: root.own_signed, first_unix: day0 + 960 }] : [] });
  }
  const top = accs.filter((a) => !a.own).sort((a, b) => b.weight - a.weight)[0];
  if (top && top.weight / lead.w >= 0.19) { top.tdh = Math.round(top.weight * 1.6); top.limit = "CUT"; }
  return accs;
}

function merge(a, b) {
  if (Array.isArray(a) && b && typeof b === "object" && !Array.isArray(b) && Object.keys(b).length && Object.keys(b).every((k) => /^\[\d+\]$/.test(k))) {
    const out = [...a];
    for (const [k, v] of Object.entries(b)) { const i = Number(k.slice(1, -1)); out[i] = merge(out[i], v); }
    return out;
  }
  if (Array.isArray(b) || b === null || typeof b !== "object") return b;
  const out = { ...(a && typeof a === "object" && !Array.isArray(a) ? a : {}) };
  for (const [k, v] of Object.entries(b)) out[k] = merge(out[k], v);
  return out;
}
// The node's own fields over a patched status (rc.11): tor.use, the
// history fields, each alert's needs_you and the day are worked out by the
// node from the raw fields (node_api::display, alerts), so a patch that
// changes those gets them again by the same rules (nodeview.mjs, held to
// the node's by vectors/display), unless it sets them itself. `views()`
// gives the network and keys views the day reads.
let NV = null;
const HISTORY_IN = ["history", "history_progress_permille", "history_note", "history_stage"];
const HISTORY_OUT = ["history_stage", "history_held", "history_peers_needed", "history_peers_connected", "history_waits_for_day"];
// The status fields node_api::display::day reads: a patch touching none
// keeps the fake's own day, the Rust one.
// The status fields node_api::display::day reads: a patch of any of them
// takes the day again (alerts: DATA_STORE, GRANT_CHANGED).
const DAY_IN = ["today", "now_unix", "setup_pending", "signing_paused", "network", "mode", "tor", "clock", "data", "keys", "cycles", "account", "alerts"];
async function nodeFields(status, patch, views) {
  if (!NV) { (await import("./dom.mjs")).installDom(); NV = await import("./nodeview.mjs"); }
  const p = patch || {};
  // tor.use reads the mode too (a data center's Tor serves only its onion).
  if ((p.tor || p.mode !== undefined) && !(p.tor && p.tor.use !== undefined) && status.tor) delete status.tor.use;
  if (p.data && status.data && Object.keys(p.data).some((k) => HISTORY_IN.includes(k))) for (const k of HISTORY_OUT) if (p.data[k] === undefined) delete status.data[k];
  // The peers the history needs follow the network (two on a test network).
  if (p.network && status.data && !(p.data && p.data.history_peers_needed !== undefined)) delete status.data.history_peers_needed;
  if (Array.isArray(p.alerts)) for (const a of status.alerts || []) if (a && p.alerts.some((x) => x.id === a.id && x.needs_you === undefined)) delete a.needs_you;
  const st = NV.withNodeView(status);
  // Each worked-out field as a plain one, so it is sent (null is not, as the
  // node skips a None).
  const keep = (o, k) => { const v = o[k]; delete o[k]; if (v != null) o[k] = v; };
  if (st.tor) keep(st.tor, "use");
  if (st.data) for (const k of ["history_stage", ...HISTORY_OUT]) keep(st.data, k);
  const alerts = st.alerts;
  for (const a of alerts || []) keep(a, "needs_you");
  const plain = { ...st, tor: st.tor, data: st.data, alerts };
  if (p.day === undefined && (Object.keys(p).some((k) => DAY_IN.includes(k)) || (await views()).patched)) {
    const { network, keys } = await views();
    plain.day = NV.dayOf({ session: { mode: "node" }, status: plain, network, keys, cycles: [], now: () => plain.now_unix, lastGrant: null });
  }
  return plain;
}
// An alerts list (GET /api/v1/alerts) patched: each alert's needs_you by
// the node's table, unless the patch says it.
async function alertFields(list, now) {
  if (!NV) { (await import("./dom.mjs")).installDom(); NV = await import("./nodeview.mjs"); }
  if (!now) throw new Error("an alerts list patched before the status gave the time");
  const out = Array.isArray(list) ? list : [];
  NV.withNeeds(out, () => now);
  for (const a of out) { const v = a.needs_you; delete a.needs_you; a.needs_you = v; }
  return out;
}

// "today-N" is a day against the status's today (day).
function nowed(v, now, scale, day) {
  if (typeof v === "string") {
    const m = /^now([+-]\d+)$/.exec(v);
    if (m) return now + Number(m[1]) * scale;
    const d = /^today([+-]\d+)$/.exec(v);
    return d && day != null ? day + Number(d[1]) : v;
  }
  if (Array.isArray(v)) return v.map((x) => nowed(x, now, scale, day));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, nowed(x, now, scale, day)]));
  return v;
}

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--") ? process.argv[i + 1] : fallback;
}
const exe = process.platform === "win32" ? ".exe" : "";
const target = process.env.CARGO_TARGET_DIR || resolve(HERE, "..", "..", "..", "target");
const BIN = arg("bin", process.env.FAKE_NODE || join(target, "debug", "examples", `fake_node${exe}`));
const OUT = resolve(arg("out", join(HERE, "..", "shots")));
const ONLY = arg("only", "").split(",").filter(Boolean);
const WIDTHS = arg("widths", "1440,390").split(",").map(Number);
const TZ = arg("tz", "Europe/Paris");
// --theme light|dark: every view in that theme (the renders for review).
const THEME = arg("theme", "");
const TEXT = arg("text", "") ? resolve(arg("text", "")) : null;
const WORDS = arg("words", "") ? resolve(arg("words", "")) : null;
const CLIPS = arg("cards", "").split(",").filter(Boolean).map((x) => x.split("="));
// --assets DIR: serve /assets/*.js and *.css from DIR instead of the fake's
// compiled-in copies (a page change rendered without rebuilding the fake).
const ASSETS = arg("assets", "") ? resolve(arg("assets", "")) : null;
const wordCounts = {};
// --motion: real motion (no reduced-motion emulation), and time for the
// peak (2.4 s) and the certificate opening (1.4 s) to finish.
const MOTION = process.argv.includes("--motion");
// --only takes prefixes, or exact names ending in "$" ("keys-add$").
const views = VIEWS.filter(([n]) => !ONLY.length || ONLY.some((p) => (p.endsWith("$") ? n === p.slice(0, -1) : n.startsWith(p))));

const CHROME = [process.env.CHROME, "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => p && existsSync(p));

const children = [];
function killAll() {
  for (const c of children) {
    try { if (process.platform === "win32") spawn("taskkill", ["/T", "/F", "/PID", String(c.pid)], { stdio: "ignore" }); else c.kill("SIGKILL"); } catch (_) { /* gone */ }
  }
}
const hardLimit = setTimeout(() => { console.error("shots: the run passed its hard limit"); killAll(); process.exit(1); }, RUN_MS);
function withTimeout(p, ms, what) {
  let t;
  return Promise.race([p, new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`timeout: ${what}`)), ms); })]).finally(() => clearTimeout(t));
}
function waitFor(stream, match, ms, what) {
  return withTimeout(new Promise((res) => {
    let buf = "";
    stream.on("data", (d) => {
      buf += d.toString();
      let i;
      while ((i = buf.indexOf("\n")) >= 0) { const v = match(buf.slice(0, i).trim()); buf = buf.slice(i + 1); if (v) res(v); }
    });
  }), ms, what);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class Cdp {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.id = 0; this.pending = new Map(); this.handlers = [];
    this.ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) { const { res, rej } = this.pending.get(m.id); this.pending.delete(m.id); if (m.error) rej(new Error(m.error.message)); else res(m.result); }
      else if (m.method) for (const h of this.handlers.slice()) h(m);
    };
  }
  open() { return withTimeout(new Promise((res, rej) => { this.ws.onopen = res; this.ws.onerror = rej; }), STEP_MS, "DevTools socket"); }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    const msg = { id, method, params };
    if (sessionId) msg.sessionId = sessionId;
    const p = new Promise((res, rej) => this.pending.set(id, { res, rej }));
    this.ws.send(JSON.stringify(msg));
    return withTimeout(p, STEP_MS, method);
  }
  on(fn) { this.handlers.push(fn); return () => this.handlers.splice(this.handlers.indexOf(fn), 1); }
  once(sessionId, method, ms) {
    return withTimeout(new Promise((res) => { const off = this.on((m) => { if (m.method === method && m.sessionId === sessionId) { off(); res(m.params); } }); }), ms, method);
  }
}

async function main() {
  if (!existsSync(BIN)) throw new Error(`no fake node at ${BIN}: cargo build -p node-ui --example fake_node`);
  if (!CHROME) throw new Error("no Chrome found: set CHROME");
  mkdirSync(OUT, { recursive: true });
  if (TEXT) mkdirSync(TEXT, { recursive: true });
  const scen = [...new Set(views.map((v) => v[1]))];
  const fake = spawn(BIN, scen, { stdio: ["pipe", "pipe", "inherit"] });
  children.push(fake);
  const servers = {};
  await waitFor(fake.stdout, (line) => { const m = line.match(/^READY (\S+) (\S+) (\S+) (\S+)$/); if (m) servers[m[1]] = { url: m[2], login: m[3], token: m[4] }; return Object.keys(servers).length === scen.length ? true : null; }, STEP_MS, "the fake node");
  const profile = mkdtempSync(join(tmpdir(), "node-ui-shots-"));
  const chrome = spawn(CHROME, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--disable-gpu",
    "--hide-scrollbars", "--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--mute-audio", "--force-color-profile=srgb", "--font-render-hinting=none", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  children.push(chrome);
  const wsUrl = await waitFor(chrome.stderr, (line) => (line.match(/DevTools listening on (ws:\/\/\S+)/) || [])[1], STEP_MS, "Chrome");
  const cdp = new Cdp(wsUrl);
  await cdp.open();
  const report = [];
  let failures = 0;
  for (const [name, scenario, path, o = {}] of views) {
    for (const width of WIDTHS) {
     // o.widths: a view that only means something at some widths (the
     // ring's thin pieces are thin enough to merge only on a phone)
     if (o.widths && !o.widths.includes(width)) continue;
     // A render that times out on a busy machine is tried once more, then
     // counted as a failure; the run goes on with the next.
     for (let attempt = 1; ; attempt++) {
     try {
      const srv = servers[scenario];
      const origin = srv.url;
      // The network and keys views a patched status's day is worked out
      // with (nodeFields), as the page reads them.
      let viewsOnce = null;
      const views = () => viewsOnce || (viewsOnce = Promise.all(["network", "keys"].map((k) => fetch(`${origin}/api/v1/${k}`, { headers: { Authorization: `Bearer ${srv.token}` } }).then((r) => (r.ok ? r.json() : null)).catch(() => null)))
        .then(([network, keys]) => ({ network: network && o.patch && o.patch.network ? merge(network, nowed(o.patch.network, lastNow, 1, lastDay)) : network, keys, patched: !!(o.patch && o.patch.network) })));
      // The status's time, for an alerts list that comes before the status.
      const nowOf = () => fetch(`${origin}/api/v1/status`, { headers: { Authorization: `Bearer ${srv.token}` } }).then((r) => r.json()).then((v) => v.now_unix).catch(() => 0);
      const mobile = width < 500;
      const height = mobile ? 844 : 900;
      const { browserContextId } = await cdp.send("Target.createBrowserContext", { disposeOnDetach: true });
      const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank", browserContextId });
      const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
      const errors = [];
      const off = cdp.on((m) => {
        if (m.sessionId !== sessionId) return;
        if (m.method === "Runtime.exceptionThrown") errors.push(`exception: ${m.params.exceptionDetails.exception ? m.params.exceptionDetails.exception.description : m.params.exceptionDetails.text}`);
        if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") errors.push(`console: ${m.params.args.map((a) => a.value || a.description).join(" ")}`);
        if (m.method === "Log.entryAdded" && m.params.entry.level === "error") errors.push(`log: ${m.params.entry.text} ${m.params.entry.url || ""}`);
        if (m.method === "Fetch.requestPaused") {
          const u = m.params.request.url;
          const id = m.params.requestId;
          // o.patch (direction renders): the status as the fake sends it,
          // with fields a newer node sends merged in, and the service's
          // run/progress.json; times as "now-SECS" against the status.
          if ((o.torspeed || o.torctl) && u.startsWith(origin) && m.params.responseStatusCode === undefined) {
            const path1 = new URL(u).pathname;
            const body = path1 === "/api/v1/tor_speed" ? o.torspeed : path1 === "/api/v1/control" && o.torctl && /tor_speed/.test(m.params.request.postData || "") ? o.torctl : null;
            if (body) {
              cdp.send("Fetch.fulfillRequest", { requestId: id, responseCode: 200, responseHeaders: [{ name: "Content-Type", value: "application/json" }], body: Buffer.from(JSON.stringify(body)).toString("base64") }, sessionId).catch(() => {});
              return;
            }
          }
          if (o.ring && u.startsWith(origin) && /^\/api\/v1\/cycles\/\d+$/.test(new URL(u).pathname) && m.params.responseStatusCode !== undefined) {
            cdp.send("Fetch.getResponseBody", { requestId: id }, sessionId).then((b) => {
              const v = JSON.parse(b.base64Encoded ? Buffer.from(b.body, "base64").toString("utf8") : b.body);
              const accounts = ringAccounts(v);
              return cdp.send("Fetch.fulfillRequest", { requestId: id, responseCode: m.params.responseStatusCode, responseHeaders: m.params.responseHeaders, body: Buffer.from(JSON.stringify(accounts ? { ...v, accounts } : v)).toString("base64") }, sessionId);
            }).catch(() => cdp.send("Fetch.continueRequest", { requestId: id }, sessionId).catch(() => {}));
            return;
          }
          if (o.patch && u.startsWith(origin)) {
            const path0 = new URL(u).pathname;
            if (path0 === "/api/v1/progress" && o.patch.progress && m.params.responseStatusCode === undefined) {
              cdp.send("Fetch.fulfillRequest", { requestId: id, responseCode: 200, responseHeaders: [{ name: "Content-Type", value: "application/json" }], body: Buffer.from(JSON.stringify(nowed(o.patch.progress, lastNow * 1000, 1000))).toString("base64") }, sessionId).catch(() => {});
              return;
            }
            const pk = { "/api/v1/status": "status", "/api/v1/alerts": "alerts", "/api/v1/setup": "setup", "/api/v1/network": "network" }[path0];
            if (pk && o.patch[pk] && m.params.responseStatusCode !== undefined) {
              cdp.send("Fetch.getResponseBody", { requestId: id }, sessionId).then(async (b) => {
                const v = JSON.parse(b.base64Encoded ? Buffer.from(b.body, "base64").toString("utf8") : b.body);
                if (pk === "status") { lastNow = v.now_unix; lastDay = v.today; }
                let out = merge(v, nowed(o.patch[pk], lastNow, 1, lastDay));
                // A patch the node's rules can't take (the strict table, no
                // time yet) fails the render instead of serving the fake's
                // own; a request the page dropped meanwhile is no error.
                try {
                  if (pk === "status") out = await nodeFields(out, nowed(o.patch.status, lastNow, 1, lastDay), views);
                  if (pk === "alerts") out = await alertFields(out, lastNow || (await nowOf()));
                } catch (e) {
                  errors.push(`patch: ${e && e.message ? e.message : e}`);
                }
                return cdp.send("Fetch.fulfillRequest", { requestId: id, responseCode: 200, responseHeaders: m.params.responseHeaders, body: Buffer.from(JSON.stringify(out)).toString("base64") }, sessionId);
              }).catch(() => cdp.send("Fetch.continueRequest", { requestId: id }, sessionId).catch(() => {}));
              return;
            }
          }
          if (m.params.responseStatusCode !== undefined) { cdp.send("Fetch.continueResponse", { requestId: id }, sessionId).catch(() => cdp.send("Fetch.continueRequest", { requestId: id }, sessionId).catch(() => {})); return; }
          // --assets DIR: the page's scripts and styles from DIR, over the
          // fake's compiled-in ones, to render a change without a build
          if (ASSETS && u.startsWith(`${origin}/assets/`)) {
            const f = join(ASSETS, decodeURIComponent(new URL(u).pathname.slice(8)));
            const type = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8" }[extname(f)];
            if (type && existsSync(f)) {
              cdp.send("Fetch.fulfillRequest", { requestId: id, responseCode: 200, responseHeaders: [{ name: "Content-Type", value: type }, { name: "Cache-Control", value: "no-store" }], body: readFileSync(f).toString("base64") }, sessionId).catch(() => {});
              return;
            }
          }
          if (u.startsWith(origin) || u.startsWith("data:")) cdp.send("Fetch.continueRequest", { requestId: m.params.requestId }, sessionId).catch(() => {});
          else { errors.push(`off-origin request refused: ${u}`); cdp.send("Fetch.failRequest", { requestId: m.params.requestId, errorReason: "BlockedByClient" }, sessionId).catch(() => {}); }
        }
      });
      for (const d of ["Page", "Runtime", "Log"]) await cdp.send(`${d}.enable`, {}, sessionId);
      let lastNow = 0, lastDay = null;
      await cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*" }, ...(o.patch ? ["status", "alerts", "setup", "network"].filter((k) => o.patch[k]).map((k) => ({ urlPattern: `*/api/v1/${k}*`, requestStage: "Response" })) : []), ...(o.ring ? [{ urlPattern: "*/api/v1/cycles/*", requestStage: "Response" }] : [])] }, sessionId);
      await cdp.send("Emulation.setTimezoneOverride", { timezoneId: TZ }, sessionId);
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: mobile ? 2 : 1, mobile }, sessionId);
      await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: THEME || o.theme || "dark" }, { name: "prefers-reduced-motion", value: MOTION ? "no-preference" : "reduce" }] }, sessionId);
      await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "window.__csp = []; document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));" }, sessionId);
      // The renders show each screen as a holder sees it: no demo's
      // "Example day" tag (language round 2; views.js exampleTag).
      await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try { localStorage.setItem('validator.notag', '1'); } catch (_) {}" }, sessionId);
      if (o.wallet) await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: walletScript(o.wallet) }, sessionId);
      // The app's web view gives every page window.ipc (wry); its words are
      // kept, not acted on (rc.8: Show the log, Report a problem).
      if (o.app) await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "window.ipc = { postMessage(w) { (window.__said = window.__said || []).push(String(w)); } };" }, sessionId);
      const control = (command, fields = {}) => withTimeout(fetch(`${origin}/api/v1/control`, { method: "POST", headers: { Authorization: `Bearer ${srv.token}`, "Content-Type": "application/json" }, body: JSON.stringify({ command, ...fields }) }), STEP_MS, command);
      if (o.paused) await control("pause_signing");
      if (o.localTime) await control("configure", { local_time: true });
      // Log in: a fresh one-time link (the CLI's way, with the bearer token)
      // sets this context's session cookie. The app's window sends the
      // token in its login header instead (crates/app), which makes the
      // session the app's.
      const minted = await withTimeout(fetch(`${origin}/api/v1/session/login-url`, { method: "POST", headers: { Authorization: `Bearer ${srv.token}` } }).then((r) => r.json()), STEP_MS, "a login link");
      let loaded = cdp.once(sessionId, "Page.loadEventFired", STEP_MS);
      if (o.app) {
        await cdp.send("Network.enable", {}, sessionId);
        // and its own release beside it (rc.10, X-Validator-App), when the
        // view names one ("same": the service's)
        const rel = o.appRelease === "same" ? (await withTimeout(fetch(`${origin}/api/v1/status`, { headers: { Authorization: `Bearer ${srv.token}` } }).then((r) => r.json()), STEP_MS, "the release")).release : o.appRelease;
        await cdp.send("Network.setExtraHTTPHeaders", { headers: { "X-Validator-Login": new URL(minted.url).searchParams.get("token"), ...(rel ? { "X-Validator-App": rel } : {}) } }, sessionId);
        await cdp.send("Page.navigate", { url: `${origin}/login` }, sessionId);
        await loaded;
        await cdp.send("Network.setExtraHTTPHeaders", { headers: {} }, sessionId);
      } else {
        await cdp.send("Page.navigate", { url: minted.url }, sessionId);
        await loaded;
      }
      loaded = cdp.once(sessionId, "Page.loadEventFired", STEP_MS);
      await cdp.send("Page.navigate", { url: origin + path }, sessionId);
      await loaded;
      let probe = null;
      for (let i = 0; i < 60; i++) {
        const r = await cdp.send("Runtime.evaluate", { expression: `document.fonts.ready.then(() => ${PROBE_OF(width)})`, awaitPromise: true, returnByValue: true }, sessionId);
        probe = JSON.parse(r.result.value);
        if (!probe.loading && probe.text > 0) break;
        await sleep(150);
      }
      await sleep(MOTION ? 3200 : 700);
      if (o.told) {
        await cdp.send("Runtime.evaluate", { expression: `window.appUpdate && window.appUpdate(${JSON.stringify(o.told)})`, returnByValue: true }, sessionId);
        await sleep(400);
      }
      for (const step of (o.act || "").split(",").filter(Boolean)) {
        const r = await cdp.send("Runtime.evaluate", { expression: STEP[step], returnByValue: true, awaitPromise: true }, sessionId);
        if (!r.result.value) errors.push(`step ${step} found nothing to do`);
        await sleep(700);
      }
      if ((o.act || "").includes("pngok")) {
        // the saved card itself, next to the page's pictures
        const png = await cdp.send("Runtime.evaluate", { expression: "window.__pngData || ''", returnByValue: true }, sessionId);
        if (png.result.value) writeFileSync(join(OUT, `${name}.${width}.saved.png`), Buffer.from(png.result.value.split(",")[1], "base64"));
      }
      // S13 (UI-01): focus a control as a keyboard holder would, wait out
      // two status reads with nothing changed (no redraw, the same element
      // keeps it), then change the node's state (pause signing) so the page
      // draws itself again, and look for the same control in focus.
      const focusProblems = [];
      if (o.focus) {
        const js = async (expression) => (await cdp.send("Runtime.evaluate", { expression, returnByValue: true }, sessionId)).result.value;
        const set = await js(FOCUS_SET[o.focus]);
        if (!set) focusProblems.push(`S13 nothing to focus for ${o.focus}`);
        else {
          await sleep(6000);
          if (!(await js("document.activeElement === window.__focused"))) focusProblems.push("S13 the focus moved while nothing changed");
          await control("pause_signing");
          await sleep(6500);
          const after = JSON.parse(await js(FOCUS_AFTER));
          await control("resume_signing");
          await sleep(6500);
          if (after.connected) focusProblems.push("S13 the page didn't draw itself again, so nothing was checked");
          else if (o.focus === "switch" && after.label !== set) focusProblems.push(`S13 the focus went to ${after.tag} ${after.label || after.id || ""} instead of ${set}`);
          else if (o.focus === "field" && !(after.id === "peeraddr" && after.s === 3 && after.e === 9)) focusProblems.push(`S13 the field lost its focus or selection: ${JSON.stringify(after)}`);
          writeFileSync(join(OUT, `${name}.${width}.focus.json`), JSON.stringify({ focused: set, after, problems: focusProblems }, null, 2));
        }
      }
      // o.keepScroll: the first screen where the act scrolled to (rc.10)
      await cdp.send("Runtime.evaluate", { expression: `${o.keepScroll ? "" : "window.scrollTo(0, 0); "}const a = document.activeElement; if (a && a.tagName !== 'INPUT' && a.blur) a.blur(); 1`, returnByValue: true }, sessionId);
      await sleep(250);
      const r2 = await cdp.send("Runtime.evaluate", { expression: PROBE_OF(width), returnByValue: true }, sessionId);
      probe = JSON.parse(r2.result.value);
      let words = null;
      if (WORDS) {
        const wr = await cdp.send("Runtime.evaluate", { expression: WORDS_OF(height), returnByValue: true }, sessionId);
        words = JSON.parse(wr.result.value);
        (wordCounts[name] || (wordCounts[name] = {}))[width] = words;
        // Kept as it goes, so a run stopped by its limit keeps its counts.
        writeFileSync(WORDS, JSON.stringify(wordCounts, null, 2));
      }
      const want = EXPECT[name.replace(/-light$/, "")];
      if (want) {
        const has = await cdp.send("Runtime.evaluate", { expression: `document.body.innerText.replace(/\u00a0/g, " ").toLowerCase().includes(${JSON.stringify(want.toLowerCase())})`, returnByValue: true }, sessionId);
        if (!has.result.value) errors.push(`missing the words ${JSON.stringify(want)}`);
      }
      const first = await cdp.send("Page.captureScreenshot", { format: "png" }, sessionId);
      writeFileSync(join(OUT, `${name}.${width}.first.png`), Buffer.from(first.data, "base64"));
      const fullH = Math.min(Math.max(height, probe.h), 9000);
      // the bars fixed to the screen, hidden while the whole page is taken
      await cdp.send("Runtime.evaluate", { expression: "window.__fixed = [...document.querySelectorAll('body *')].filter((el) => getComputedStyle(el).position === 'fixed'); window.__fixed.forEach((el) => { el.style.visibility = 'hidden'; }); window.__fixed.length", returnByValue: true }, sessionId);
      const full = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width, height: fullH, scale: 1 } }, sessionId);
      writeFileSync(join(OUT, `${name}.${width}.png`), Buffer.from(full.data, "base64"));
      for (const [card, sel] of CLIPS) {
        const r = await cdp.send("Runtime.evaluate", { expression: `(() => { const el = document.querySelector(${JSON.stringify(sel)}); if (!el) return null; const b = el.getBoundingClientRect(); return JSON.stringify({ x: b.left + scrollX, y: b.top + scrollY, w: b.width, h: b.height }); })()`, returnByValue: true }, sessionId);
        if (!r.result.value) continue;
        const b = JSON.parse(r.result.value), pad = 12;
        const clip = { x: Math.max(0, b.x - pad), y: Math.max(0, b.y - pad), width: Math.min(width, b.w + 2 * pad), height: b.h + 2 * pad, scale: 1 };
        const shot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip }, sessionId);
        writeFileSync(join(OUT, `${name}.${width}.${card}.png`), Buffer.from(shot.data, "base64"));
      }
      // a Help page longer than that: the rest, in parts of the same size
      for (let part = 2, y0 = 9000; path.startsWith("/help") && y0 < probe.h && part <= 5; part++, y0 += 9000) {
        const more = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: y0, width, height: Math.min(9000, probe.h - y0), scale: 1 } }, sessionId);
        writeFileSync(join(OUT, `${name}.${width}.p${part}.png`), Buffer.from(more.data, "base64"));
      }
      await cdp.send("Runtime.evaluate", { expression: "(window.__fixed || []).forEach((el) => { el.style.visibility = ''; }); 1", returnByValue: true }, sessionId);
      // a Help page with every closed part open: still no sideways scroll
      let openWide = null;
      if (path.startsWith("/help")) {
        const ow = await cdp.send("Runtime.evaluate", { expression: `(() => { document.querySelectorAll('main details').forEach((d) => { d.open = true; }); return Math.max(document.documentElement.scrollWidth, document.body.scrollWidth); })()`, returnByValue: true }, sessionId);
        if (ow.result.value > width + 1) openWide = ow.result.value;
      }
      // The words after the pictures; a Help page's closed parts (The detail,
      // the drawing in words) opened first, so a reader sees all of them.
      if (TEXT && width === WIDTHS[0]) {
        const open = path.startsWith("/help") ? "document.querySelectorAll('main details').forEach((d) => { d.open = true; }); " : "";
        const txt = await cdp.send("Runtime.evaluate", { expression: `${open}document.body.innerText`, returnByValue: true }, sessionId);
        writeFileSync(join(TEXT, `${name}.txt`), String(txt.result.value || ""));
      }
      const problems = [...errors, ...probe.csp.map((c) => `S1 csp: ${c}`), ...focusProblems, ...budgetProblems(path, width, o, words)];
      if (probe.wide) problems.push(`S3 scrolls sideways: scrollWidth ${probe.sw}`);
      if (openWide) problems.push(`S3 scrolls sideways with its closed parts open: scrollWidth ${openWide}`);
      if (probe.small < 12) problems.push(`S4 text at ${probe.small} px: ${probe.smallWhat}`);
      if (probe.styled) problems.push(`S5 ${probe.styled} style attributes`);
      if (probe.nw && probe.nw.length) problems.push(`S7 a no-break run restyled: ${probe.nw.join(", ")}`);
      if (probe.boxed && probe.boxed.length) problems.push(`S8 text past its card: ${probe.boxed.slice(0, 4).join(", ")}`);
      if (probe.overlaps && probe.overlaps.length) problems.push(`S9 words over each other: ${probe.overlaps.slice(0, 4).join(", ")}`);
      if (probe.past && probe.past.length) problems.push(`S10 text past its card's side: ${probe.past.slice(0, 4).join(", ")}`);
      if (probe.knobs) problems.push(`S11 ${probe.knobs} switch knob(s) outside a switch`);
      if (probe.squeezed && probe.squeezed.length) problems.push(`S12 text squeezed into a narrow column: ${probe.squeezed.slice(0, 4).join(", ")}`);
      if (o.cta && width === 1440 && !(probe.ctaBottom && probe.ctaBottom < 900)) problems.push(`S6 the primary button ends at y = ${probe.ctaBottom}`);
      if (probe.loading || !probe.text) problems.push("did not draw");
      if (problems.length) failures++;
      report.push({ view: name, width, scenario, path, small: probe.small, styled: probe.styled, scrollWidth: probe.sw, ctaBottom: probe.ctaBottom, problems });
      console.log(`${problems.length ? "FAIL" : "ok  "} ${name}.${width}${o.cta ? ` cta ${probe.ctaBottom}` : ""} min ${probe.small}px${words ? ` words ${words.answer} answer, ${words.first} first, ${words.page} page, ${words.folded} folded, h1 ${words.headline}, lede ${words.lede}, How? max ${words.howMax}` : ""}${problems.length ? "  " + problems.join(" | ") : ""}`);
      off();
      if (o.paused) await control("resume_signing");
      if (o.localTime) await control("configure", { local_time: false });
      await cdp.send("Target.closeTarget", { targetId }).catch(() => {});
      await cdp.send("Target.disposeBrowserContext", { browserContextId }).catch(() => {});
     } catch (e) {
      if (attempt < 2) { console.log(`again ${name}.${width}: ${e.message}`); continue; }
      failures++;
      report.push({ view: name, width, scenario, path, problems: [`did not draw: ${e.message}`] });
      console.log(`FAIL ${name}.${width}  did not draw: ${e.message}`);
     }
     break;
     }
    }
  }
  writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 2));
  if (WORDS) writeFileSync(WORDS, JSON.stringify(wordCounts, null, 2));
  console.log(`${report.length - failures} of ${report.length} renders pass S1-S12; pictures in ${OUT}`);
  try { fake.stdin.end(); } catch (_) { /* gone */ }
  killAll();
  try { rmSync(profile, { recursive: true, force: true }); } catch (_) { /* Chrome may still hold it */ }
  clearTimeout(hardLimit);
  return failures;
}

main().then((f) => process.exit(f ? 1 : 0), (e) => { console.error(`shots: ${e.message}`); killAll(); process.exit(1); });
