// rc.27, the memory warning (setup.js memory): Welcome's Hardware row says
// Tight when the machine has under 4 GB of memory, or its used memory, every
// program's, was above 85% of its memory in all at its daily peak
// (SetupView mem_used_peak_mb and mem_total_mb; the node reads every second
// while it works out a day, and gives no peak for its first three hours),
// with one line: a server is moved to a bigger size, a computer at home is
// freed or replaced. On a Mac only the 4 GB rule holds. This computer has
// a Memory row with the daily peak.
//
//   node --test crates/node-ui/tools/mem27.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all, wordsOf } from "./dom.mjs";
import { status, rec, state, actions } from "./fixtures.mjs";

installDom();
const U = await import("../assets/setup.js");
const P = await import("../assets/pages.js");
const B = await import("./budgets.mjs");

const T = 20763;
const SERVER = "This server's memory is nearly full at its daily peak. Move to a size with more memory.";
const HOME = "This computer's memory is nearly full at its daily peak. Close other programs or use a computer with more memory.";

// A machine as the node's SetupView has it: `used` and `own` are the daily
// peaks and `total` the memory in all, in MB of 2^20 bytes (undefined: an
// older node, or none yet).
function machine({ mode = "rack", os = "linux", ram = 4, cores = 2, disk = 38, tier = "CLOUD_VM", used, own, total, device = null } = {}) {
  const st = status({ today: T, noKey: true, cycles: [rec(T, "OPEN")], pending: ["KEY", "GRANT"], mode });
  return state(st, {
    setup: { detected_mode: mode, reason: "", os, device, headless: os === "linux", cores, ram_gb: ram, disk_free_gb: disk, tier, own_node_found: false,
      configurable: [], settings: null, mem_used_peak_mb: used, mem_peak_mb: own, mem_total_mb: total },
  });
}
const welcome = (S) => U.welcome(S, actions()).main;
const hardware = (S) => all(all(welcome(S), ".detect")[0], "li").find((li) => textOf(li).startsWith("Hardware"));
const meaning = (S) => all(all(welcome(S), ".checkmeans")[0], "li").map(textOf).find((t) => t.startsWith("Hardware."));
function memoryRow(S) {
  const dt = all(P.thisMachine(S, actions()).main, "dt").find((d) => textOf(d) === "Memory");
  if (!dt) return null;
  const kids = dt.parentNode.childNodes;
  return textOf(kids[kids.indexOf(dt) + 1]);
}
const thisFold = (S) => textOf(all(P.thisMachine(S, actions()).main, ".checkmeans")[0]);

test("a server's memory nearly full at its daily peak: Tight, and move to a bigger size", () => {
  // 3.5 of its 3.8 GB in use at the peak, 1.87 GB of it the validator's.
  const S = machine({ used: 3584, own: 1915, total: 3891 });
  assert.equal(textOf(hardware(S)), `Hardware Tight ${SERVER}`);
  assert.equal(meaning(S), "Hardware. 2 cores · 4 GB memory · daily peak 3.5 GB · 38 GB free. The validator needs about 2 GB at its daily peak. The history it downloads is about 120 MB.");
  // This computer says the same, with the validator's own peak behind the fold.
  assert.equal(memoryRow(S), `4 GB, daily peak 3.5 GB ${SERVER}`);
  assert.ok(thisFold(S).includes("Memory. The most memory in use on this server today or yesterday, 1.9 GB of it the validator's."), thisFold(S));
});

test("a computer at home nearly full: close other programs or use a computer with more memory", () => {
  const S = machine({ mode: "home", os: "windows", device: "Desktop PC", ram: 16, cores: 6, disk: 380, tier: "GOOD", used: 14336, own: 1229, total: 16_270 });
  assert.equal(textOf(hardware(S)), `Hardware Tight ${HOME}`);
  assert.equal(memoryRow(S), `16 GB, daily peak 14 GB ${HOME}`);
});

test("under 4 GB in all is Tight whatever its peak, in the machine's own words", () => {
  assert.equal(textOf(hardware(machine({ ram: 2 }))), "Hardware Tight This server has under 4 GB of memory. Move to a size with more memory.");
  const pi = machine({ mode: "home", ram: 2, cores: 4, disk: 210, tier: "ACCEPTABLE", device: "Raspberry Pi 4", used: 900 });
  assert.equal(textOf(hardware(pi)), "Hardware Tight This computer has under 4 GB of memory. Use a computer with more memory.");
  assert.equal(U.MEM_NEED_GB, 4);
});

test("85% of the memory in all is the line, unrounded; a daily peak under it, or none yet, is Enough", () => {
  // A "4 GB" cloud server has 3.8 GB (3,891 MB): 85% of it is 3,307.35 MB.
  assert.equal(textOf(hardware(machine({ used: 3308, total: 3891 }))), `Hardware Tight ${SERVER}`);
  assert.equal(textOf(hardware(machine({ used: 3307, total: 3891 }))), "Hardware Enough");
  assert.equal(U.MEM_FULL, 0.85);
  // An older node without the total: ram_gb, 4,096 MB, so 3,481.6 MB.
  assert.equal(textOf(hardware(machine({ used: 3482 }))), `Hardware Tight ${SERVER}`);
  assert.equal(textOf(hardware(machine({ used: 3481 }))), "Hardware Enough");
  // 2.2 of 3.8 GB, as a fresh install's catch-up measured: Enough, the peak said.
  const S = machine({ used: 2253, own: 1915, total: 3891 });
  assert.equal(textOf(hardware(S)), "Hardware Enough");
  assert.equal(meaning(S), "Hardware. 2 cores · 4 GB memory · daily peak 2.2 GB · 38 GB free. Enough to run a validator. The history it downloads is about 120 MB.");
  assert.equal(memoryRow(S), "4 GB, daily peak 2.2 GB");
  // No peak yet (the node's first three hours), or an older node: no word of it.
  const fresh = machine({ ram: 8, cores: 4, total: 7_940 });
  assert.equal(textOf(hardware(fresh)), "Hardware Enough");
  assert.equal(meaning(fresh), "Hardware. 4 cores · 8 GB memory · 38 GB free. Enough to run a validator. The history it downloads is about 120 MB.");
  assert.equal(memoryRow(fresh), "8 GB");
  // A node without the machine's memory: no Memory row.
  assert.equal(memoryRow(machine({ ram: null })), null);
});

test("a Mac is Tight only under 4 GB: macOS counts memory it can free as used", () => {
  // 95% in use on an 8 GB Mac under no pressure: Enough, and the machine's
  // figure isn't shown; the validator's own peak is, behind the fold.
  const mac = machine({ mode: "home", os: "macos", device: "Mac mini", ram: 8, cores: 8, disk: 412, tier: "GOOD", used: 7782, own: 1229, total: 8192 });
  assert.equal(textOf(hardware(mac)), "Hardware Enough");
  assert.doesNotMatch(meaning(mac), /daily peak/);
  assert.equal(memoryRow(mac), "8 GB");
  assert.ok(thisFold(mac).includes("Memory. The most memory the validator held today or yesterday: 1.2 GB."), thisFold(mac));
  // The 4 GB rule holds.
  const small = machine({ mode: "home", os: "macos", device: "Mac mini", ram: 3, cores: 8, disk: 412, tier: "GOOD", used: 3000 });
  assert.equal(textOf(hardware(small)), "Hardware Tight This computer has under 4 GB of memory. Use a computer with more memory.");
  // A Mac run as a server, the same.
  assert.equal(textOf(hardware(machine({ os: "macos", ram: 16, used: 16000, total: 16384 }))), "Hardware Enough");
});

test("memory and disk both tight: both lines, memory first, the How? within its 35 words", () => {
  const S = machine({ used: 3584, own: 1915, total: 3891, disk: 3 });
  assert.equal(textOf(hardware(S)), `Hardware Tight ${SERVER} Only 3 GB free.`);
  const how = meaning(S).replace(/^Hardware\. /, "");
  assert.equal(how, "2 cores · 4 GB memory · daily peak 3.5 GB · 3 GB free. It needs about 2 GB over six years, which is tight. The validator needs about 2 GB at its daily peak.");
  assert.ok((how.match(/[\p{L}\p{N}]+/gu) || []).length <= 35, how);
  // The disk alone keeps its own words, as before.
  assert.equal(textOf(hardware(machine({ ram: 8, disk: 3 }))), "Hardware Tight Only 3 GB free.");
});

// docs/ui-words.md's budgets on the views shots.mjs draws, and on This
// computer's busiest (paused, checking blocks, getting ready) with the
// fake's daily peaks, without a browser: the fake's own answers
// (tools/fakedc26.json, which tests/fake_dcmode.rs holds to the fake),
// counted by dom.mjs wordsOf.
test("the rc.27 views keep docs/ui-words.md's budgets, counted on the fake's own answers", () => {
  const FAKE = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fakedc26.json"), "utf8"));
  const tight = FAKE["welcome-tightmem"];
  assert.ok(tight && tight.status && tight.setup, "welcome-tightmem in tools/fakedc26.json");
  const su = tight.setup;
  assert.deepEqual([su.ram_gb, su.mem_total_mb, su.mem_used_peak_mb, su.mem_peak_mb], [4, 3891, 3584, 1915]);
  const stateOf = (F, path, setup) => {
    const S = state(F.status, { setup, network: F.network });
    S.keys = F.keys;
    S.path = path;
    return S;
  };
  const view = (S) => (S.path === "/this" ? P.thisMachine(S, actions()) : U.welcome(S, actions())).main;
  const views = [["welcome-tightmem", "welcome-tightmem", "/setup/welcome", SERVER], ["this-tightmem", "welcome-tightmem", "/this", `4 GB, daily peak 3.5 GB ${SERVER}`],
    ["this-paused", "launch:win+paused", "/this", "16 GB, daily peak 7.2 GB"], ["this-blocks", "join-blocks:win", "/this", "16 GB, daily peak 7.2 GB"],
    ["this-syncing", "syncing:win", "/this", "16 GB, daily peak 7.2 GB"]];
  for (const [name, scenario, path, line] of views) {
    const F = FAKE[scenario];
    assert.ok(F && F.status && F.setup, `${scenario} in tools/fakedc26.json`);
    const S = stateOf(F, path, F.setup);
    const main = view(S);
    assert.ok(textOf(main).includes(line), `${name}: ${textOf(main)}`);
    if (scenario.includes("paused")) assert.ok(S.status.signing_paused, name);
    const w = wordsOf(main);
    const said = `${name}: ${JSON.stringify({ answer: w.answer, page: w.page, folded: w.folded, headline: w.headline, lede: w.lede, howMax: w.howMax })}`;
    // Welcome's headline and lede are every Welcome's (the lines
    // of 14 Nov, over their budgets before): held to the same page without
    // the daily peaks, so the warning adds no word to them.
    const w0 = wordsOf(view(stateOf(F, path, { ...F.setup, mem_peak_mb: undefined, mem_used_peak_mb: undefined })));
    assert.deepEqual([w.headline, w.lede, w.answer], [w0.headline, w0.lede, w0.answer], said);
    const problems = B.budgetProblems(path, 0, {}, { ...w, first: 0 }).filter((p) => !/^W (headline|lede):/.test(p));
    assert.deepEqual(problems, [], said);
    assert.ok(w.page <= B.BUDGET.page && w.page > w0.page, said);
    console.log(`${said}, without the daily peaks ${w0.page}`);
  }
});
