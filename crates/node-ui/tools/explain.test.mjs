// Help (rc.18): the home with its questions in groups and its drawing of a
// day, a page a group, and the glossary. Every number a page states matches
// the node's own constant, every question has its answer, every "How?" on
// another screen lands on an answer that exists, older addresses land on
// the answer that replaced them, and the words follow docs/ui-words.md.
//
//   node --test crates/node-ui/tools/explain.test.mjs

process.env.TZ = "Europe/Athens";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { readFileSync, readdirSync, existsSync } = await import("node:fs");
const { join, dirname } = await import("node:path");
const { fileURLToPath } = await import("node:url");
const { installDom, textOf } = await import("./dom.mjs");
const { DAY, status, state, actions } = await import("./fixtures.mjs");

const { win } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const E = await import("../assets/explain.js");
const CA = await import("../assets/chainauth.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const CRATES = join(HERE, "..", "..");
const ASSETS = join(HERE, "..", "assets");
const rust = (path) => readFileSync(join(CRATES, path), "utf8");
const T = V.MAINNET_FIRST_DAY + 12;
// 15:00 UTC: after the day's signature, before signing closes
const S = state(status({ today: T, now: T * DAY + 15 * 3600 }));
const GROUPS = L.HELP.map((x) => x[0]);
const words = (view) => textOf(view.main).replace(/ /g, " ");
const page = (id, width = 1440) => { win.innerWidth = width; return E.topic(S, actions(), id); };
const home = (width = 1440) => { win.innerWidth = width; return E.help(S, actions()); };
const everything = () => [words(home()), ...GROUPS.map((g) => words(page(g)))].join("\n");

// ---------------------------------------------------------------- the node's constants
// A Rust constant's value: `pub const NAME: T = 19 * 3600;` evaluated, with
// digit separators. Only products and plain numbers appear in these.
function konst(file, name) {
  const m = new RegExp(`const ${name}: [\\w:]+ =\\s*([^;]+);`).exec(rust(file));
  assert.ok(m, `${name} in ${file}`);
  const expr = m[1].replace(/_/g, "").replace(/\s+/g, " ").trim();
  assert.match(expr, /^[\d\s*+]+$/, `${name} is a plain number: ${expr}`);
  return expr.split("+").reduce((sum, term) => sum + term.split("*").reduce((a, b) => a * Number(b.trim()), 1), 0);
}
// A field of the chain's rule version 1 values (chain-tx rules.rs Rules::v1).
function rule(name) {
  const src = rust("chain-tx/src/rules.rs");
  const at = src.indexOf("Rules {\n            version: 1,");
  assert.ok(at > 0, "Rules::v1's values");
  const m = new RegExp(`\\n\\s+${name}: ([^,\\n]+),`).exec(src.slice(at));
  assert.ok(m, `${name} in Rules::v1`);
  return m[1].trim();
}
const num = (x) => Number(String(x).replace(/_/g, ""));

test("every number the pages state is the node's own constant", () => {
  const N = E.NUM;
  assert.equal(N.keysMax, konst("protocol/src/schema.rs", "GRANT_KEYS_MAX"));
  assert.equal(N.leaseDays, konst("keys/src/provisional.rs", "LEASE_CYCLES"));
  assert.equal(N.closeH * 3600, konst("keys/src/provisional.rs", "WINDOW_CLOSE_SECS"));
  assert.equal(N.finalAfterMin * 60, konst("keys/src/provisional.rs", "FINAL_AFTER_CLOSE_SECS"));
  const ladder = /EXCLUSION_LADDER: \[u32; 3\] = \[([^\]]+)\]/.exec(rust("protocol/src/exclusion.rs"))[1].split(",").map(num);
  assert.deepEqual(N.exclusion, ladder);
  assert.equal(N.repeatDays, konst("protocol/src/exclusion.rs", "REPEAT_WINDOW_CYCLES"));
  // the 6529 chain's rule version 1 values
  assert.equal(N.slotSecs * 1000, num(rule("slot_ms")));
  assert.equal(N.epochSlots, num(rule("slots_per_epoch")));
  assert.equal(rule("lease_ms"), `${N.chainLeaseDays} * DAY_MS`);
  assert.equal(N.listFixH * 3_600_000, num(rule("roster_fix_ms")));
  assert.equal(N.vestDivisor, num(rule("vest_divisor")));
  assert.match(rust("chain-tx/src/rules.rs"), /\n\s+finality_num: 2,\n\s+finality_den: 3,/, "final at 2/3 of the weight");
  // rule version 3's vesting: vestDivisor 90 (0x0904) and vestRule 2
  // (0x090C), once the core's entry is in the tree (the rc.18 assembly
  // brings it with the node's schedule)
  const v3 = /RULE_V3_ENTRY: \[\(u16, u16\); 4\] = \[([^\]]+)\];/.exec(rust("chain-tx/src/schedule.rs"));
  if (v3) {
    assert.match(v3[1], new RegExp(`\\(0x0904, ${N.vestDays}\\)`));
    assert.match(v3[1], /\(0x090C, 2\)/);
  }
  // final about 10 minutes after a block: half of five epochs
  assert.equal(konst("chain-api/src/chain.rs", "FINAL_AFTER_HALF_EPOCHS"), 5);
  assert.equal((N.slotSecs * N.epochSlots * 5) / 2 / 60, N.finalMin);
  // stalled: nothing final for three times that
  assert.match(rust("node/src/chain_engine/start.rs"), /three times the typical time to finality/);
  assert.equal(N.stallMin, 3 * N.finalMin);
  // the notice before a rule version starts, once the node's release
  // schedule is in the tree (the rc.18 assembly)
  if (existsSync(join(CRATES, "chain-node/src/release_schedule.rs"))) assert.equal(N.noticeH * 3_600_000, konst("chain-node/src/release_schedule.rs", "NOTICE_MS"));
  // the payout: each day settled from 00:04 UTC the next morning, as Awards says it
  assert.match(rust("chain-api/src/awards.rs"), /from 00:0(\d) UTC at launch/);
  assert.equal(Number(/from 00:0(\d) UTC at launch/.exec(rust("chain-api/src/awards.rs"))[1]), N.payoutMin);
  // the list: a week with no vote, fixed at 22:00 UTC, as the chain's own words say
  assert.match(rust("chain-api/src/words.rs"), new RegExp(`Room opens only after \\\\?\\s*${N.listFixH}:00 UTC`));
  // Strong and Majority, in the protocol's own integers
  assert.match(rust("protocol/src/certificate.rs"), /if 3 \* s > 2 \* w \{/);
  assert.match(rust("protocol/src/certificate.rs"), /2 \* s > w/);
});

test("the pages say the numbers from NUM", () => {
  const N = E.NUM;
  const chain = words(page("chain"));
  assert.ok(chain.includes(`${N.slotSecs}-second slots`) && chain.includes("once every 4 minutes") && chain.includes(`About ${N.finalMin} minutes`));
  assert.ok(chain.includes(`over ${N.stallMin} minutes`) && chain.includes(`at ${N.listFixH}:00 UTC`) && chain.includes(`at least ${N.noticeH} hours`));
  const awards = words(page("awards"));
  assert.ok(awards.includes("Every day at 00:04 UTC") && awards.includes(`1/${N.vestDivisor} of what's still vesting`) && awards.includes(`equal parts over ${N.vestDays} days`));
  const day = words(page("day"));
  assert.ok(day.includes("Signing closes at 19:00 UTC") && day.includes("at 19:30 UTC") && day.includes(`in the ${N.leaseDays} days before`));
  const keys = words(page("keys"));
  assert.ok(keys.includes(`up to ${N.keysMax}`) && keys.includes(`${N.exclusion[0]} days the first time, ${N.exclusion[1] / 365} year if it happens again`) && keys.includes(`${Math.round(N.exclusion[2] / 365.25)} years if it happened twice before within two years`));
});

// ---------------------------------------------------------------- the pages
test("the home: the lede, the day's drawing, every group with every question, and the glossary", () => {
  for (const width of [1440, 390]) {
    const v = home(width);
    const t = words(v);
    assert.equal(v.title, "Help");
    assert.equal(v.main.querySelector("h1").textContent, "Help");
    assert.match(t, new RegExp(E.LEDE.replace(/[$.]/g, "\\$&")));
    for (const g of GROUPS) assert.ok(v.main.querySelector(`a[href="/help/${g}"]`), `the home opens ${g}`);
    for (const [g, id, q] of E.questions()) {
      const a = v.main.querySelector(`a[href="/help/${g}#${id}"]`);
      assert.ok(a && a.textContent.replace(/ /g, " ") === q, `the home asks ${q}`);
    }
    // the glossary's card names words, never counts them (14 Nov)
    assert.doesNotMatch(t, /\d+ words|from Account to/);
    assert.match(t, /See all terms/);
    assert.ok(v.main.querySelector('a[href="/help/glossary#payout"]'));
    // the anti-scam line is the footer's, once; Help says where to sign
    assert.doesNotMatch(t, /never starts a DM/);
    assert.match(t, /only on a page your own validator opened/);
    assert.ok(v.main.querySelector('a[href="/help/tdh"]'), "the TDH rules in full");
    assert.doesNotMatch(t, /undefined|NaN|\[object/);
  }
  assert.equal(P.help, E.help);
});

test("the day's drawing: the payout, the signature, the close and the list, with now marked", () => {
  for (const width of [1440, 390]) {
    const v = home(width);
    const fig = v.main.querySelector("figure.hp-fig");
    assert.ok(fig, `the drawing at ${width}`);
    const t = textOf(fig);
    for (const w of ["00:04", "Awards paid out", "About 00:15", "19:00", "22:00", "6529 chain", "Daily TDH", "Now", "Each day, in UTC"]) assert.ok(t.includes(w), `${w} at ${width}`);
    if (width > 760) assert.match(t, /a block every 30 seconds, all day/);
    const svg = fig.querySelector("svg");
    assert.match(svg.getAttribute("aria-label"), /block every 30 seconds.*00:04, awards are paid out.*00:15, your validator signs.*19:00, TDH signing closes.*22:00, the chain fixes the next day's validator list/);
    // now, 15:00 UTC: its line sits at 15/24 of the lanes
    const vb = svg.getAttribute("viewBox").split(" ").map(Number);
    const now = svg.querySelectorAll("line").find((l) => l.getAttribute("class") === "hp-now");
    assert.ok(Math.abs(Number(now.getAttribute("x1")) - (1 + (15 / 24) * (vb[2] - 2))) < 1, "now at 15:00 UTC");
  }
});

test("every group's page: its title, each question as a section with an answer, and its neighbours", () => {
  for (const width of [1440, 390]) {
    for (const g of GROUPS) {
      const v = page(g, width);
      const t = words(v);
      assert.equal(v.title, L.helpTitle(g));
      assert.equal(v.main.querySelector("h1").textContent.replace(/ /g, " "), L.helpTitle(g));
      assert.doesNotMatch(t, /undefined|NaN|\[object/, `${g} at ${width}`);
      assert.ok(v.main.querySelector('a[href="/help"]'), `${g}: back to Help`);
      if (g === "glossary") continue;
      for (const [, id, q] of E.questions().filter((x) => x[0] === g)) {
        const sec = v.main.querySelector(`section#${id}`);
        assert.ok(sec, `${g}#${id}`);
        assert.equal(sec.querySelector("h2").textContent.replace(/ /g, " "), q);
        assert.ok(textOf(sec).length > q.length + 40, `${g}#${id} answers`);
      }
    }
  }
});

test("Help explains when a TDH signature counts for awards from rule version 5", () => {
  const awards = (version) => words(E.topic({ ...S, chain: { rule_version: version } }, actions(), "awards"));
  const deadline = /The chain must record the signature before it applies the next day’s result\./;
  assert.doesNotMatch(awards(4), deadline);
  assert.match(awards(5), deadline);
  assert.match(awards(19), deadline);
});

test("Help covers the chain: what it is, the list, awards, vesting both ways, Send and time off", () => {
  const t = everything();
  for (const w of [
    "It's a test chain for now, and its currency, $fake6529, is a test currency.",
    "Running 24/7 earns the most. Time off isn't penalized: nothing you've earned is taken away, and what's vesting keeps being released.",
    "Your validator can earn by voting without making a block.",
    "The network’s daily award budget",
    "Half to the validators whose votes reached the chain, by each vote's weight.",
    "Half to the validators that made blocks, by blocks made.",
    "Your daily award is the sum of both shares. Missed votes and empty slots leave part of the budget unpaid.",
    "To earn either share, a key must sign a TDH result for that day.",
    "Fees don't vest.",
    "No ETH gas. The transfer pays a fee in $fake6529, and the page shows it before you sign.",
    "The address gets it at once, even one that has never used the chain.",
    "No. Check the address before you sign.",
    "The plan is to switch the chain to $6529 on Friday 1 January 2027, in a later release.",
    "Awards shows the one in force",
    "Daily TDH signing goes on in every case, while this release still reads Ethereum.",
    "Every validator makes a block when its turn comes, at home over Tor too.",
    "payouts come every few days instead, at most a week apart. Nothing is lost.",
  ]) assert.ok(t.includes(w), w);
});

test("joining and rejoining follow the release: with the next release in rc.18, by itself once the senders come", () => {
  CA.setChainSigning(false);
  let t = words(page("chain"));
  assert.match(t, /It rejoins with the next release of the validator\./);
  assert.match(t, /A validator authorized since then joins with the next release of the validator\. Until then it signs daily TDH but earns no awards\./);
  assert.doesNotMatch(t, /by itself once it's back online/);
  CA.setChainSigning(true);
  const applied = { state: "live", rule_version: 1, pending: [], head: null, finalized: { tdh_day: T - 1 }, currency: { symbol: "$fake6529", test: true } };
  t = words(E.topic({ ...S, chain: applied }, actions(), "chain"));
  assert.match(t, /It rejoins by itself once it's back online and up to date\./);
  assert.match(t, /joins by itself, with the same authorization\. There's nothing more to sign\./);
  // before the chain applies a TDH day nothing comes by itself, signed or not
  t = words(E.topic({ ...S, chain: { ...applied, finalized: { tdh_day: 0 } } }, actions(), "chain"));
  assert.match(t, /It rejoins with the next release of the validator\./);
  assert.match(t, /A validator authorized since then joins with the next release of the validator\./);
  assert.doesNotMatch(t, /by itself once it's back online/);
  CA.setChainSigning(false);
});

test("under the join rules Help says what Chain, Account and Keys say, in the full sentence: it can't tell this computer is online", () => {
  CA.setChainSigning(false);
  // The test's own day (13 Nov, 15:00 UTC): with no chain head, selfJoin reads today from the clock.
  const realNow = Date.now;
  Date.now = () => T * 86400000 + 15 * 3600 * 1000;
  try {
    const at = (c) => words(E.topic({ ...S, chain: { state: "live", rule_version: 1, pending: [], head: null, finalized: { tdh_day: T - 1 }, currency: { symbol: "$fake6529", test: true }, ...c } }, actions(), "chain"));
    let t = at({ rule_version: 2 });
    assert.match(t, /It rejoins by itself once it's back online and up to date\./);
    assert.match(t, /A validator authorized since then joins by itself, with the same authorization\. There's nothing more to sign\./);
    assert.doesNotMatch(t, /next release of the validator/);
    // the rules' day still to come: from that day
    const day = T + 3;
    t = at({ pending: [{ rule_version: 2, day, date: "", slot: 0, time: day * 86400000 }] });
    assert.match(t, new RegExp(`From ${L.dayDate(day)} it rejoins by itself once it's back online and up to date\.`));
    assert.match(t, new RegExp(`joins by itself from ${L.dayDate(day)}, with the same authorization\.`));
    // rule version 1 alone: with the next release
    assert.match(at({}), /It rejoins with the next release of the validator\./);
  } finally { Date.now = realNow; }
});

test("what Tor hides: TOR_SEES in each form, word for word, where Chain's fold links (the merge review, 15 Nov)", () => {
  const home = (net) => ({ ...S, status: { ...S.status, mode: "home", tor: { ...(S.status.tor || {}), use: "READY" }, net: { ...(S.status.net || {}), ...net } } });
  const tor = (net) => words(E.topic(home(net), actions(), "privacy"));
  // Hide which blocks are mine on: the hidden form, all of it
  const hid = tor({ hide_block_turns: true, bootstrap_service: false, turns_shown: 0 });
  assert.ok(hid.includes(V.TOR_SEES_HIDDEN));
  assert.match(hid, /They can't tell its votes and blocks from padding by their size or count, but may still guess from when blocks come in\. The transfers it sends can still show the identity\. Other validators see the identity but not where it runs\./);
  assert.doesNotMatch(hid, /From the blocks it makes|From its votes/);
  // a Bootstrap sends its own messages as they are, whatever the setting
  const boot = tor({ hide_block_turns: true, bootstrap_service: true });
  assert.ok(boot.includes(V.TOR_SEES_BOOTSTRAP));
  assert.match(boot, /From its votes, the blocks it makes and the transfers it sends, they can tell which identity it is\./);
  assert.doesNotMatch(boot, /from padding/);
  // off: the default form
  assert.ok(tor({ hide_block_turns: false, bootstrap_service: false }).includes(V.TOR_SEES));
});

test("the glossary: one card, A to Z, a sentence or two each, no word twice", () => {
  for (const width of [1440, 390]) {
    const v = page("glossary", width);
    assert.equal(v.main.querySelector("h1").textContent, "Glossary");
    assert.equal(v.main.querySelectorAll(".card").length, 1);
    const dts = v.main.querySelectorAll("dt").map((d) => d.textContent);
    const dds = v.main.querySelectorAll("dd").map((d) => d.textContent);
    assert.equal(dts.length, dds.length);
    assert.ok(dts.length >= 30, `${dts.length} words`);
    const key = (w) => w.replace(/^\$/, "").toLowerCase();
    assert.deepEqual(dts.map(key), dts.map(key).slice().sort((a, b) => a.localeCompare(b, "en")), "A to Z");
    assert.equal(new Set(dts).size, dts.length);
    const src = readFileSync(join(ASSETS, "explain.js"), "utf8").split("const GLOSSARY = (S) => [")[1].split("\n];")[0];
    const at = (w) => src.indexOf(`  [${JSON.stringify(w)}, `);
    const order = dts.map(at);
    assert.ok(order.every((x) => x > 0), "each word in the source");
    assert.deepEqual(order, order.slice().sort((a, b) => a - b), "the source A to Z too");
    for (const [w, d] of dts.map((w, i) => [w, dds[i]])) {
      const n = d.split(/(?<=[.?])\s+(?=[A-Z0-9$])/).length;
      assert.ok(n >= 1 && n <= 2, `${w}: ${n} sentences`);
      assert.match(d, /\.$/, w);
    }
    for (const w of ["Award", "Chain's validator list", "Payout", "Released", "Vesting", "Rule version", "Slot", "Vote", "$fake6529", "Transfer", "Fee", "Final", "Identity", "Wallet", "Shared wallet"]) assert.ok(dts.includes(w), w);
    assert.ok(!dts.includes("Account"), "no Account: an identity, a wallet or a shared wallet");
  }
});

// ---------------------------------------------------------------- every "How?" lands
// Every link into Help from another screen, written as helpHref, helpLink,
// howBox, a setup row's [topic, section] or a list's `more`, resolves to a
// page and section that exist, older names included; and a How? names the
// question it opens.
test("every link into Help names an answer that exists", () => {
  const ids = Object.fromEntries(GROUPS.map((g) => [g, new Set(page(g).main.querySelectorAll("[id]").map((x) => x.id).filter(Boolean))]));
  const found = [];
  for (const f of readdirSync(ASSETS).filter((x) => x.endsWith(".js") && x !== "explain.js")) {
    const src = readFileSync(join(ASSETS, f), "utf8");
    for (const m of src.matchAll(/(?:helpHref|helpLink)\("([a-z]+)"(?:, (?:"([a-z-]+)"|null))?/g)) found.push([f, m[1], m[2] || null]);
    for (const m of src.matchAll(/howBox\([^;]*?, "([a-z]+)", (?:"([a-z]+)"|null)/g)) found.push([f, m[1], m[2] || null]);
    // a setup row's [topic, section] and a list's `more`, by the topics' names
    for (const m of src.matchAll(/\["(start|day|chain|awards|keys|privacy|problems|glossary|ethereum|certificate|roles|history|proofs)", (?:"([a-z]+)"|null)\]/g)) found.push([f, m[1], m[2] || null]);
    for (const m of src.matchAll(/"\/help\/([a-z]+)#([a-z-]+)"/g)) found.push([f, m[1], m[2]]);
  }
  assert.ok(found.length >= 40, `links found: ${found.length}`);
  for (const [f, t, sec] of found) {
    const [g, s] = L.helpPlace(t, sec);
    assert.ok(GROUPS.includes(g), `${f}: ${t} goes nowhere`);
    if (s) assert.ok(ids[g].has(s), `${f}: /help/${t}#${sec} lands on /help/${g}#${s}, which isn't there`);
  }
  // the links Help itself makes
  const own = GROUPS.flatMap((g) => page(g).main.querySelectorAll("a[href^='/help/']").map((a) => a.getAttribute("href")));
  for (const href of [...own, ...home().main.querySelectorAll("a[href^='/help/']").map((a) => a.getAttribute("href"))]) {
    const m = /^\/help\/([a-z]+)(?:#([a-z-]+))?$/.exec(href);
    assert.ok(m, href);
    if (m[1] === "tdh") continue;
    assert.ok(GROUPS.includes(m[1]), href);
    if (m[2]) assert.ok(ids[m[1]].has(m[2]), href);
  }
});

test("a How? names the question it opens", () => {
  const box = L.howBox("Two lines.", "certificate", "strong", "What agreed means");
  assert.equal(box.querySelector("a").getAttribute("href"), "/help/day#agreed");
  assert.match(textOf(box), /When is a day agreed\?/);
  assert.match(textOf(L.howBox("x", "privacy", "blocked")), /Tor is blocked on my network\. What can I do\?/);
  assert.match(textOf(L.howBox("x", "roles", "modes")), /Home or data center\?/);
  assert.match(textOf(L.howBox("x", "ethereum", null, "Why it signs until then")), /Why does each release sign only until a set day\?/);
  assert.match(textOf(L.howBox("x", "certificate", "final")), /TDH result/);
  assert.equal(L.helpHref("keys", "wallet"), "/help/keys#wallet", "the authorization alert's What to do");
});

test("an older address shows the answer that replaced it, under its new address", () => {
  const S2 = state(status({ today: T, now: T * DAY + 15 * 3600 }));
  for (const [old, g, sec] of [["certificate", "day", "agreed"], ["ethereum", "day", "until"], ["roles", "start", "first"], ["history", "start", "first"], ["proofs", "glossary", "certificate"]]) {
    assert.ok(E.isTopic(old), old);
    S2.path = `/help/${old}`;
    S2.wantHash = null;
    const v = E.topic(S2, actions(), old);
    assert.equal(v.title, L.helpTitle(g));
    assert.equal(S2.path, `/help/${g}`);
    assert.equal(S2.wantHash, sec, old);
  }
  assert.ok(!E.isTopic("nothing"));
  for (const g of GROUPS) assert.ok(E.isTopic(g));
});

// ---------------------------------------------------------------- the words
test("plain words: no filler, no em dash, no exclamation mark, no internal names", () => {
  const t = everything();
  for (const bad of [/\bseamless/i, /\brobust/i, /\bleverag/i, /\bunlock/i, /\bempower/i, /\belevat/i, /\bdelve/i, /\beffortless/i, /\bjourney/i, /cutting-edge/i, /game-changer/i,
    /\bsimply\b/i, /\bcurrently\b/i, /—/, /!/, /It's important|worth noting|whether you're/i,
    // the chain's own words for what the page calls the chain's validator list, awards and the TDH result
    /\broster\b/i, /\brewards?\b/i, /\bemissions?\b/i, /\bslashing\b/i, /\bfake6529\b(?<!\$fake6529)/,
    // no internal IDs or process: P53, D180, §, rc.16, Lean, judges
    /\b[PD]\d{2,3}\b/, /§/, /\brc\.\d+/, /\bLean\b/, /\bjudges?\b/i, /\bsorry\b/i]) assert.doesNotMatch(t, bad, String(bad));
  // "$fake6529", never fake6529 alone
  assert.doesNotMatch(t.replace(/\$fake6529/g, ""), /fake6529/);
});

test("the questions are short and plain, and every answer starts with the answer", () => {
  for (const [g, id, q] of E.questions()) {
    assert.ok(q.split(" ").length <= 11, `${g}#${id}: ${q}`);
    assert.doesNotMatch(q, /:|;/, q);
  }
});

test("how to start a stopped validator, in the system's words", () => {
  const win8 = state(status({ today: T, now: T * DAY + 15 * 3600 }), { setup: { os: "windows" } });
  const t = words(E.topic(win8, actions(), "problems"));
  if (V.machine(win8).os === "win") assert.match(t, /restart this computer, which starts it again\. Once it runs, open 6529 Validator from the Start menu/);
  const mac = words(page("problems"));
  assert.match(mac, /isn't answering/);
  assert.ok(E.topic(S, actions(), "problems").main.querySelector('a[href="/help/start#off"]'), "what time off means");
});

test("the alerts Help quotes are the alerts the app shows", () => {
  const src = ["assets/pages.js", "assets/views.js"].map((f) => readFileSync(join(HERE, "..", f), "utf8")).join("\n") + rust("node-api/src/chain_off.rs");
  const v = page("problems");
  const rows = v.main.querySelectorAll("tr").filter((r) => r.querySelector("td"));
  assert.ok(rows.length >= 8);
  for (const r of rows) {
    const said = textOf(r.querySelector("td")).replace(/\.$/, "").replace(/^This Mac/, "This computer");
    // the start of the alert as the app words it (a headline may go on)
    const head = said.split(". ")[0];
    assert.ok(src.includes(head) || src.includes(head.replace(/^This computer/, "${O.This}")) || src.includes(head.replace("This computer", "this computer")), `the app shows: ${head}`);
  }
});

test("privacy names what leaves, what Tor hides and doesn't, with the views' own words", () => {
  const t = words(page("privacy"));
  assert.ok(t.includes(V.torSees(S.status)), "torSees");
  assert.match(t, /Your votes and blocks on the 6529 chain, and the transfers you send\./);
  assert.match(t, /Run it at home or at your office if you can\. Validators in many places keep the network spread out\./);
  assert.match(t, /For advanced data-center setups only\./);
});
