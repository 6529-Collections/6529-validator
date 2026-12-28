// What testers of rc.7 found on the page, fixed for rc.8: the top pill
// and Today's headline agree after authorizing (B133); every time is in
// UTC unless Settings › Show this computer's time is on (B134), checked on
// a machine in Los Angeles, so a local time would show
// (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/testers8.test.mjs

process.env.TZ = "America/Los_Angeles";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { readFileSync } = await import("node:fs");
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, rec, grant, status, state, actions, cert } = await import("./fixtures.mjs");
const { needsOf } = await import("./nodeview.mjs");

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const N = await import("../assets/network.js");
const E = await import("../assets/explain.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
// The pill's words as app.js's PILL table has them, by status.
const pillWords = (k) => {
  const m = new RegExp(`\\b${k}: \\["[a-z]+", "[a-z]+", "([^"]+)"`).exec(APP);
  return m ? m[1] : null;
};
// What the top bar's pill says for a view (app.js topbar and statusPill:
// the view's word, else its status's).
const pillOf = (v) => v.top.pillWord || pillWords(v.top.status || "ok");
const h1Of = (v) => textOf(all(v.main, "h1")[0]);

// ---------------------------------------------------------------- B133
test("B133: after authorizing, the pill says what Today's headline says", () => {
  store.clear();
  assert.equal(pillWords("busy"), "Getting ready");
  // Every step done, the key counts from tomorrow (a tester: "Getting
  // ready" stayed at the top beside "You're set.", even after the Ethereum
  // check had finished): one statement, Authorized, in the headline and
  // the pill (testers: "it showed me as a validator before and now has
  // changed").
  const done = () => status({ today: T, cycles: [rec(T, "NOT_SIGNED", { computed: true, cert: cert(T, { acc: 3, sw: 70 }) }), rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })] });
  const st = done();
  const S = state(st, { grants: [grant({ from: T + 1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S).state, "authorized");
  assert.equal(V.readiness(S).ready, true);
  const v = V.today(S, actions());
  assert.match(h1Of(v), /^Authorized\. It starts signing tomorrow, [A-Z][a-z]{2} \d+ Nov\.$/);
  assert.equal(v.top.status, "authorized");
  assert.equal(pillOf(v), "Authorized");

  // A step still running (the Ethereum check): the same statement, and the
  // steps card says what it still does.
  const st2 = done();
  st2.data.anchor_age_secs = null;
  st2.data.anchor_number = null;
  const S2 = state(st2, { grants: [grant({ from: T + 1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S2).state, "authorized");
  assert.equal(V.readiness(S2).ready, false, "the Ethereum step runs");
  const v2 = V.today(S2, actions());
  assert.match(h1Of(v2), /^Authorized\. It starts signing tomorrow, [A-Z][a-z]{2} \d+ Nov\.$/);
  assert.equal(v2.top.status, "authorized");
  assert.equal(pillOf(v2), "Authorized");
  assert.match(textOf(v2.main), /Its first signature is at about 00:15 UTC, once the steps below are done\./);
  assert.ok(all(v2.main, ".readycard").length, "the steps card");
  // This computer: the same headline, and the role names the same day (the
  // node's own fields for a key that counts from tomorrow)
  Object.assign(st2.keys[0], { standing: "AUTHORIZED_LATER", counts_from_day: T + 1, granted_for: null });
  st2.role = "WATCHER";
  const tm = textOf(P.thisMachine(S2, actions()).main);
  const first = /Today Authorized\. It starts signing tomorrow, ([A-Z][a-z]{2} \d+ Nov)\./.exec(tm);
  assert.ok(first, tm);
  assert.match(tm, new RegExp(`^This computer Mac mini This computer signs from ${first[1]}\\.`));
  assert.match(tm, new RegExp(`Role Watcher until ${first[1]} `));
  assert.doesNotMatch(tm, /Getting ready to sign/);

  // At home with Tor off, the rose pill takes its own word, never "You're
  // set" beside the Tor banner.
  const st3 = done();
  st3.tor.enabled = false;
  st3.tor.state = "OFF";
  const v3 = V.today(state(st3, { grants: [grant({ from: T + 1, state: "EFFECTIVE" })] }), actions());
  assert.equal(v3.top.status, "toroff");
  assert.equal(v3.top.pillWord, null);
  assert.equal(pillOf(v3), "Tor off");
});

// ---------------------------------------------------------------- B134
// A tester: "I would recommend that by default we dont show the local time
// on the interface. It can dox someone's geographical region/timezone if
// they screenshot the validator without realizing." Agreed: "yes good
// idea".
const SETUP = (localTime, saved) => ({ detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", own_node_found: false,
  configurable: ["tor_enabled", "update_check", "local_time"], settings: { local_time: localTime }, settings_saved: saved === undefined ? null : { local_time: saved } });

test("B134: every time is UTC alone by default, on a machine in Los Angeles", () => {
  store.clear();
  assert.equal(L.timeZone, "America/Los_Angeles");
  L.setLocalTime(false);
  // Mon 2 Nov 00:15 UTC is Sun 1 Nov 16:15 in Los Angeles
  const t = (D1 + 1) * DAY + 900;
  assert.equal(L.here(t), "00:15 UTC");
  assert.equal(L.clockText(t), "00:15 UTC");
  assert.equal(L.whenFull(t), "Mon 2 Nov, 00:15 UTC");
  assert.equal(L.whenHere(t), "Mon 2 Nov, 00:15 UTC");
  assert.equal(L.hereFrom(t, t - 60), "00:15 UTC");
  assert.equal(L.hereFrom(t, t - 3600), "Mon 00:15 UTC", "UTC's own date, against Sunday 23:15 UTC");
  assert.equal(L.localDate(t), "Mon 2 Nov", "the top bar's date is UTC's");
  assert.equal(L.localDay(t), D1 + 1);
  assert.equal(L.hhmm(t), "00:15");
  assert.equal(L.signingHours(D1 + 1), "00:00 to 19:00 UTC");
  // Today, the steps and the first signature: "Signs at about 00:15 UTC"
  const S = state(status({ today: T, now: T * DAY + 15 * 3600, cycles: [rec(T, "NOT_SIGNED", { computed: true, cert: cert(T, { acc: 3, sw: 70 }) }), rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })] }), { grants: [grant({ from: T + 1, state: "EFFECTIVE" })], setup: SETUP(false) });
  const today = textOf(V.today(S, actions()).main);
  assert.match(today, /starts signing tomorrow, [A-Z][a-z]{2} \d+ Nov\. Its first signature is at about 00:15 UTC\./);
  assert.doesNotMatch(today, /your time|Los_Angeles|Pacific/);
  // Help's day page: its times in UTC alone
  const day = textOf(E.topic(S, actions(), "day").main);
  assert.match(day, /Signing closes at 19:00 UTC, and at 19:30 UTC each validator publishes/);
  assert.doesNotMatch(day, /your time|Your time/);
  // The peak's next steps never say "Tonight" beside UTC times: it would
  // tell the evening, so the zone
  const late = state(status({ today: T, now: T * DAY + 20 * 3600, cycles: [rec(T, "OPEN")] }), { grants: [grant({ from: T + 1, state: "EFFECTIVE" })], setup: SETUP(false) });
  const steps = U.peakNext(late, { sig: T + 1, later: true }, V.machine(late), {});
  assert.doesNotMatch(JSON.stringify(steps), /Tonight/);
  L.setLocalTime(true);
  assert.equal(L.here(t), "16:15 your time (Mon 00:15 UTC)", "the setting on: B134's local form");
  assert.equal(L.whenFull(t), "Sun 1 Nov, 16:15 your time (Mon 00:15 UTC)");
  L.setLocalTime(false);
});

test("B134: the choice is the install's, read from its settings, config.toml's first", () => {
  assert.equal(L.localTimeOf(undefined), false);
  assert.equal(L.localTimeOf(null), false);
  assert.equal(L.localTimeOf({ settings: null }), false, "an older node: UTC");
  assert.equal(L.localTimeOf(SETUP(false)), false);
  assert.equal(L.localTimeOf(SETUP(true)), true);
  // saved in config.toml just now, the running node read it off: on
  assert.equal(L.localTimeOf(SETUP(false, true)), true);
  assert.equal(L.localTimeOf(SETUP(true, false)), false);
  // app.js sets it from the settings before each draw, a pressed switch
  // first, and the stopped clock follows it
  assert.match(APP, /const local = S\.localTimePending != null \? S\.localTimePending : localTimeOf\(S\.setup\);\n    setLocalTime\(local\);/);
  assert.match(APP, /`Last heard \$\{clockText\(Math\.floor\(S\.fetchedAt \/ 1000\)\)\}`/);
  assert.doesNotMatch(APP, /toTimeString|getHours/);
});

test("B134: Settings › Appearance › Show this computer's time, off by default, saved at once", async () => {
  store.clear();
  L.setLocalTime(false);
  const S = state(status({ today: T }), { setup: SETUP(false) });
  const A = actions();
  const v = P.settings(S, A, "");
  const card = v.main.querySelector("div#appearance");
  const row = card.querySelector("div#time-shown");
  assert.ok(row, "the row is in Appearance");
  const t = textOf(row).replace(/\s+/g, " ");
  // rc.18: what it does in the row's second line, no How?
  assert.match(t, /^Show this computer's time Off by default, so a screenshot doesn't show your time zone\. When on, times show in local time, with UTC beside them\.$/);
  const sw = all(row, "button.sw")[0];
  assert.equal(sw.getAttribute("aria-checked"), "false");
  assert.equal(sw.getAttribute("aria-label"), "Show this computer's time");
  sw.click();
  assert.equal(S.localTimePending, true, "shown at once, before the node answers");
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.find((c) => c[0] === "control")[1], { command: "configure", local_time: true });
  // On: the switch shows it
  const on = state(status({ today: T }), { setup: SETUP(false, true) });
  assert.equal(all(P.settings(on, actions(), "").main.querySelector("div#time-shown"), "button.sw")[0].getAttribute("aria-checked"), "true");
  // A node that can't save it: no row, and the page stays in UTC
  const old = state(status({ today: T }), { setup: { ...SETUP(false), configurable: ["tor_enabled"] } });
  assert.equal(P.settings(old, actions(), "").main.querySelector("div#time-shown"), null);
  // Never "from the next start": it is in effect at once
  assert.doesNotMatch(textOf(P.settings(on, actions(), "").main.querySelector("div#appearance")), /next start/);
});

test("B134: the Network page says which time its signature times are in", () => {
  L.setLocalTime(false);
  const src = readFileSync(new URL("../assets/network.js", import.meta.url), "utf8");
  // rc.10: UTC in the mark itself; the caption only for this computer's own zone
  assert.match(src, /Signed \$\{timeOf\(k\.signed_unix\)\}\$\{utcHere\(\) \? " UTC" : ""\}/);
  assert.match(src, /ownTime && !utcHere\(\) \? `\$\{O\.This\}'s time is when it signed, in your time zone\. `/);
  const views = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  assert.match(views, /\$\{hhmm\(Math\.floor\(e\.unix_ms \/ 1000\)\)\}\$\{utcHere\(\) \? " UTC" : ""\}/, "the app's events: UTC said");
});

// ---------------------------------------------------------------- the ring's 2/3 mark
// Three testers read the ring's "2/3" as their own progress ("Mine says
// 2/3 … So I'm not done yet, right?"): it says "needed" under it, in the
// caption's style, at both widths.
test("the ring's 2/3 mark reads as the line a day has to pass: 2/3 needed", () => {
  store.clear();
  const S = state(status({ today: T, cycles: [rec(T, "SIGNED", { computed: true, cert: cert(T, { acc: 3, sw: 70 }) }), rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })] }), { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] });
  for (const width of [1440, 390]) {
    window.innerWidth = width;
    const texts = all(V.today(S, actions()).main, "text");
    const i = texts.findIndex((x) => textOf(x) === "2/3");
    assert.ok(i >= 0, `the mark at ${width}`);
    // the word under it, on its edge; the TDH it needs is the caption's
    // (rc.18: the three lines crowded the ring's edge)
    const under = texts[i + 1];
    assert.equal(textOf(under), "needed", `under the mark at ${width}`);
    assert.equal(under.getAttribute("class"), "mv-sub", "the caption's style");
    assert.equal(under.getAttribute("x"), texts[i].getAttribute("x"), "on the mark's edge");
    assert.equal(under.getAttribute("text-anchor"), texts[i].getAttribute("text-anchor"));
    // right-aligned beside the tick, or centred under it on a phone's
    // ring, never past the picture's left edge (about 54 px of "needed")
    const x = Number(under.getAttribute("x"));
    assert.ok(under.getAttribute("text-anchor") === "end" ? x >= 56 : x >= 29, `clear of the picture's left edge at ${width}`);
    // 1 Dec: the TDH the mark takes is the certificate's record's
    assert.match(textOf(V.today(S, actions()).main.querySelector("figcaption.ringcap")), /Past the 2\/3 mark, the day is agreed\.|The mark is 2\/3 of that TDH\./);
  }
  window.innerWidth = 1440;
});

// ---------------------------------------------------------------- the network's counts and first day, as the network's
// rc.8, on a tester with one computer who read "Keys that signed 4
// of 4" as theirs: "yes that is how many signed yesterday - you need to
// make this clearer". And "Day one" beside Sun 1 Nov read as the holder's
// own first day.
test("the certificate's key count and the first day are plainly the network's", () => {
  assert.equal(V.NET_KEYS, "Validators that signed");
  assert.equal(V.NET_KEYS_SUB, "across the network");
  assert.equal(V.DAY_ONE_TAG, "The network's first day");
  const VIEWS = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  assert.doesNotMatch(VIEWS, /r\("Keys that signed",/, "no bare key count on a certificate");
  assert.doesNotMatch(VIEWS, /"span\.tag\.dayone", "Day one"/);
  const NET = readFileSync(new URL("../assets/network.js", import.meta.url), "utf8");
  assert.match(NET, /d === d1 \? "The network's first day, " : ""/);
  const PAGES = readFileSync(new URL("../assets/pages.js", import.meta.url), "utf8");
  assert.match(PAGES, /const mark = one \? "Network began"/);
});

// ---------------------------------------------------------------- BRIDGE_LINE needs the holder
// The AL2 alert: a bridge line in config.toml Tor can't
// use. Only the holder can remove it, so the top bar counts it and the
// pill says Needs you.
test("a bridge line Tor can't use needs the holder: counted, and the pill says so", () => {
  store.clear();
  const al = { id: "bl", code: "BRIDGE_LINE", level: "AL2", message: "Tor skips a bridge line it can't use", acknowledged: false };
  // the node's table says it needs the holder, and serves that word
  assert.equal(needsOf(al, T * DAY), true);
  al.needs_you = true;
  assert.equal(V.needsYou([al]), 1);
  assert.equal(V.needsYou([{ ...al, acknowledged: true }]), 0);
  const st = status({ today: T, cycles: [rec(T, "SIGNED", { computed: true, cert: cert(T, { acc: 3, sw: 70 }) })], alerts: [al] });
  const v = V.today(state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })], alerts: [al] }), actions());
  assert.equal(v.top.status, "need");
  assert.equal(pillOf(v), "Needs you");
});

// ---------------------------------------------------------------- after authorizing, one story
// Testers: "it showed me as a validator before and now has changed" (the
// peak, then "Watcher until"), and "it seems to show both that it's
// working on today and that my first validation is tomorrow" (Today's
// result card).
test("after authorizing for a later day, the peak and Today's card say from when", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "NOT_SIGNED", { computed: true, cert: cert(T, { acc: 3, sw: 70 }) }), rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })] });
  Object.assign(st.keys[0], { standing: "AUTHORIZED_LATER", counts_from_day: T + 1, granted_for: null });
  st.role = "WATCHER";
  const S = state(st, { grants: [grant({ from: T + 1, state: "EFFECTIVE" })] });
  const peak = U.peak(S, actions());
  assert.equal(textOf(all(peak.main, "h1")[0]), "You're a validator from tomorrow.");
  const today = textOf(V.today(S, actions()).main);
  assert.match(today, /The network's result today/);
  assert.match(today, /This computer checks it without signing\. It signs from tomorrow\./);
  assert.doesNotMatch(today, /Today's result|doesn't sign until its key counts/);
});

// ---------------------------------------------------------------- the network's size at the top
// Said in the wave: "number of validators will be in RC 8". A tester
// couldn't find today's count, and tomorrow's sat in a closed fold.
test("Network leads with today's validators, linked to who they are, and tomorrow's count", () => {
  const NET = readFileSync(new URL("../assets/network.js", import.meta.url), "utf8");
  // today's numbers lead to Who takes part, on the same page
  assert.match(NET, /const who = h\("a\.netcount", \{ href: "\/network#who", "data-nav": "" \}, tr`\$\{vs\} from \$\{as\}`\);/);
  assert.match(NET, /h\("section\.section", \{ id: "who" \}/);
  // tomorrow's, at the top: under the lede, or under the health tiles
  // where they show (rc.18)
  assert.match(NET, /lede \? h\("p\.lede", lede\) : null\)\),\n      health,\n(?:      \/\/[^\n]*\n)*      tomorrow \? h\("p\.small\.mt16\.tomorrowline", tomorrow\) : null,/);
});

// ---------------------------------------------------------------- the validators, first on Network
// rc.8: "we show addresses and TDH and validates somewhere very
// obvious"; "the list can be expandable, when there are hundreds it will
// have to be anyway".
test("Network starts with the validators: the first 10 by weight, the rest a tap away, a filter by address", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const acct = (i) => ({ wallet: "0x" + String(i).padStart(4, "0") + "00000000000000000000000000000000" + String(i).padStart(4, "0"), tdh: 1000 - i, weight: 1000 - i, own: false,
    machines: [{ key_id: "0x" + String(i).padStart(64, "0"), code: String(i).padStart(8, "0"), weight: 1000 - i, own: false, today: "SIGNED", signed_unix: null, first_signed_day: D1, first_signed_sure: true, last_signed_day: T, unknown_after_last: 0, signed_7: 7, signed_30: 13, known_7: 7, known_30: 13, unknown_7: 0, unknown_30: 0, report: null, link: null }] });
  const members = { cycle_day: T, w: 100000, signers_from: D1, accounts: Array.from({ length: 240 }, (_, i) => acct(i + 1)) };
  const S = state(st, { network: { cycle_day: T, accounts: 240, keys: 240, w: 100000, parties: 240, cap_inactive: true, recent: [], continents: [], next_keys: 240, next_accounts: 240, members } });
  const A = { ...actions(), rerender() {} };
  const main = () => P.network(S, A).main;
  // first on the page, under its head
  const sections = all(main(), "section");
  assert.equal(sections[0].getAttribute("id"), "who");
  assert.equal(textOf(all(sections[0], "h2")[0]), "The validators");
  // the first 10, heaviest first, the full address on hover
  assert.equal(all(main(), "li.acard").length, 10);
  assert.equal(all(all(main(), "li.acard")[0], "b")[0].getAttribute("title"), acct(1).wallet);
  // above the list (rc.9): how many, and the filter
  assert.equal(textOf(all(main(), "span.vcount")[0]), "240 identities · 240 validators known here");
  assert.equal(all(main(), "input#vfilter").length, 1, "the filter before the rest is shown");
  // the other 230, kept across the node's next answers (it is the page's state)
  const btn = all(all(main(), "div.vmore")[0], "button")[0];
  assert.equal(textOf(btn), "Show the other 230 identities");
  btn.click();
  assert.equal(all(main(), "li.acard").length, 240);
  assert.equal(all(main(), "li.acard").length, 240, "still all after a redraw");
  // the filter by address, over every account
  S.validatorsQ = "0x0007000";
  assert.deepEqual(all(main(), "li.acard").map((r) => all(r, "b")[0].getAttribute("title")), [acct(7).wallet]);
  assert.equal(all(main(), "div.vmore").length, 0, "every match shown");
  S.validatorsQ = "zzz";
  assert.match(textOf(main()), /No address in the list has those characters\./);
  S.validatorsQ = "";
  all(all(main(), "div.vmore")[0], "button")[0].click();
  assert.equal(all(main(), "li.acard").length, 10);
  // a filter with the first 10 shown looks through all 240
  S.validatorsQ = "00000200";
  assert.deepEqual(all(main(), "li.acard").map((r) => all(r, "b")[0].getAttribute("title")), [acct(200).wallet]);
  S.validatorsQ = "";
});

test("Today leads to the validators from its ring", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "SIGNED", { computed: true, cert: cert(T, { acc: 3, sw: 70 }) })] });
  const v = V.today(state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] }), actions());
  // in the row of links under the ring's caption (rc.18: one
  // alignment in the block)
  const link = all(v.main.querySelector("p.ringlinks"), "a.tovalidators")[0];
  assert.equal(link.getAttribute("href"), "/network#who");
  assert.equal(textOf(link), "See the validators");
});

test("The validators show tomorrow's accounts too: wallet, validators, TDH, days signed", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const w = (i) => "0x" + String(i).padStart(4, "0") + "5eed".repeat(8) + String(i).padStart(4, "0");
  const machine = (i) => ({ key_id: "0x" + String(i).padStart(64, "0"), code: String(i).padStart(8, "0"), weight: 100, own: false, today: "SIGNED", signed_unix: null, first_signed_day: D1, first_signed_sure: true, last_signed_day: T, unknown_after_last: 0, signed_7: 7, signed_30: 13, known_7: 7, known_30: 13, unknown_7: 0, unknown_30: 0, report: null, link: null });
  // w(3) on this computer's list since today, no signature yet
  const fresh = { ...machine(3), signed_7: 0, signed_30: 0, known_7: 0, known_30: 0, first_signed_day: null, last_signed_day: null };
  const members = { cycle_day: T, w: 1000, signers_from: D1, accounts: [{ wallet: w(1), tdh: 500, weight: 500, own: false, machines: [machine(1)] }, { wallet: w(3), tdh: 100, weight: 100, own: false, machines: [fresh] }] };
  const next_members = Array.from({ length: 30 }, (_, i) => ({ wallet: w(i + 1), keys: i ? 1 : 2, tdh: 9000 - i * 100 }));
  const S = state(st, { network: { cycle_day: T, accounts: 1, keys: 1, w: 1000, parties: 1, cap_inactive: true, recent: [], continents: [], next_keys: 31, next_accounts: 30, members, next_members } });
  const A = { ...actions(), rerender() {} };
  const main = () => P.network(S, A).main;
  const tomorrow = all(all(main(), "div.vday")[0], "button").find((b) => textOf(b) === "Tomorrow");
  tomorrow.click();
  const rows = () => all(main(), "li.nrow");
  assert.equal(rows().length, 10, "the first 10");
  // in columns named once above them (rc.18), as today's are; each figure
  // keeps its word for a screen reader, copied text and a phone
  assert.equal(textOf(all(main(), "div.ncols")[0]), "Identity Validators TDH Days signed since Sun 1 Nov");
  assert.match(textOf(rows()[0]), /^0x0001…0001 2 validators 9,000 TDH Signed 13 of 13 days since Sun 1 Nov$/);
  assert.deepEqual([...rows()[0].childNodes].map((n) => n.getAttribute("class")), ["nwho", "num nkeys", "num ntdh", "ndays"]);
  assert.equal(textOf(all(rows()[0], "span.nunit")[0]), "validators");
  assert.equal(all(rows()[0], "b")[0].getAttribute("title"), w(1));
  // rc.26: not on this computer's own list: not known here, never a
  // miss; on it with no signature yet: not signed yet
  assert.match(textOf(rows()[1]), /1 validator 8,900 TDH Not known here$/, "not on this computer's list");
  assert.match(textOf(rows()[2]), /1 validator 8,800 TDH Not signed yet$/, "on its list, no signature");
  all(all(main(), "div.vmore")[0], "button")[0].click();
  assert.equal(rows().length, 30);
  S.validatorsQ = w(17).slice(0, 8);
  assert.equal(rows().length, 1);
  // back to today's
  S.validatorsQ = "";
  all(all(main(), "div.vday")[0], "button").find((b) => textOf(b) === "Today").click();
  assert.equal(rows().length, 0);
  assert.equal(all(main(), "li.acard").length, 2);
});

test("before today's roster, The validators still list tomorrow's accounts", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const next_members = Array.from({ length: 12 }, (_, i) => ({ wallet: "0x" + String(i + 1).padStart(4, "0") + "5eed".repeat(8) + String(i + 1).padStart(4, "0"), keys: 1, tdh: 5000 - i }));
  const S = state(st, { network: { cycle_day: T, accounts: 0, keys: 0, w: 0, parties: 0, cap_inactive: true, recent: [], continents: [], next_keys: 12, next_accounts: 12, next_members } });
  const v = P.network(S, { ...actions(), rerender() {} });
  const rows = all(v.main, "li.nrow");
  assert.equal(rows.length, 10);
  // no own list: nothing of any account is known here (rc.26)
  assert.match(textOf(rows[0]), /^0x0001…0001 1 validator 5,000 TDH Not known here$/);
  assert.equal(textOf(all(v.main, "div.ncols")[0]), "Identity Validators TDH Days signed");
  assert.equal(textOf(all(all(v.main, "div.vmore")[0], "button")[0]), "Show the other 2 identities");
  assert.equal(textOf(all(v.main, "span.vcount")[0]), "12 identities · 12 validators known here");
});
