// What a validator publishes, and the other decisions of
// 2026-11-02 (D159): the anti-scam line in one form everywhere (P1);
// "Show my continent" (now "Show my location"), on by default, beside "Show my country" (P2); a
// data center's country published by default and its label "Germany ·
// data center · AWS" (P3); the Ethereum server each report names (P4); the
// bridges this release uses (P5); the release check in a data center
// (P6); Strong and Majority as shares of the counted TDH (P7); and B77,
// a Signer once its authorization counts.
//
//   node --test crates/node-ui/tools/published.test.mjs

process.env.TZ = "Europe/Athens";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { readFileSync, readdirSync } = await import("node:fs");
const { join, dirname } = await import("node:path");
const { fileURLToPath } = await import("node:url");
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, rec, status, state, actions } = await import("./fixtures.mjs");

const { win, store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const E = await import("../assets/explain.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const REPO = join(HERE, "..", "..", "..");
const T = V.MAINNET_FIRST_DAY + 12;
const words = (v) => textOf(v.main).replace(/ /g, " ");
const count = (s) => (s.match(/[\p{L}\p{N}][\p{L}\p{N}'’.,%/:-]*/gu) || []).length;
const GR = { continent: "EUROPE", infrastructure: "home", country: "GR", country_source: "CONFIGURED", country_published: false, state: null, metro: null };
const DE_AWS = { continent: "EUROPE", infrastructure: "rack", country: "DE", country_source: "DETECTED", country_published: true, state: null, metro: null, hosting: "AWS", ip_data: true };
const setup = (settings = {}) => ({ detected_mode: "home", reason: "", os: "windows", device: "Desktop PC", headless: false, cores: 6, ram_gb: 16, disk_free_gb: 380, tier: "GOOD",
  own_node_found: false, configurable: ["publish_continent", "publish_country", "country", "bridges"],
  settings: { publish_country: false, publish_continent: true, country: "GR", servers: [], server_list: [], history_mode: "agreed", ...settings }, settings_saved: null });
const node = (location, settings, o = {}) => state(status({ today: T, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")], location, ...o }), { setup: setup(settings) });
const rowOf = (v, title) => all(v.main, ".setrow").find((r) => textOf(all(r, "b")[0]) === title);
const settings = (S, A = actions()) => { win.innerWidth = 1440; return P.settings(S, A, ""); };
const help = (S, id) => { win.innerWidth = 1440; return words(E.topic(S, actions(), id)); };

test("P1: the anti-scam line has one form in the page, the CLI, the installers and the docs", () => {
  const line = "6529 never starts a DM with you or asks for a seed phrase";
  const publicPages = readdirSync(join(REPO, "docs"), { recursive: true })
    .filter((name) => name.endsWith(".md"))
    .map((name) => join(REPO, "docs", name));
  const packageFiles = readdirSync(join(REPO, "packaging"), { recursive: true })
    .filter((name) => name.endsWith(".md") || name.endsWith(".py") || name.endsWith(".wxs") || name.endsWith("postinst"))
    .map((name) => join(REPO, "packaging", name));
  const files = [
    ...readdirSync(ASSETS).filter((f) => f.endsWith(".js")).map((f) => join(ASSETS, f)),
    ...publicPages, ...packageFiles,
    ...["README.md", "SECURITY.md", "crates/validator/src/cli.rs", "crates/validator/src/service.rs",
      "crates/node-api/src/config.rs"].map((f) => join(REPO, f)),
  ];
  for (const f of files) {
    const t = readFileSync(f, "utf8");
    assert.doesNotMatch(t, /will never DM|never DMs you|never emails or DMs/, f);
  }
  for (const f of ["README.md", "SECURITY.md", "docs/operating.md", "crates/node-api/src/config.rs"]) {
    assert.ok(readFileSync(join(REPO, f), "utf8").replace(/\s+/g, " ").includes(line), f);
  }
  assert.equal(E.SAFE_DM, `${line}.`);
});

// 14 Nov: "Show my location", first of the group, says exactly what
// goes in when on, and that nothing does when off; Your country and Show
// my country under it; what the reports show now after them.
test("P2: Settings has Show my location first, on by default, with what it publishes", () => {
  store.clear();
  const A = actions();
  const v = settings(node(GR), A);
  const row = rowOf(v, "Show my location");
  assert.ok(row, "the switch");
  const titles = all(all(v.main, "#location")[0], ".setrow").map((r) => textOf(all(r, "b")[0]));
  assert.deepEqual(titles, ["Show my location", "Your country", "Show my country", "Daily reports show now", "Also in daily reports"]);
  assert.match(textOf(row), /^Show my location ?Daily reports say your continent and the kind of place, such as home or data center\.$/);
  assert.equal(all(row, "details.how").length, 0, "said in the row, no How?");
  assert.equal(all(row, '[role="switch"]')[0].getAttribute("aria-checked"), "true", "on by default");
  all(row, '[role="switch"]')[0].click();
  assert.deepEqual(A.calls.filter((c) => c[0] === "control").map((c) => c[1]), [{ command: "configure", publish_continent: false }]);
  // The label the reports carry: Europe and home.
  assert.equal(textOf(rowOf(v, "Daily reports show now")), "Daily reports show now Europe · home");
  // Off with Show my country on: both go off, so nothing goes in.
  const B = actions();
  const shown = settings(node({ ...GR, country_published: true }, { publish_country: true }), B);
  all(rowOf(shown, "Show my location"), '[role="switch"]')[0].click();
  assert.deepEqual(B.calls.filter((c) => c[0] === "control").map((c) => c[1]), [{ command: "configure", publish_continent: false, publish_country: false }]);
});

test("P2: with Show my continent off, the label says what the reports still carry", () => {
  store.clear();
  const off = node({ ...GR, continent_published: false }, { publish_continent: false });
  const v = settings(off);
  assert.match(textOf(rowOf(v, "Show my location")), /^Show my location Daily reports say nothing about where this computer is\.$/);
  assert.equal(textOf(rowOf(v, "Daily reports show now")), "Daily reports show now No location");
  assert.equal(all(rowOf(v, "Show my location"), '[role="switch"]')[0].getAttribute("aria-checked"), "false");
  assert.equal(rowOf(v, "Show my country"), undefined, "nothing to add to while it's off");
  assert.equal(U.publicLabel(off.status).text, "Nothing about where it is");
  // A country shown on purpose is all that remains.
  assert.equal(U.publicLabel({ ...off.status, location: { ...off.status.location, country_published: true } }).text, "Greece");
  // Welcome says the same.
  const w = textOf(all(U.welcome(off, actions()).main, ".checkmeans")[0]);
  assert.match(w, /In daily reports\. Show my location is off in Settings, so daily reports leave out your continent and “home”\. They never show your address\./);
  // Switched off on a node that takes it at its next start: said once.
  const waiting = node(GR);
  waiting.setup.settings_saved = { ...waiting.setup.settings, publish_continent: false };
  assert.equal(textOf(rowOf(settings(waiting), "Daily reports show now")), "Daily reports show now No location from the next start. Europe · home");
  // An older node sends no such field: the continent is published.
  assert.equal(U.publicLabel(node(GR).status).text, "Europe · home");
});

test("P3: a data center's label is its country, the kind and the provider, and its reports name the country by default", () => {
  store.clear();
  const dc = node(DE_AWS, { publish_country: true, country: null }, { mode: "rack" });
  assert.equal(U.publicLabel(dc.status).text, "Germany · data center · AWS");
  const v = settings(dc);
  // What the reports show: the country and the kind; the provider is in no
  // report, so not here, and the line says whose address it is.
  assert.match(textOf(rowOf(v, "Daily reports show now")), /^Daily reports show now AWS, a hosting company, owns this server's address, so it counts as a data center\. Germany · data center$/);
  // rc.18: the country is Show my country's to say, beside it
  assert.match(textOf(rowOf(v, "Show my location")), /^Show my location Daily reports say your continent and the kind of place, such as home or data center\.$/);
  const show = textOf(rowOf(v, "Show my country"));
  assert.match(show, /On by default here, since a data center's address is public\./);
  assert.equal(all(rowOf(v, "Show my country"), '[role="switch"]')[0].getAttribute("aria-checked"), "true");
  assert.equal(textOf(rowOf(v, "Your country")), "Your country Germany Change");
  // Welcome: the label on the row's line, and what the reports carry of it.
  assert.match(textOf(all(U.welcome(dc, actions()).main, ".detect")[0]), /In daily reports ?Germany · data center · AWS$/);
  const w = textOf(all(U.welcome(dc, actions()).main, ".checkmeans")[0]);
  assert.match(w, /In daily reports\. This server's internet address belongs to AWS, a hosting company, so it counts as a data center\. Daily reports name the country and “data center”, and the address shows the company\./);
  // "other hosting" has no plain name: no provider in the label.
  assert.equal(U.publicLabel({ ...dc.status, location: { ...DE_AWS, hosting: "other hosting" } }).text, "Germany · data center");
  // Switched off there: the continent and the kind, no country.
  assert.equal(U.publicLabel({ ...dc.status, location: { ...DE_AWS, country_published: false } }).text, "Europe · data center");
});

test("P3: at home the country stays private by default, and the label is the continent and the kind", () => {
  store.clear();
  const home = node(GR);
  assert.equal(U.publicLabel(home.status).text, "Europe · home");
  const v = settings(home);
  assert.equal(textOf(rowOf(v, "Show my country")), "Show my country When on, daily reports name Greece too.");
  assert.equal(all(rowOf(v, "Show my country"), '[role="switch"]')[0].getAttribute("aria-checked"), "false");
  assert.equal(textOf(rowOf(v, "Your country")), "Your country Greece Change");
});

test("P2-P4, P6: Help › privacy says what each report carries and who sees the release check", () => {
  const S = node(GR);
  const t = help(S, "privacy").replace(/\s+/g, " ");
  // P4
  assert.ok(t.includes("Each report names the Ethereum server your validator used most, such as publicnode.com, or your own node's software and version."), "P4");
  // P2
  assert.match(t, /It also names the kind of place, home or data center, and your continent\. Turn off Show my location, in Settings › Privacy ?, to leave both out\./);
  // P3, lines (c)
  assert.ok(t.includes("Your country stays on this computer unless you turn on Show my country."));
  assert.ok(t.includes("In a data center your address is public, so your reports name the country. Turn off Show my country to leave it out."));
  assert.doesNotMatch(t, /only as totals|No country totals are published/);
  // P6
  assert.ok(t.includes("At home the check goes through Tor. A data-center validator checks directly, so 6529.io sees its address each hour, which is public anyway."), "P6");
  // P5: lyrebird ships with every release, so the holder's lines work as they are
  assert.match(t, /The validator tries Tor's built-in bridges by itself, then asks the Tor Project for more, unless that's turned off\. If someone gave you bridge lines, add them in Settings › Privacy ?\./);
});

test("P5: no line says bridges usually get through, and Settings says which bridges work", () => {
  for (const f of readdirSync(ASSETS).filter((x) => x.endsWith(".js"))) {
    assert.doesNotMatch(readFileSync(join(ASSETS, f), "utf8"), /Bridges usually get through|can use only plain bridges/, f);
  }
  const t = textOf(rowOf(settings(node(GR)), "Bridges"));
  assert.match(t, /The validator tries Tor's built-in bridges by itself\. Bridges you add here replace them\./);
});

test("P7: Strong and Majority are shares of the counted TDH, with the rule behind How? in its 35 words", () => {
  const strong = V.levelHow(false), agreed = V.agreedHow(false);
  // 1 Dec: no "counted TDH" on Today and the certificate; what
  // counts, in plain words (Help keeps its glossary term)
  assert.equal(strong, "Strong means identities holding more than 2/3 of the TDH signed one result, Majority more than 1/2. An identity's TDH from the day before counts if it signed that day or the week before.");
  assert.equal(agreed, "Agreed means identities holding more than 2/3 of the TDH signed one result. An identity's TDH from the day before counts if it signed that day or the week before.");
  for (const how of [strong, agreed]) assert.ok(count(how) <= 35, `${count(how)}: ${how}`);
  assert.equal(V.baseWords(false), "the counted TDH");
  assert.equal(V.baseWords(true), "the TDH that took part");
  // Help's rule, and the glossary
  const S = node(GR);
  assert.match(help(S, "day"), /The counted TDH is the TDH, from the day before, of every identity that signed on the day or in the 7 days before\./);
  assert.match(help(S, "glossary"), /Counted TDH ?The TDH, from the day before, of every identity that signed on the day or in the 7 days before\./);
  for (const f of readdirSync(ASSETS).filter((x) => x.endsWith(".js"))) {
    assert.doesNotMatch(readFileSync(join(ASSETS, f), "utf8").replace(/\/\/.*$/gm, ""), /TDH that voted the day before/, f);
  }
});

test("B77: a Signer once its authorization counts", () => {
  const S = node(GR);
  const start = help(S, "start");
  assert.match(start, /The authorization usually counts from the next day\. Until then this (?:Mac|PC|computer) is a Watcher: it follows the network and checks each day's TDH result without signing\. From then on it's a Signer\./);
  assert.match(help(S, "glossary"), /Signer ?A computer whose key's authorization counts\./);
  assert.doesNotMatch(start + help(S, "glossary") + words(E.help(S, actions())), /whose key a wallet has authorized\.|A computer with an authorized key is a Signer/);
});
