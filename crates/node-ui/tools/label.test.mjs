// The public label, the country picker and the servers in use
// (rc.3, in Athens): Welcome and Settings said "Public label: Asia · home
// ✓ Set", a guess from the computer's time zone, while the reports carried
// no continent; "Show my country" switched on with no country to show; and
// "Automatic: 4 public servers" stood over an empty box. The time zone here
// is an Asian one, as on the computer that reported it.
//
//   node --test crates/node-ui/tools/label.test.mjs

process.env.TZ = "Asia/Nicosia";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf, all } = await import("./dom.mjs");
const { rec, status, state, actions } = await import("./fixtures.mjs");

const { store } = installDom();
const L = await import("../assets/lib.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const C = await import("../assets/countries.js");

const T = 20760;
// Welcome's checks: each row's title and state, then the card's one fold of
// what each row means (14 Nov: one How? a card).
const checks = (m) => [all(m, ".detect")[0], all(m, ".checkmeans")[0]].filter(Boolean).map(textOf).join(" · ");
const words = (v) => textOf(v.main);
const NONE = { continent: null, infrastructure: "home", country: null, country_source: null, country_published: false, state: null, metro: null };
const GR = { continent: "EUROPE", infrastructure: "home", country: "GR", country_source: "CONFIGURED", country_published: false, state: null, metro: null };
const setup = (settings, saved = null) => ({ detected_mode: "home", reason: "Chosen when this validator was set up: a home connection.", os: "windows", device: "Desktop PC", headless: false, cores: 6, ram_gb: 16, disk_free_gb: 380, tier: "GOOD",
  continent_guess: "ASIA", own_node_found: false, configurable: ["publish_country", "country", "servers"],
  settings: { publish_country: false, country: null, servers: [], server_list: [], history_mode: "agreed", ...settings }, settings_saved: saved });
const node = (location, settings = {}, saved = null) => state(status({ today: T, cycles: [rec(T, "OPEN")], location }), { setup: setup(settings, saved) });
const rowOf = (v, title) => all(v.main, ".setrow").find((r) => textOf(all(r, "b")[0]) === title);
const buttonOf = (n, label) => all(n, "button").find((b) => textOf(b) === label || b.getAttribute("aria-label") === label);

test("the zone is an Asian one (Asia/Nicosia)", () => {
  assert.equal(L.timeZone, "Asia/Nicosia");
});

test("an Asian time zone with no country shows no continent as published, on Welcome and in Settings", () => {
  store.clear();
  const S = node(NONE);
  const w = checks(U.welcome(S, actions()).main);
  // round 6: each status on its title's line, so it reads right after "Public label"
  // lean (docs/ui-words.md): the state, one sentence with the way to fix it, the rest behind How?
  // language round 6: "Public" read as the holder's place made public, and
  // "No continent" as an error; the row says where the label goes, and the
  // state is what the reports carry, "home"
  assert.match(w, /In daily reports home Its country wasn't found\. ?Pick your country ?\..* · .*In daily reports\. Daily reports show only “home” until this computer knows your country, then your continent too\. Your country stays on this computer unless you turn on showing it\./);
  assert.doesNotMatch(w, /Asia|Europe/, "no guess from the time zone, nor from continent_guess");
  assert.doesNotMatch(w, /In daily reports[^.]*Set|No continent|Public label/);
  const v = P.settings(S, actions(), "");
  // 14 Nov: one group, in order; what the reports show now in one
  // quiet line; what else they carry in its own row; that they are public
  // at the foot, with its link. No How? in the group.
  const titles = all(all(v.main, "#location")[0], ".setrow").map((r) => textOf(all(r, "b")[0]));
  assert.deepEqual(titles, ["Show my location", "Your country", "Daily reports show now", "Also in daily reports"]);
  assert.equal(all(all(v.main, "#location")[0], "details.how").length, 0, "no How? in the group");
  assert.equal(textOf(rowOf(v, "Daily reports show now")), "Daily reports show now Home · no continent");
  assert.doesNotMatch(words(v), /Asia ·|time zone/, "the time zone is never the label");
  // Not set, and no reason while it still looks.
  assert.equal(textOf(rowOf(v, "Your country")), "Your country Not set Pick your country");
  // 2026-11-02 (P4): what else a report carries, and that it is public
  assert.match(textOf(rowOf(v, "Also in daily reports")), /^Also in daily reports The Ethereum server used most, or your own node's software and version\.$/);
  assert.match(textOf(all(v.main, "#location")[0]), /Daily reports are public\. What leaves your computer$/);
  assert.doesNotMatch(words(v), /no continent until you pick|next start|next time the validator service starts/);
});

test("GR configured shows Europe, and Show my country names Greece", () => {
  store.clear();
  const S = node(GR, { country: "GR" });
  const w = checks(U.welcome(S, actions()).main);
  // why the label is public, and the country only by choice (language
  // round 5: two readers didn't expect to publish where they are), behind
  // the row's How? (lean, docs/ui-words.md)
  // language round 6: what the reports show, and what they never show
  assert.match(w, /In daily reports Europe · home · .*In daily reports\. Daily reports show only your continent and “home”, never your country or address, so anyone can see how spread out validators are\./);
  const v = P.settings(S, actions(), "");
  // 14 Nov: what is shared, exactly; the country with no line once set
  assert.match(textOf(rowOf(v, "Show my location")), /^Show my location Daily reports say your continent and the kind of place, such as home or data center\.$/);
  assert.equal(textOf(rowOf(v, "Your country")), "Your country Greece Change");
  assert.equal(textOf(rowOf(v, "Show my country")), "Show my country When on, daily reports name Greece too.");
  assert.equal(textOf(rowOf(v, "Daily reports show now")), "Daily reports show now Europe · home");
  // Shown: the label says the country too.
  const shown = node({ ...GR, country_published: true }, { country: "GR", publish_country: true });
  assert.match(checks(U.welcome(shown, actions()).main), /In daily reports Europe · home · Greece · .*In daily reports\. Daily reports show your continent, “home” and your country, because you turned that on in Settings\. They never show your address\./);
  const sv = P.settings(shown, actions(), "");
  // 14 Nov; rc.18: the country is Show my country's to say
  assert.match(textOf(rowOf(sv, "Show my location")), /^Show my location Daily reports say your continent and the kind of place, such as home or data center.$/);
  assert.equal(textOf(rowOf(sv, "Daily reports show now")), "Daily reports show now Europe · home · Greece");
  // A detected country reads as one picked: its value, no line.
  const found = node({ ...GR, country_source: "DETECTED" });
  assert.equal(textOf(rowOf(P.settings(found, actions(), ""), "Your country")), "Your country Greece Change");
});

test("the picker names no country and guesses nothing from the time zone, finds Greece and writes the country", async () => {
  store.clear();
  const S = node(NONE);
  const A = actions();
  A.rerender = () => {};
  let v = P.settings(S, A, "");
  buttonOf(rowOf(v, "Your country"), "Pick your country").click();
  assert.equal(S.countryEdit, true);
  v = P.settings(S, A, "");
  const picker = all(v.main, "#countrypicker")[0];
  // rc.5: "don't make Greece the guess"; the zone said Asia for Athens (B2)
  assert.doesNotMatch(textOf(picker), /time zone|suggests|Asia|Europe|Greece/);
  const input = all(picker, "#countryq")[0];
  assert.equal(input.getAttribute("placeholder"), "Type a country or Space");
  input.value = "atlantis";
  input.listeners.input.forEach((f) => f());
  assert.equal(textOf(all(picker, "#countrylist")[0]), "No country by that name. Try its two-letter code.");
  input.value = "gre";
  input.listeners.input.forEach((f) => f());
  const found = all(picker, "#countrylist")[0];
  assert.equal(textOf(all(found, "li")[0]), "Greece Europe · GR Choose");
  // The node takes it at once (api.rs apply_location): its refreshed
  // status and settings carry Greece by the time the answer comes.
  A.control = async (c) => { A.calls.push(["control", c]); S.status.location = GR; S.setup.settings.country = "GR"; return { reply: "configured", warnings: [], restart: false }; };
  buttonOf(found, "Choose Greece").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.filter((c) => c[0] === "control").map((c) => c[1]), [{ command: "configure", country: "GR" }]);
  assert.equal(S.countryEdit, false, "closed after the pick");
  // 14 Nov: what the reports show now, and never "next start"
  assert.deepEqual(S.flashMsg, [false, "Saved. Daily reports now show Europe · home."]);
  assert.deepEqual(S.cfgPending, {}, "nothing waits");
  v = P.settings(S, A, "");
  assert.equal(textOf(rowOf(v, "Your country")), "Your country Greece Change");
  assert.equal(textOf(rowOf(v, "Daily reports show now")), "Daily reports show now Europe · home");
  assert.doesNotMatch(words(v), /no continent|next start|after the validator restarts/i);
  // A node that takes it only at its next start (the file alone): said
  // once, plainly, beside what the reports show now.
  const W = node(NONE);
  const B = actions();
  B.rerender = () => {};
  B.control = async (c) => { B.calls.push(["control", c]); return { reply: "configured", warnings: ["Saved to config.toml. Restart the validator for it to take effect."], restart: true }; };
  W.countryEdit = true;
  let wv = P.settings(W, B, "");
  const wi = all(wv.main, "#countryq")[0];
  wi.value = "gre";
  wi.listeners.input.forEach((f) => f());
  buttonOf(all(wv.main, "#countrylist")[0], "Choose Greece").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(W.flashMsg, [false, "Saved. Daily reports show Europe · home from the next start."]);
  wv = P.settings(W, B, "");
  assert.equal(textOf(rowOf(wv, "Your country")), "Your country Greece Change");
  assert.equal(textOf(rowOf(wv, "Daily reports show now")), "Daily reports show now Europe · home from the next start. Home · no continent");
  assert.doesNotMatch(words(wv), /no continent until|after the validator restarts|next time the validator service starts/);
  assert.equal((words(wv).match(/from the next start/g) || []).length, 1, "said once");
  // Nothing found: the two-letter code.
  assert.deepEqual(C.findCountries("Atlantis"), []);
  assert.deepEqual(C.findCountries("uk").map((c) => c.code).slice(0, 1), ["GB"]);
  assert.equal(C.findCountries("cote")[0].code, "CI");
});

// rc.5: the switch read On beside "No country to show", an icon
// and words off the switch's line. 14 Nov: with no country there
// is nothing to show, so no Show my country row; the pick comes first.
test("Show my country with no country isn't there; the pick comes first", async () => {
  store.clear();
  const S = node(NONE);
  const A = actions();
  A.rerender = () => {};
  const v = P.settings(S, A, "");
  assert.equal(rowOf(v, "Show my country"), undefined);
  assert.ok(buttonOf(rowOf(v, "Your country"), "Pick your country"));
  // A status that does sit beside a row's control ("Connected", "On from
  // the next start") keeps its mark's gap and centre line: `.setrow span`
  // made it a block.
  const css = (await import("node:fs")).readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
  assert.match(css, /\.setrow \.val \.mark \{ display: inline-flex; align-items: center; gap: 7px; \}/);
  assert.equal(A.calls.length, 0, "nothing written");
});

test("rc.3's state: Show my country saved on, no country anywhere, shows off, and a pick keeps it off", async () => {
  store.clear();
  const S = node(NONE, { publish_country: false }, { publish_country: true, country: null, servers: [], server_list: [] });
  const A = actions();
  A.rerender = () => {};
  let v = P.settings(S, A, "");
  assert.equal(rowOf(v, "Show my country"), undefined, "no country, nothing to show");
  assert.doesNotMatch(words(v), /On after a restart|No country to show|On from the next start/);
  assert.match(textOf(rowOf(v, "Show my location")), /^Show my location Daily reports say the kind of place, and your continent once your country is set\.$/, "no country yet, so no continent yet (code review, rc.18)");
  // What the switch showed is what the pick keeps: off.
  buttonOf(rowOf(v, "Your country"), "Pick your country").click();
  v = P.settings(S, A, "");
  const picker = all(v.main, "#countrypicker")[0];
  const input = all(picker, "#countryq")[0];
  input.value = "Greece";
  input.listeners.input.forEach((f) => f());
  buttonOf(picker, "Choose Greece").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.map((c) => c[1]), [{ command: "configure", country: "GR", publish_country: false }]);
});

// rc.5, at home in Athens with Tor on: "It has no continent until
// you pick your country", and no reason; "no IP address db yet?". The list
// ships; with Tor on only this computer's network and the router are asked
// for the address, and a router with UPnP and NAT-PMP off gives none
// (LocationView.not_found, labels.rs NotFound).
test("no country found says why in two lines, and offers the pick or one switch to let it find the country", async () => {
  store.clear();
  const S = node({ ...NONE, not_found: "NO_ADDRESS" }, { outside_lookup: false });
  S.setup.configurable.push("outside_lookup");
  const A = actions();
  A.rerender = () => {};
  const v = P.settings(S, A, "");
  // 14 Nov: why, in one line, only while it isn't set
  assert.match(textOf(rowOf(v, "Your country")), /^Your country This computer couldn't work it out by itself. With Tor on, it asks no outside service. Not set Pick your country$/);
  const row = rowOf(v, "Let it find my country");
  assert.match(textOf(row), /^Let it find my country When on, outside services see this computer's internet address if it can't find it by itself\.$/);
  // Right after the country it would find.
  const titles = all(v.main, ".setrow").map((r) => textOf(all(r, "b")[0]));
  assert.equal(titles.indexOf("Let it find my country"), titles.indexOf("Your country") + 1);
  all(row, "button.sw")[0].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.map((c) => c[1]), [{ command: "configure", outside_lookup: true }]);
  // Each cause in its own words; none while it still looks.
  const O = { this: "this PC", This: "This PC" };
  const st = { tor: { enabled: true } };
  assert.equal(P.notFoundWords({ notFound: "NO_ADDRESS" }, st, O), "This PC couldn't work it out by itself. With Tor on, it asks no outside service.");
  assert.equal(P.notFoundWords({ notFound: "NO_ADDRESS" }, { tor: { enabled: false } }, O), "This PC couldn't work it out by itself, and asking outside services is off.");
  assert.equal(P.notFoundWords({ notFound: "NO_ADDRESS_OUTSIDE" }, st, O), "This PC couldn't find its internet address, even through outside services.");
  assert.equal(P.notFoundWords({ notFound: "NOT_IN_DATA" }, st, O), "The country list has no country for this PC's internet address.");
  assert.equal(P.notFoundWords({ notFound: "NO_IP_DATA" }, st, O), "This version of the validator has no country list.");
  assert.equal(P.notFoundWords({ notFound: null }, st, O), null);
  // Still looking: not set, no reason, and no switch at home with Tor on.
  const looking = node(NONE, { outside_lookup: false });
  looking.setup.configurable.push("outside_lookup");
  const lv = P.settings(looking, actions(), "");
  assert.equal(textOf(rowOf(lv, "Your country")), "Your country Not set Pick your country");
  assert.equal(rowOf(lv, "Let it find my country"), undefined);
});

test("Ethereum lists the servers in use with their live state, and opens the editor with them", () => {
  store.clear();
  const list = [
    { name: "publicnode", role: "execution", url: "https://ethereum-rpc.publicnode.com", chosen: false },
    { name: "drpc", role: "execution", url: "https://eth.drpc.org", chosen: false },
    { name: "flashbots", role: "execution", url: "https://rpc.flashbots.net", chosen: false },
    { name: "lodestar", role: "beacon", url: "https://lodestar-mainnet.chainsafe.io", chosen: false },
    { name: "blast", role: "archive", url: "https://eth-mainnet.public.blastapi.io", chosen: false },
    { name: "tenderly", role: "logs", url: "https://gateway.tenderly.co/public/mainnet", chosen: false },
  ];
  const S = node(GR, { country: "GR", server_list: list, own_node: "http://192.0.2.7:8545", own_node_beacon: "http://192.0.2.7:5052" });
  const sv = (name, role, state, last_error = null) => ({ name, role, healthy: state === "OK", via_tor: true, last_error, state });
  S.status.data.servers = [sv("own-execution", "own-execution", "OK"), sv("publicnode", "execution", "OK"), sv("drpc", "execution", "SLOW", "drpc: transport: timed out"),
    sv("flashbots", "execution", "FAILING", "flashbots: rpc method is not whitelisted"), sv("lodestar", "beacon", "TOR_REFUSED", "lodestar: transport: HTTP 403: ")];
  const A = actions();
  A.rerender = () => {};
  let v = P.settings(S, A, "");
  // 14 Nov: the count and the state on the Servers row, which opens
  // the list; answering is OK, the rest by what the node says of each.
  const toggle = all(rowOf(v, "Servers"), "button.srvtoggle")[0];
  assert.equal(textOf(toggle), "5 public servers · 1 answering, 1 slow, 2 failing, 1 not asked yet");
  assert.equal(toggle.getAttribute("aria-expanded"), "false");
  assert.equal(all(v.main, ".srvlist").length, 0, "closed");
  toggle.click();
  v = P.settings(S, A, "");
  assert.equal(all(rowOf(v, "Servers"), "button.srvtoggle")[0].getAttribute("aria-expanded"), "true");
  const ul = all(v.main, ".srvlist")[0];
  const lines = all(ul, "li").map(textOf);
  assert.deepEqual(lines, [
    "Your node Your node, for Ethereum data · 192.0.2.7:8545 Answering",
    "Your node's beacon API Your node, to confirm blocks · 192.0.2.7:5052 Not asked yet",
    "PublicNode Ethereum data · ethereum-rpc.publicnode.com Answering",
    "dRPC Ethereum data · eth.drpc.org Slow",
    "Flashbots Ethereum data · rpc.flashbots.net Failing",
    "Lodestar Confirms blocks · lodestar-mainnet.chainsafe.io Refuses Tor",
    "Blast Older Ethereum data · eth-mainnet.public.blastapi.io Not asked yet",
  ], "the server used only without the history check is left out (language round 2)");
  assert.equal(all(ul, ".mark")[4].getAttribute("title"), "flashbots: rpc method is not whitelisted", "the reason on hover");
  // 14 Nov: the status line, one line on how they are used, the
  // button on the title's line; no How?
  assert.equal(textOf(rowOf(v, "Servers")), "Servers 5 public servers · 1 answering, 1 slow, 2 failing, 1 not asked yet Your own node answers first, then these, and every answer is checked. Use my own servers");
  assert.equal(all(all(v.main, "#ethereum")[0], "details.how").length, 0, "no How? in the card");
  assert.match(words(v), /These are public Ethereum servers anyone can use\. This computer only reads from them, through Tor, and sends no transactions\./);
  assert.doesNotMatch(words(v), /the services' own names/);
  buttonOf(rowOf(v, "Servers"), "Use my own servers").click();
  v = P.settings(S, A, "");
  const ta = all(v.main, "textarea")[0];
  assert.equal(ta.value, "publicnode=https://ethereum-rpc.publicnode.com\ndrpc=https://eth.drpc.org\nflashbots=https://rpc.flashbots.net");
});

// ------------------------------------------------------------ rc.5: the IP data in the release
const FOUND = { ...GR, country_source: "DETECTED", ip_data: true, hosting: null };

test("rc.5, a laptop in Athens: Greece found with the IP data, home, and DB-IP credited", () => {
  store.clear();
  const S = node(FOUND);
  const w = U.welcome(S, actions());
  assert.match(checks(w.main), /In daily reports Europe · home · .*In daily reports\. Daily reports show only your continent and “home”, never your country or address, so anyone can see how spread out validators are\./);
  // Welcome credits DB-IP with its link, after what the holder wants to
  // know: the list is on this machine, and nothing goes to DB-IP (language
  // round 6: "asks no one" read as robot talk, and the old words as the
  // computer telling a company where its holder lives); no licence small
  // print (language round 4)
  assert.match(textOf(w.main), /Its country comes from ?DB-IP\.com ?'s list, kept on this computer\. Nothing is sent to DB-IP\./);
  assert.doesNotMatch(textOf(w.main), /asks no one/);
  assert.doesNotMatch(textOf(w.main), /Creative Commons|CC BY/);
  const link = all(w.main, "a").find((a) => textOf(a) === "DB-IP.com");
  assert.deepEqual([link.getAttribute("href"), link.getAttribute("rel"), link.getAttribute("target")], ["https://db-ip.com", "noopener noreferrer", "_blank"]);
  const v = P.settings(S, actions(), "");
  assert.equal(textOf(rowOf(v, "Your country")), "Your country Greece Change");
  // the credit once, in About, with the licence by name; none in Privacy
  // (language round 5: legal small print). Settings is one
  // page, so the credit is on the page that shows the country.
  assert.match(words(v), /Country list by ?DB-IP\.com ?, under CC BY 4\.0\./);
  assert.equal((words(v).match(/DB-IP/g) || []).length, 1, "credited once");
  assert.match(textOf(U.ipCredit("p", { about: true })), /^Country list by ?DB-IP\.com ?, under CC BY 4\.0\.$/);
  // Configured by hand: no credit, the data did not give it.
  assert.doesNotMatch(words(P.settings(node(GR, { country: "GR" }), actions(), "")), /DB-IP/);
});

test("rc.5: a data center's address makes the label 'data center', and says whose", () => {
  store.clear();
  const S = node({ ...FOUND, country: "DE", infrastructure: "rack", hosting: "Hetzner" });
  assert.match(checks(U.welcome(S, actions()).main),
    // language round 3: what Hetzner is
    // language round 4: the report never names the company
    // D159: with Show my country switched off there, no country either
    /In daily reports\. This computer's internet address belongs to Hetzner, a hosting company, so it counts as a data center\. Daily reports say only “data center”, never the country or the company\./);
  // language round 3: Hetzner named as a hosting company; 14 Nov:
  // in the line under what the reports show, which never name it
  const v = P.settings(S, actions(), "");
  assert.match(textOf(rowOf(v, "Daily reports show now")), /^Daily reports show now Hetzner, a hosting company, owns this computer's address, so it counts as a data center\. Europe · data center$/);
  assert.match(textOf(rowOf(v, "Show my country")), /^Show my country When on, daily reports name Germany too, as a data center's do by default\.$/);
});

test("rc.5: outside services are a plain switch, shown only with Tor off or already on", async () => {
  store.clear();
  // language round 5: at home with Tor on, picking the country does the
  // same job privately, so the switch isn't there
  const home = node(FOUND, { outside_lookup: false });
  home.setup.configurable.push("outside_lookup");
  assert.equal(rowOf(P.settings(home, actions(), ""), "Let it find my country"), undefined);
  const S = node(FOUND, { outside_lookup: false });
  S.status.tor.enabled = false;
  S.setup.configurable.push("outside_lookup");
  const A = actions();
  A.rerender = () => {};
  const row = rowOf(P.settings(S, A, ""), "Let it find my country");
  // lean (docs/ui-words.md): the advice in the open (language round 4), what it gives away behind How?
  assert.match(textOf(row), /^Let it find my country When on, outside services see this computer's internet address if it can't find it by itself\.$/);
  all(row, "button")[0].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls.map((c) => c[1]), [{ command: "configure", outside_lookup: true }]);
});

test("Space is chosen explicitly and sharing starts off", async () => {
  store.clear();
  const N = await import("../assets/network.js");
  const report = { country: "XS", continent: null };
  assert.equal(N.whereOf({ report, place: "Frankfurt" }), "Space");
  assert.equal(P.accountKeyPlace({ place: report, link_place: "Frankfurt" }), "Space");
  assert.equal(C.countryOf("XS").name, "Space");
  assert.equal(C.findCountries("space")[0].code, "SPACE");
  assert.equal(C.countryOf("ZZ"), null);
  const S = node(GR, { country: "GR", publish_country: true });
  S.countryEdit = true;
  const A = actions();
  A.rerender = () => {};
  A.control = async (cmd) => { A.calls.push(cmd); return { restart: true }; };
  const v = P.settings(S, A, "");
  const input = all(v.main, "#countryq")[0];
  input.value = "space";
  input.listeners.input.forEach((f) => f());
  const list = all(v.main, "#countrylist")[0];
  assert.doesNotMatch(textOf(list), /undefined/);
  buttonOf(list, "Choose Space").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(A.calls[0], { command: "configure", country: "SPACE", publish_country: false });
  const space = { ...GR, country: "XS", continent: null, country_published: true };
  assert.equal(U.publicLabel({ location: space }).text, "Space · home");
  const orbitalRack = { ...space, infrastructure: "rack", hosting: "Ground provider" };
  assert.equal(U.publicLabel({ location: orbitalRack }).text, "Space · data center");
  const shared = node(space, { country: "SPACE", publish_country: true });
  assert.equal(textOf(rowOf(P.settings(shared, actions(), ""), "Daily reports show now")), "Daily reports show now Space · home");
  const welcome = checks(U.welcome(shared, actions()).main);
  assert.match(welcome, /In daily reports Space · home/);
  assert.doesNotMatch(welcome, /wasn't found|Pick your country/);
  const local = node({ ...space, country_published: false }, { country: "SPACE" });
  assert.doesNotMatch(checks(U.welcome(local, actions()).main), /wasn't found|Pick your country|no continent yet/);
  const off = node({ ...space, country_published: false, continent_published: false }, { country: "SPACE", publish_continent: false });
  assert.match(textOf(rowOf(P.settings(off, actions(), ""), "Show my location")), /say nothing/);
  assert.doesNotMatch(U.publicLabel({ location: { ...space, country_source: "DETECTED" } }).text, /Space/);
});
