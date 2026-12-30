import { tr } from "./language.js";
// Setup (UI-SPEC §5.1-§5.4): Welcome, Make your key, Authorize, and the
// peak. Three steps, "Step n of 3"; the peak has no stepper.

import { h, icon, rich, fmt, plural, short, keyCode, dayDate, whenFull, here, hhmm, DAY, btn, timeZone, phase, opClass, frameParam, store, relAt, relDay, localHour, localTimeShown, localDate, hereFrom, nb, howBox, helpHref, nothingToDo, bridgesHow } from "./lib.js";
import { keycode } from "./picture.js";
import { bar, meter, meterTotals, share, working } from "./shield.js";
import { torUse, machine, isTest, testName, netFacts, countsFrom, firstSignDay, firstSigned, needsSignature, latestGrant, seatCounts, hasWeights, keysSoFar, authorized, finalNow, howKeys, sentWords, dayMeterModel, meterYou, readiness, fromSentence, publicServers, runningVersion, agreedHow, leanCaption, holderStep, resumeButton, ringDay, ringCaption, firstSignLine, firstSignWhy, torWay, torNow, torBlockedLede, torOptions, dayOneRule, stopProxy, proxyDownHow } from "./views.js";
import { leadDay } from "./network.js";
import { grantBody } from "./grant.js";
import { CONTINENT_NAME, countryOf } from "./countries.js";

// The 6529 chain's currency as the node names it ($fake6529 until the
// switch to $6529), and what a test currency means, with the switch day
// when the page holds the chain's view (chain-api's `switch`; awards.js
// SWITCH_WORDS). Welcome doesn't read the chain (a node without it
// answers 404), so there it is $fake6529 and the words without a date.
export const currencyOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
export const testCurrency = (S) => !(S && S.chain && S.chain.currency && S.chain.currency.test === false);
export const TEST_CURRENCY = (S) => tr`${currencyOf(S)} is a test currency.`;
export function currencyHow(S) {
  const c = S && S.chain, sw = c && c.switch;
  // all of it: "balance" is only what a wallet can send (15 Nov)
  return sw && sw.day != null ? tr`On ${dayDate(sw.day)} all ${currencyOf(S)} is deleted, and awards start in ${sw.to_symbol || "$6529"}. None converts.`
    : `When awards start in $6529, all ${currencyOf(S)} is deleted. None converts.`;
}

// The public label as the node's daily reports carry it
// (StatusSnapshot.location): "Europe · home", or "home (no continent yet)".
// Never a guess (rc.3: "Asia · home ✓ Set" from the computer's time
// zone, while the reports carried no continent). Null from an older node.
// 2026-11-02 (D159): with Show my continent off the reports carry
// no continent and no kind of place (tier1 false), and the label says
// what they still carry. A data center's label is its country, the kind
// and the provider its address belongs to, "Germany · data center ·
// Hetzner"; the provider is never in a report (messages.rs has no field
// for it), and the label's How? says so.
export function publicLabel(st) {
  const l = st && st.location;
  if (!l) return null;
  const kind = l.infrastructure === "rack" ? "data center" : l.infrastructure || (st.mode === "rack" ? "data center" : "home");
  const continent = l.continent ? CONTINENT_NAME[l.continent] || l.continent : null;
  const detectedSpace = l.country === "XS" && l.country_source !== "CONFIGURED";
  const country = l.country && !detectedSpace ? countryOf(l.country) : null;
  const shown = !!(l.country_published && l.country);
  const tier1 = l.continent_published !== false;
  const hosting = l.hosting || null;
  const provider = hosting && !/^other hosting$/i.test(hosting) ? hosting : null;
  const dc = kind === "data center" && !!hosting;
  const text = country?.code === "SPACE" && !shown && tier1 ? kind : labelWords({ continent, kind, country: shown ? (country ? country.name : l.country) : null, tier1, provider, dc });
  return { text, continent, kind, country, code: l.country || null, detected: l.country_source === "DETECTED", shown, hosting, ipData: !!l.ip_data, tier1, provider, dc, notFound: l.not_found || null };
}

// The label's words from its parts: the continent and the kind of place
// unless Show my continent is off, then the country when it is shown; in
// a data center, the country first, then the kind and the provider.
export const NO_PLACE = "Nothing about where it is";
export function labelWords({ continent, kind, country, tier1 = true, provider = null, dc = false }) {
  if (country === "Space") return tier1 ? `Space · ${kind}` : "Space";
  const parts = dc && country ? [country, ...(tier1 ? [kind, ...(provider ? [provider] : [])] : [])]
    : [...(tier1 ? (continent ? [continent, kind] : [`${kind} (no continent yet)`]) : []), ...(country ? [country] : [])];
  return parts.length ? parts.join(" · ") : NO_PLACE;
}

// DB-IP's data is CC BY 4.0, and DB-IP asks a page that shows results
// from it to link back: credited, linked, wherever the page shows a
// location worked out from it (rc.5). The page's one link off this
// machine; a link sends nothing until it is clicked. assets.rs allows
// exactly this one, here, and no other.
// A company nobody knew, named with nothing to decide,
// made readers ask what else was going on. What a holder wants to know
// comes first (the list is on this machine, so the lookup asks no one),
// the credit after it in as few words as the licence allows.
// Welcome passes o.who, and o.country false when the list gave only the
// kind of place (labels.rs ip_data: a country the holder picked, with a
// data center's network found). Settings says it once, in About, with the
// licence by name (none in Privacy);
// Settings is one page, so the credit sits on the page that shows the
// country.
// "finds its country ... and asks no one" read as the
// Mac telling a company where its holder lives, and "asks no one" as robot
// talk. Where the country comes from, and that nothing goes to DB-IP: the
// list is on this machine (labels.rs detect), whether or not outside
// services are asked for the address, so one form for every machine
// ("looks its country up" beside "finds its country").
export function ipCredit(cls = "p.cap.mt8", o = {}) {
  const link = h("a", { href: "https://db-ip.com", rel: "noopener noreferrer", target: "_blank" }, "DB-IP.com");
  // A data center's address is public and its label names its provider
  // (D159), so the line keeps to what is sent, within Welcome's 120 words.
  if (o.who) return h(cls, o.country === false ? tr`Whether ${o.whoIn || "it"} is in a data center comes from ` : tr("Its country comes from "), link, `'s list${o.dc ? "" : `, kept on ${o.whoIn || tr("this computer")}`}. Nothing is sent to DB-IP.`);
  return h(cls, tr("Country list by "), link, ", under CC BY 4.0.");
}

// The hardware tiers (P53 §15.1, D146): three at home, two in data centers
// (rack mode). Guidance only, no minimum. One title for every machine and
// the fit as its status word ("Acceptable for a
// validator" beside "Good for a validator"); the line says why.
// One word for every machine that runs it ("Fits" was a
// strange word for hardware, where the Pi's said "Enough").
const tierWord = { ACCEPTABLE: ["Enough", "Enough to run a validator."], GOOD: ["Enough", "More than a validator needs."], GREAT: ["Enough", "More than a validator needs."], RACK: ["Enough", "More than a validator needs."], CLOUD_VM: ["Enough", "Enough to run a validator."] };

// A data center's address, by its provider's name and what that means
// (a reader didn't know Hetzner). The node makes a
// hosting address a data center unless the place was set (labels.rs).
// The report names no provider (messages.rs CycleReportBody, D124), and
// says so ("is the company public too?").
// In a data center the reports name the country by default (D159), and
// the address itself shows the company.
function hostingWords(O, label) {
  const who = /^other hosting$/i.test(label.hosting) ? "a hosting company" : `${label.hosting}, a hosting company`;
  return label.kind === "data center" ? `${O.This}'s internet address belongs to ${who}, so it counts as a data center. ${label.shown ? tr("Daily reports name the country and “data center”, and the address shows the company.") : tr("Daily reports say only “data center”, never the country or the company.")}`
    : `${O.This}'s internet address belongs to ${who}. The report never names the company.`;
}
// What data-center mode does, for the How? of Welcome's first row: one
// peer ID, Tor off by default and as the status says it now (`--tor on`
// or Settings can turn it on; rc.26), and the country in
// daily reports only while the holder has Show my country on (labels.rs
// publishes_country; rc.26: it is the holder's choice). A
// switch of mode from the page takes the new mode's Tor default (node
// api.rs set_mode), so an offer can say Tor goes off.
const dcWay = (torOn) => (torOn ? "Tor is on, and it keeps one peer ID." : "Tor is off, and it keeps one peer ID.");
const DC_COUNTRY = "Daily reports name its country only while you have Show my country on.";
const dcOffered = (O) => `Data-center mode turns Tor off, and daily reports name ${O.this}'s country only while you have Show my country on.`;
export const rackHow = (torOn) => tr`This server was set up for a data center. ${dcWay(torOn)} ${DC_COUNTRY}`;

// The address offer's question before its switch turns Tor off (the
// fourth review), in words made for it (the fifth): its usual reader runs
// a rented server, where that is fine; on a VPN or at home it is not.
// Settings' own question for Tor at home (pages.js torConfirm) stays its.
export const OFFER_TOR_OFF = "Turn Tor off?";
export const offerTorOffWords = (O) => tr`Data-center mode turns Tor off, so other validators and the servers ${O.this} reads from see its internet address. That's fine on a rented server. At home or on a VPN, it can link your identity to your home.`;

// The mode chosen by itself, or offered (rc.26), for Welcome's first row
// and This computer's "Where it runs". `validator init --mode auto`, which
// the .deb and the AppImage run, chooses data-center mode where the
// machine says it is a public cloud's virtual machine, and the node says
// so (SetupView.mode_auto): a line, and the way back to home. At home on
// a cloud's virtual machine (one set up before rc.26, by hand, or on
// OpenStack, which also runs private clouds), or on an address the labels
// count as a data center's, the node names that
// (SetupView.datacenter_offer) and the page only offers the switch: an
// address alone is also a VPN's exit, whose holder wants Tor, so that
// offer asks first while Tor is on (OFFER_TOR_OFF), and its How? says to
// keep home mode on a VPN. The node leaves both out where
// config.toml would refuse the switch (api.rs switch_validates). Either
// switch is the page's Configure of `mode`, which the node saves for the
// next start (api.rs needs_restart) and answers with its restart words
// (app.js warningWords); the change then shows as waiting, with the way
// back ("Keep ... mode"). The holder's own choice removes the record, so
// the note goes with it. `o.offers` false: no offer (Welcome once set up,
// no asking again each visit; This computer keeps it).
// `how`: the row's How? in its place, when it has one; `confirm`: the
// question, while it is open, in the button's place. Null where there's
// nothing to say or the node can't change the mode; no button on a page
// that can only look.
export function modeChoice(S, A, o = {}) {
  const su = S.setup, st = S.status;
  if (!su || !st || !(su.configurable || []).includes("mode")) return null;
  const O = machine(S);
  const now = st.mode === "rack" ? "rack" : "home";
  const saved = su.settings_saved && su.settings_saved.mode;
  const next = saved === "rack" || saved === "home" ? saved : now;
  const admin = !!(S.session && S.session.admin);
  const set = (m) => A.control({ command: "configure", mode: m === "home" ? "home" : "datacenter" }, null);
  const to = (m, label) => (admin ? btn(label || (m === "home" ? tr("Switch to home mode") : tr("Switch to data-center mode")), { cls: "btn-sm btn-ghost", on: () => set(m) }) : null);
  if (next !== now) {
    return { line: next === "home" ? tr("Home mode from the next start.") : tr("Data-center mode from the next start."), button: to(now, now === "home" ? "Keep home mode" : "Keep data-center mode") };
  }
  if (now === "rack" && su.mode_auto) {
    return { line: tr("It chose this by itself, since this is a cloud server."), button: to("home"), how: tr`${su.mode_auto} runs ${O.this}, so the validator chose this mode. ${dcWay(!!(st.tor && st.tor.enabled))} ${DC_COUNTRY}` };
  }
  const offer = su.datacenter_offer;
  if (now !== "home" || !offer || o.offers === false) return null;
  if (offer.by === "CLOUD") return { line: tr("This is a cloud server, where data-center mode is usual."), button: to("rack"), how: tr`${offer.provider} runs ${O.this}. ${dcOffered(O)}` };
  // The company's data center, as hostingWords names it, in one sentence;
  // a VPN's exit is the case to keep (its How?), and the switch asks first
  // while Tor is on, as config.toml has it for the next start. With Tor
  // off already (the usual way a VPN's exit shows as a hosting address:
  // with Tor on, the node looks for its address only on this machine and
  // its router) the switch turns nothing off: one click (the fifth review).
  const whose = /^other hosting$/i.test(offer.provider || "") ? "a" : `${offer.provider}'s`;
  const out = { line: `${O.This}'s address is in ${whose} data center.`, how: tr`On a VPN, keep home mode. ${dcOffered(O)}` };
  if (!admin) return out;
  const torSaved = su.settings_saved && su.settings_saved.tor_enabled;
  if (!(torSaved != null ? torSaved : !!(st.tor && st.tor.enabled))) return { ...out, button: to("rack") };
  if (!S.modeConfirm) return { ...out, button: btn(tr("Switch to data-center mode"), { cls: "btn-sm btn-ghost", on: () => { S.modeConfirm = true; S.modeFocus = true; A.rerender(); } }) };
  // "Keep home mode" takes the focus, so Enter keeps Tor (Settings' way).
  if (S.modeFocus) { S.modeFocus = false; setTimeout(() => { const b = document.getElementById("keephome"); if (b) b.focus({ preventScroll: true }); }, 0); }
  return { ...out, confirm: h("div.card.tight.bad-card.mt12", { role: "alertdialog", "aria-label": OFFER_TOR_OFF, id: "mode-tor-off" },
    h("b.bad", OFFER_TOR_OFF), h("p.small.mt4", offerTorOffWords(O)),
    h("div.btns.mt12", btn(tr("Keep home mode"), { cls: "btn-sm btn-primary", id: "keephome", on: () => { S.modeConfirm = false; A.rerender(); } }),
      btn(tr("Switch anyway"), { cls: "btn-sm btn-ghost", on: async () => { S.modeConfirm = false; await set("rack"); A.rerender(); } }))) };
}

// "6529 Validator 0.1.0-rc.5": the name and the version, in Welcome's
// footer (lean, docs/ui-words.md: app.js footer). "test
// version 0.1.0-rc.5, on the main network" beside "This release is a
// test" left all five asking whether it was a test or real; the test
// promise says it once ("a test on the real network"). A test network is
// named, as the promise names it.
export const testVersion = (v, S) => `6529 Validator ${v}${isTest(S) ? `, on the test network “${testName(S)}”` : ""}`;
const gb = (n) => (n >= 1000 ? `${Math.round(n / 100) / 10} TB` : `${n} GB`);
// The disk a validator fills in six years, rounded up (hardware.md: about
// 1.8 GB after six years, plus the votes and reports).
export const DISK_NEED_GB = 2;

// rc.27: the machine's memory, which the page never warned of while holders
// guessed a server's size (an rc.24 validator on a 4 GB server was stopped
// for want of memory). Tight under MEM_NEED_GB in all (hardware.md: about
// 2 GB free at the daily peak, so 4 GB or more), or when the machine's used
// memory, every program's, rose above MEM_FULL of it at its daily peak
// (SetupView.mem_used_peak_mb against mem_total_mb, ram_gb unrounded where
// an older node lacks it). The node reads memory every second while it
// works out a day, and gives no peak for its first three hours, a fresh
// install's catch-up. Not on a Mac: macOS counts memory it can compress or
// free at once as used, so a Mac under no pressure reads over 85%; there
// only the 4 GB rule holds, and the machine's peak isn't shown (the
// memory-pressure reading would tell, and no Mac could check it before
// rc.27). `peak` and `own` (the validator's own) in GB as the page says
// them; `line` the row's words while tight: a server is moved to a bigger
// size, a computer at home is freed or replaced. Null without the
// machine's memory.
export const MEM_NEED_GB = 4;
export const MEM_FULL = 0.85;
const mb2gb = (mb) => `${Math.round(mb / 102.4) / 10} GB`;
export function memory(su, O) {
  if (!su || !su.ram_gb) return null;
  const mac = su.os === "macos";
  const used = mac ? null : su.mem_used_peak_mb;
  const small = su.ram_gb < MEM_NEED_GB;
  const full = used != null && used > MEM_FULL * (su.mem_total_mb || su.ram_gb * 1024);
  const line = full ? (O.rack ? tr("This server's memory is nearly full at its daily peak. Move to a size with more memory.")
    : `${O.This}'s memory is nearly full at its daily peak. Close other programs or use a computer with more memory.`)
    : small ? (O.rack ? tr`This server has under ${MEM_NEED_GB} GB of memory. Move to a size with more memory.` : tr`${O.This} has under ${MEM_NEED_GB} GB of memory. Use a computer with more memory.`)
      : null;
  return { tight: full || small, line, peak: used != null ? mb2gb(used) : null, own: su.mem_peak_mb != null ? mb2gb(su.mem_peak_mb) : null };
}

// ---------------------------------------------------------------- Welcome
export function welcome(S, A) {
  const st = S.status, su = S.setup;
  const O = machine(S);
  const rack = O.rack;
  const thisM = rack ? tr("this server") : O.this;
  const ThisM = cap1(thisM);
  const tor = st.tor;
  const tw = torWay(S);
  // Tor can't get in, or lost what it had (tor.use; no internet and a
  // sign-in page have their own card).
  const blocked = tw.blocked || tw.proxyDown;
  const pctM = /(\d+)\s*%/.exec(tor.progress || "");
  const stt = (cls, ic, t) => h("span", { class: `st ${cls}` }, icon(ic, ""), t);
  // "Starting Tor, 70%" named Tor with no word on what
  // it is, and one reader knew it only from the news. The row says what it
  // does; Tor is named in its How?.
  // B119: a bridge it is trying, or one it connected through, said so;
  // off on this network only, when the holder chose it.
  const torSt = tw.use === "OFF" ? (rack ? stt("dim", "ring", tr("Off")) : stt("bad", "alert", tr("Off"))) : tw.direct ? stt("bad", "alert", tr("Off on this network"))
    : tw.relays ? stt("bad", "alert", tr("Through your relays")) : tw.offline ? stt("bad", "alert", tr("No internet")) : tw.portal ? stt("bad", "alert", tr("Sign-in needed"))
      : tw.lost ? stt("you", "busy", tr("Reconnecting")) : tw.proxyDown ? stt("bad", "alert", tr("Proxy not answering")) : blocked ? stt("bad", "alert", tr("Blocked"))
    : tw.ready ? stt("ok", "check", tw.via && tw.via !== "relays" ? tr("Connected through a bridge") : tr("Connected")) : stt("you", "busy", tw.trying && tw.trying !== "relays" ? tr("Trying bridges") : pctM ? tr`Connecting, ${pctM[1]}%` : tr("Connecting"));
  // P53 §15.2 step 3: off on a home machine is a warning, with what it
  // gives away. What Tor is, once (never explained).
  // That Tor is on from the start. What is public (each
  // signature names its account, as everything the wallet does on
  // Ethereum does) and what Tor keeps hidden ("Tor
  // hides the address but everyone sees my wallet", said with nothing that
  // made it ordinary). Ethereum's servers are named only when Tor carries
  // those reads too (TorView.ethereum). An address shows roughly where a
  // computer is ("where you live" overstated it).
  // Lean (docs/ui-words.md): each row is a title and a state. A sentence
  // only where the state needs one (Tor still connecting, Tor off, a tight
  // disk, no country); what each row means sits behind its How?.
  const torHow = tor.enabled
    ? (rack ? tr`Tor is free, widely used privacy software. It hides this server's internet address from the ${tor.ethereum ? tr("Ethereum servers and validators") : "validators"} it talks to.`
      : tor.ethereum ? tr`Tor is free, widely used privacy software. It hides ${thisM}'s internet address. Your signatures show your identity, like everything your wallet does on Ethereum, but never where you are.`
        : tr`Tor is free, widely used privacy software. It hides ${thisM}'s address from other validators, but not from the Ethereum servers it reads. Your signatures show your identity, never where you are.`)
    : rack ? tr("Other validators and Ethereum servers see this server's address, as they see any server's.")
      : tr`That address shows roughly where ${thisM} is. Tor, free and widely used privacy software, hides it.`;
  const torLine = tw.use === "OFF" ? (rack ? "Usual in a data center." : tr`Servers and validators see ${O.this}'s internet address. Turn Tor on in Settings.`)
    : tw.connecting ? "You can set up while it connects." : null;
  const servers = publicServers(S).total;
  const test = isTest(S);
  const label = publicLabel(st);
  // The machine's figures go in the hardware row's How?; the free disk is
  // said in the row only when it is tight.
  // rc.27: memory too, with its daily peak (memory above).
  const mem = memory(su, O);
  const memTight = !!(mem && mem.tight);
  const spec = su && su.cores && su.ram_gb ? [tr`${su.cores} cores`, tr`${su.ram_gb} GB memory`, mem && mem.peak ? tr`daily peak ${mem.peak}` : null].filter(Boolean).map(nb).join(" · ") : "";
  const tight = !!(su && su.disk_free_gb != null && su.disk_free_gb < DISK_NEED_GB * 2);
  // The history's size beside them ("how big, on a
  // laptop?"): what a new validator downloads, about 120 MB (node
  // history.rs, ARCHITECTURE.md §15), as Help › history says it (130 MB here was the log store on disk, hardware.md). A test
  // network's is a recording.
  // rc.27: while memory is tight, what a validator needs of it in place of
  // "Enough"'s sentence (hardware.md: about 2 GB at its daily peak); the
  // history's size goes only when the disk is tight too, for the How?'s
  // 35 words.
  const fits = ` ${O.os === "pi" ? tr("A Pi 5 is enough.") : su && su.tier && tierWord[su.tier] ? tierWord[su.tier][1] : ""}`;
  const hwHow = spec ? `${spec}${su.disk_free_gb != null ? ` · ${nb(`${gb(su.disk_free_gb)} free`)}` : ""}.${tight ? tr` It needs about ${DISK_NEED_GB} GB over six years, which is tight.` : ""}${memTight ? tr(" The validator needs about 2 GB at its daily peak.") : ""}${tight || memTight ? "" : fits}${isTest(S) || (tight && memTight) ? "" : tr(" The history it downloads is about 120 MB.")}`.trim() : null;
  // How home was found, and what it changes. The mode is the one
  // `validator init` chose: the .deb and the AppImage run `--mode auto`
  // (rc.26: a data center on a public cloud's virtual machine, else home),
  // the .msi and the Mac app `--mode home`, an operator `--mode
  // datacenter`, and the node's SetupView.reason always says "Chosen when
  // this validator was set up" (api.rs detect_setup_in), so the state is
  // "Set", never "Detected" (a state the node can't reach), and the How?
  // says it was set up so. Help › Roles' table of the two modes says the
  // same. A mode chosen by itself, or one the machine suits, says so under
  // the row, with the switch, and its How? says why (modeChoice).
  // rc.26: a data center listens on nothing by
  // default (node-net hosts.rs, an empty p2p.listen), so its How? no longer
  // says others connect to it. Once set up (an authorized key), Welcome
  // offers no switch; This computer still does.
  const homeHow = `${ThisM} was set up as a home computer. It connects out, and others reach it only through Tor.`;
  const choice = modeChoice(S, A, { offers: !(st.keys.length > 0 && authorized(S)) });
  // The label each daily report carries, and why it's public ("Public label" read as the holder's location made public, and
  // all five asked who needs to know they're at home). The row says where
  // the label goes, and the How? what it holds: the continent and the kind
  // of place, the country only by the holder's choice, never an address
  // (messages.rs CycleReportBody, P53 §7.5). A hosting company's words take
  // the place of why (docs/ui-words.md: 35 words).
  // A published state or metro area names its country too (labels.rs,
  // messages.rs location_country).
  const kindQ = label ? `“${label.kind}”` : "";
  const finer = !!(st.location && (st.location.state || st.location.metro));
  const space = label?.country?.code === "SPACE";
  const labelHow = !label ? null : space ? tr("Daily reports name Space only when Show my country is on in Settings. They leave out the continent.") : !label.tier1 ? tr`Show my location is off in Settings, so daily reports leave out your continent and ${kindQ}. They never show your address.` : label.hosting ? hostingWords(O, label)
    : label.shown ? tr`Daily reports show your continent, ${kindQ} and your country, because you turned that on in Settings. They never show your address.`
      : finer ? tr`Daily reports show your continent, ${kindQ} and the area you chose to publish in Settings, which names your country. They never show your address.`
        : tr`Daily reports show only your continent and ${kindQ}, never your country or address, so anyone can see how spread out validators are.`;
  // [icon, title, state, sentence or null, How? words or null, Help
  // section, the row's controls or null]
  const rows = [
    [rack ? "rack" : "home", rack ? tr("In a data center") : tr("At home"), stt("ok", "check", tr("Set")), choice ? choice.line : null,
      (choice && choice.how) || (rack ? rackHow(!!tor.enabled) : homeHow), ["roles", "modes"], choice ? [choice.button ? h("div.btns.mt8", choice.button) : null, choice.confirm || null] : null],
    [tor.enabled || rack ? "onion" : "alert", tr("Private connection"), torSt, torLine, torHow, ["privacy", "tor"]],
    // A test network said as one, and the way to the real one. "“local” reads a recorded history" left
    // two readers asking what local was and who recorded it. A devnet
    // replays recorded or made-up days (glossary, ARCHITECTURE.md §9).
    test ? ["eth", tr("Test network"), stt("ok", "check", tr("Ready")), null, tr("This test network plays back prepared days instead of reading Ethereum."), null]
      // "against Ethereum itself" read as a second
      // Ethereum behind the servers.
      : ["eth", "Ethereum", blocked ? stt("dim", "ring", tr("Waiting")) : st.data.anchor_number ? stt("ok", "check", tr("Ready")) : stt("you", "busy", tr("Finding")), null,
        tr`${ThisM} reads from ${servers ? plural(servers, "public server") : "several public servers"} and checks every answer, so no server can give it a false one.`, ["ethereum", "checked"]],
    // Its meaning is a bullet of the card's one fold (14 Nov); the
    // history's size is Help › history's.
    // rc.27: Tight for memory too, its line first (memory).
    su && su.tier && spec && tierWord[su.tier] ? ["chip", "Hardware", tight || memTight ? stt("you", "info", tr("Tight")) : stt("ok", "check", tr(tierWord[su.tier][0])),
      [memTight ? mem.line : null, tight ? tr`Only ${gb(su.disk_free_gb)} free.` : null].filter(Boolean).join(" ") || null, hwHow, test ? null : ["history", "what"]] : null,
    // The label the reports carry, never a guess from the time zone
    // (rc.3). Without a country the reports carry the kind of place
    // alone, which is the state ("No continent" read as
    // an error, as if the holder lived nowhere), with how to add one.
    !label ? null
      // A data center's label, with its provider, is the row's line, so the
      // title keeps one line (D159).
      : label.dc && label.shown ? ["globe", "In daily reports", null, label.text, labelHow, ["privacy", "location"]]
      : space || label.continent || !label.tier1 ? ["globe", "In daily reports", h("span.st", label.text), null, labelHow, ["privacy", "location"]]
        : ["globe", "In daily reports", h("span.st", label.kind), [tr("Its country wasn't found. "), h("a", { href: "/settings#location", "data-nav": "" }, tr("Pick your country")), "."],
          tr`Daily reports show only ${kindQ} until ${O.this} knows your country, then your continent too. Your country stays on ${O.this} unless you turn on showing it.`, ["privacy", "location"]],
  ].filter(Boolean);
  // What it found, by where it was checked (
  // "worked out" read as slang beside "computes").
  // Each row is a title and its state (14 Nov: one How? a card,
  // never one on every row). What each row means is one bullet of the
  // card's one fold, with the way to change the reports in its own
  // bullet, never a link alone on a line.
  const meanings = rows.filter((r) => r[4]).map(([, b, , , how]) => h("li", h("b", `${tr(b)}. `), how,
    b === "In daily reports" ? [" ", h("a", { href: "/settings#location", "data-nav": "" }, tr("Change it in Settings")), "."] : null));
  const side = h("div.card", h("span.label", tr`Checked on ${thisM}`),
    h("ul.detect.detect2.lean", rows.map(([ic, b, st2, line, , , act]) => h("li", h("span.ico", icon(ic, "")),
      // Each row's name and state are the checklist's data, read down the
      // card (docs/ui-words.md); its sentence is words.
      h("div", h("div.dtitle", h("span.dname", h("b", { "data-words": "data" }, tr(b))), st2 ? h("span.dstate", { "data-words": "data" }, st2) : null),
        line ? h("span.lline", line) : null, act)))),
    meanings.length ? h("details.why.mt16", { "data-key": "welcome-checks" }, h("summary", tr("What these mean")), h("ul.list.tight.mt8.checkmeans", meanings)) : null,
    // DB-IP's licence asks for a link back on every page that shows a
    // result from its data (geo attribution.rs), and this one shows the
    // label: the credit stays here, in its fewest words.
    label && label.ipData ? ipCredit("p.cap.mt8", { who: ThisM, whoIn: thisM, country: label.detected || !label.hosting, dc: label.dc && label.shown }) : null);
  // Tor blocked: the needs-you pattern (docs/ui-words.md). The problem, that
  // setup needn't wait and what may fix it, the button; where to get
  // bridges and the last resort behind their How?s (151
  // words on the first screen, the address read as an ice cream, and
  // "where you live" frightened four readers). Calm (a red box before setup had started read as an error). No button to
  // turn Tor off on the first screen.
  // B118, B119: what it is doing about it, live, and the three things the
  // holder can do behind one fold (setup goes on meanwhile), in the
  // order of B118 and B119 (views.js torOptions).
  const w = torWay(S);
  const now1 = blocked && !w.allFailed ? torNow(w) : null;
  // No internet, or a sign-in the network wants first:
  // one short card, nothing to press.
  const netCard = w.offline || w.portal ? h("div.card.tight.mb24.rise.d2", h("b", w.offline ? tr("No internet connection.") : tr("This network may need you to sign in.")),
    h("p.small.mt4", w.offline ? tr("You can set up now. It goes on by itself once it can reach the internet.") : tr("Open any web page in a browser to sign in. You can set up meanwhile."))) : null;
  const blockedCard = netCard || (blocked ? h("div.card.tight.mb24.rise.d2", h("b", w.proxyDown ? tr("The proxy for Tor isn't answering.") : tr("Tor can't get through on this network yet.")),
    // The line under it names the bridge it tries (rc.10: the phone's
    // first screen at 90 words).
    h("p.small.mt4", w.proxyDown ? tr("You can set up now. Open the program that runs it, or stop using it.") : w.bridges && now1 && w.attempts.length ? tr("Set it up meanwhile. It tries bridges by itself.") : tr`You can set up now. ${torBlockedLede(w, O)}`),
    // The proxy's one button under the card, as Today has it; the fold
    // doesn't say it again.
    w.proxyDown && S.session && S.session.mode === "node" && S.session.admin ? h("div.btns.mt8", stopProxy(A), " ", proxyDownHow(w)) : null,
    now1 ? h("p.small.mt8.nowline", { role: "status" }, icon("busy", "g you"), h("span", now1)) : null,
    h("details.ways.mt12", { "data-key": "toropts" }, h("summary", tr("What you can do")), h("div.mt12", torOptions(S, A, O, w)))) : null);
  const next = st.keys.length ? "/setup/authorize" : "/setup/key";
  // Back on Welcome after setup: say it took, and go to Today ("Set it up · about 3 minutes" after setting it up).
  const done = st.keys.length > 0 && authorized(S);
  // The invitation is one label row above the headline, never a second
  // lede (two 20 px ledes stacked).
  const inv = done ? null : founding(S, O);
  const seat = seatCard(S, O, done);
  // Lean (docs/ui-words.md): the headline, one sentence of what it does,
  // the three promises a holder needs before setting up, each in a few
  // words with its How?, and the button. What the reports hold, the
  // release's purpose and 6529.io's total are on Help and on Today.
  const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("section.setup", h("div",
    // The invitation as the one tag; the version is in the
    // footer (lean, docs/ui-words.md; testVersion).
    inv ? h("div.eyebrow1.rise", { "data-answer": "" }, h("span.tag.found", inv.split(" · ").map((p, i) => i ? [" · ", h("span", p)] : h("span", p)))) : null,
    // What it does since rc.16, both halves (14 Nov: Welcome spoke
    // only of the daily TDH; the validator also makes and votes on the
    // 6529 chain's blocks, and earns its test currency there).
    h("h1.display-xl.rise.d1.mt14", { "data-answer": "" }, test ? tr`Use ${thisM} to help check TDH.` : tr`Use ${thisM} to help run the 6529 network.`),
    // One sentence. A
    // newcomer had never heard the word "validators" and couldn't tell a
    // program from a computer or a person, on the first line of the first
    // page: other holders' computers.
    h("p.lede.rise.d2", { "data-answer": "" }, test ? tr("Once a day, it computes the test network's TDH and signs it, like the network's other computers.")
      // Every validator makes and votes on blocks, at home over Tor too
      // (node chain_engine run.rs duties; 14 Nov).
      : tr`Each day it computes everyone's TDH from Ethereum and signs it. It also makes and votes on blocks of the 6529 chain, earning ${currencyOf(S)}.`),
    h("ul.list.promises.rise.d2.mw600.mb24", { "data-answer": "" },
      // Everything the key signs, and nothing it doesn't (The claim "only the day's TDH result and two reports"
      // left out the possession proof each authorizing wallet gets, keys
      // bls.rs sign_pop, and the statement that it runs on this machine,
      // bls.rs sign_peer_key): "such as" in the fold, Help › Your keys
      // lists them. "short public reports" raised "what
      // reports, and what do they say about me?": the daily report on how
      // it got the result (messages.rs CycleReportBody). None holds an IP
      // address (P53 §7.5). It signs no Ethereum transaction (a BLS key).
      // The key's own step says what it signs (14 Nov: one How? a
      // block, and the button under these is How it works).
      h("li", icon("checkc", "g ok"), h("div", h("b", tr("It can't move NFTs or funds.")))),
      // What the release is for, said once, with no
      // word of pay or rewards, even to deny it (B35). All five asked whether it was a test or real, against "on the
      // main network with real TDH" in the How? and the footer: a test on
      // the real network, said in the open. A test network says what it is.
      // The chain's currency, said for what it is (14 Nov: "Nothing
      // uses its result yet" stopped being true once the chain weighed its
      // votes by the daily TDH).
      test || testCurrency(S) ? h("li", icon("info", "g dim"), h("div", h("b", test ? tr("This test network has practice TDH. Nothing signed here counts.") : TEST_CURRENCY(S)),
        test ? howBox(tr`It is for developers. To help the real network, install the validator from ${"6529.io/validator"}.`, "day", null) : howBox(currencyHow(S), null, null))) : null),
    blockedCard,
    // No colon fragment.
    done ? h("div.btns.rise.d3", { "data-answer": "" }, h("span.mark.ok", icon("checkc"), tr("Your wallet authorized this key.")), btn(tr("Go to Today"), { href: "/", arrow: true }))
      // The second choice as a ghost button (at 390 "How
      // it works" floated as bare text under the full-width button). The
      // first screen links the plain-words page (P53 §15.4, C15.9 item 14;
      // assets.rs), which on a phone the footer doesn't reach.
      : h("div.btns.rise.d3", { "data-answer": "" }, btn(tr("Set it up · about 3 minutes"), { href: next, arrow: true }), h("a.btn.btn-ghost", { href: "/help", "data-nav": "" }, tr("How it works"))),
    // On a phone the ring comes after the button (the button sat 2,300 px down).
    seat ? h("div.phone-only.seatphone", seatCard(S, O, done)) : null),
    h("aside.side.welcome-side.rise.d2", side, seat ? h("div.desk-only", seat) : null))));
  return { top: { setup: 0 }, main, foot: { setup: true, welcome: true }, title: tr("Welcome") };
}

// Before the network's first day, Welcome is the founding invitation
//: the day, the keys authorized for it so far where this
// node knows them, and the open seat.
// The count only as the node can stand behind it ("7 keys
// are authorized" where day one's roster held 5): authorized once it has
// weights, "reached this PC" before. The date never breaks across lines.
function founding(S, O) {
  const net = netFacts(S);
  const d1 = net.day1;
  if (d1 == null) return null;
  // After day one, the invitation names the day the network is on and
  // who signed it (the later visit lost the invitation).
  if (S.status.today >= d1) {
    const fin = net.days.filter((c) => finalNow(S, c));
    const last = fin[0];
    if (!last || last.cycle_day < d1) return null;
    const age = last.cycle_day - d1 + 1;
    return tr`Day ${age} of the network · ${plural(last.signing_accounts, "identity", "identities")} signed ${dayDate(last.cycle_day)}`;
  }
  // What the date is, in words ("DAY ONE · TUE 3 NOV"
  // meant nothing yet), with the keys so far: the meter beside it draws
  // weight, not keys.
  const sc = seatCounts(S);
  // Before weights the node counts every key sent to it, from any wallet,
  // so "authorized" only once it can tell ("authorized for what?"); keys aren't introduced yet here, so
  // computers.
  // Each part stays on one line, so it fits a 390 px phone (S3).
  // On the first screen nobody knew what an
  // authorization was; a computer set up is what a holder can picture.
  // Lean (docs/ui-words.md): in the fewest words, inside the answer's 70.
  const count = sc.keys ? `${plural(sc.keys, "computer")} set up so far` : "";
  return tr`The network starts ${dayDate(d1)}${count ? ` · ${count}` : ""}`;
}

// The network on the first screen, as the day's agreement meter
// ("match everything up"): the newest day this machine knows, checked or as
// other validators report it, else why it knows nothing yet. Yours shows
// at the top once your key counts, "from" its first day.
// The ring's own labels draw under 12 px at this size (render check S4),
// so this machine's line is text under it, at every width, with what the circle shows said once.
// While the ring would be empty (Tor starting or blocked, no validator
// reached, nothing reported, the day not started) there is no card
// (an empty dotted circle beside "Starting Tor").
function seatCard(S, O, done) {
  const day = leadDay(S);
  // Before setup, what the bead waits for, in words ("after setup" in blue read as a link). No date on it ("counts from" and "first signs" on one page read as two
  // answers).
  const m = dayMeterModel(S, O, day, { size: 300, phone: 280, labels: false, from: null, idle: done ? "authorized" : "not set up yet" });
  // A ring with nothing on it yet (no signature reported, the day not
  // started, or no validator reached) is no picture: no card then
  // (the release-night dotted ring read as an empty
  // placeholder; welcome-default already drew none while Tor started).
  if (m.mode === "connecting" && !m.heard) return null;
  const d1 = netFacts(S).day1;
  // Day one has no day before (three readers asked which
  // day before): only the accounts that sign take part (P53 §6.2).
  const dayOne = d1 != null && day === d1;
  // Lean: one sentence in the open; the definition, word for word,
  // and who "voted" ("I never voted"; P53 §6.1-6.2: the
  // accounts with a signature that day or in the 7 days before), behind
  // What agreed means, in Today's words (views.js agreedHow). A day this
  // machine can't check yet says who reports it (reportedLine).
  return h("div.card.seatcard.seatwelcome", h("div.seatfig", meter(m)), h("div", h("span.label", tr`The network on ${dayDate(day)}`), meterYou(O, m),
    h("p.small", tr("Each day this circle fills as validators sign.")),
    howBox(agreedHow(dayOne && dayOneRule(S, day)), "certificate", "weight", tr("What agreed means")),
    m.reported ? h("p.small.mt4", reportedLine(m, O)) : m.mode === "connecting" && m.reason ? h("p.small.mt4", tr`${O.This} shows the day's signatures once it reaches other validators.`) : null,
    fewHow(m)));
}

// A day this machine can't check yet, as the validators it reached report
// it ("Two validators this Mac reached say 1 account
// signed it" under "Agreed" read as one person agreeing with himself, and
// all five read it twice): who reports it, and that this machine checks it
// itself. How many accounts signed is the ring's (shield.js), and what few
// accounts mean is behind fewHow.
export function reportedLine(m, O) {
  const by = m.heard || m.reported === 2 ? "Two validators" : cap1(plural(m.reported || 0, "validator"));
  const verb = !m.heard && m.reported === 1 ? "reports" : "report";
  return tr`${by} ${O.this} reached ${verb} it. ${O.This} checks it once it has the history.`;
}
// What a day signed by fewer than six accounts means, behind a How? (P53
// §6.3: the 19.99% limit starts at six; D148 and D149: the 6529 Network's
// two accounts have none). Keep it off the peak's open
// text ("one account can decide a day" took the joy out of the moment);
// put it behind a How?, where a reader who wonders
// finds it.
// The count is what the validators reached report (dayMeterModel's
// accounts, or what two of them said), never today's count so far.
export function fewHow(m) {
  const n = !m ? null : m.accounts != null ? m.accounts : m.heard && m.heard.heard_accounts != null ? m.heard.heard_accounts : null;
  if (n == null || n >= 6) return null;
  return howBox("Until six identities take part, one large identity can outweigh the rest. From six on, no identity counts above 19.99%, except 6529Research and the 6529 Network Museum.", "certificate", "weight", tr("Who signed it"));
}

// ---------------------------------------------------------------- Make your key
// What a copy does, in the order a holder asks (all five
// readers feared an ordinary backup could cause it): a day is signed twice
// only by two computers running one key, and how a key gets onto two;
// then the cost (B25), as what the holder does next. The cost by
// the ladder (P53 §13.1, exclusion.rs D113: 30 days, 365 after one
// incident in the 730 days before, 1,461 after two: "or
// longer" left two readers asking how much longer, and Help's numbers
// shocked three, so "a year or more"), and every key of the authorization
// that signed twice barred for the account (exclusion.rs, VA8: "that authorization" before anything was authorized). The moves
// to a new computer with Migration Assistant or a transfer tool are in
// Keys › How keys work (the key step keeps "install the
// validator fresh"). Two paragraphs, cause and cost.
export function copyDoes(O) {
  // Safe only with the old computer off: an older backup can still hold the
  // folder, and the start floor guards past signatures, not two copies
  // running at once.
  const safe = O.os === "mac" ? tr("If you restore from Time Machine, keep the validator on the old computer off.") : O.os === "win" ? tr("If you restore from File History or OneDrive, keep the validator on the old computer off.") : "";
  return [[tr`Running the same key on two computers can make it sign two different results for one day. This can happen if you copy the validator's folder to another computer or someone who can use ${O.this} copies the key.`, safe].filter(Boolean).join(" "),
    tr("If it happens, the network ignores your identity's signatures for 30 days, or a year or more if it has happened before in the past two years. This key, and any key authorized with it, can't sign for your identity again. You make a new key on each computer, and one wallet signature adds them. Your NFTs, TDH and identity aren't affected.")];
}

// Where the validator's folder stays: what the system's own backup leaves
// out (on a Mac the validator's tmutil exclusion at each start, whoever
// set the folder up; C:\ProgramData on Windows), what a
// whole-disk copy brings back, and the way to a new computer: a fresh
// install, whose Authorize step asks about the old key (grant.js
// keepChoice: "Keep only this computer's key": "keep the
// old key" and "keep only the new one" read as two orders). "a clone" and "start the validator from a disk" meant nothing to
// three readers.
export function keepFolder(O) {
  const [fresh, ask] = freshWords(O);
  const lines = O.os === "mac" ? [tr("Time Machine leaves the validator's folder out. Restoring from Time Machine is safe once the validator on the old computer is off and stays off."), tr("If you copy your whole disk to another drive, don't start the validator from that copy.")]
    : O.os === "win" ? ["File History and OneDrive leave the validator's folder out. Restoring from them is safe once the validator on the old computer is off and stays off.", tr("If you copy your whole disk to another drive, don't start the validator from that copy.")]
      : O.os === "pi" ? [tr("If you copy the SD card or disk, don't start the validator from that copy.")]
        : [tr("If you copy your whole disk to another drive, don't start the validator from that copy.")];
  return [...lines, `${fresh} ${ask}`];
}
// The way to a new computer: the step, and what its Authorize step asks.
export function freshWords(O) {
  return [tr("On a new computer, install the validator fresh."), tr("Its Authorize step asks about your old key. Choose “Keep only this computer's key”.")];
}

// The folder's rule in one line, with what the system's backup does
// ("Keep its folder on this Mac. Time Machine is fine.").
// What the backup leaves out, and no "fine": a restore is safe only once
// the old computer is off, which keepFolder says.
function folderLine(O) {
  const fine = O.os === "mac" ? tr(" Time Machine leaves it out.") : O.os === "win" ? " File History and OneDrive leave it out." : "";
  return tr`Keep its folder on ${O.this}.${fine}`;
}

// The key step. rc.5 has one way to keep the key (A2): encrypted, with
// its random password in a file beside it, so nothing is typed here (the
// node's SetupView.key_password is always false, api.rs; B76: the typed
// password form was dead code).
// Lean (docs/ui-words.md, setup budget 70): one line per card, each with
// its How?. B25's disclosure frightened all
// five where it stood open ("a password on a sticky note"), and readers
// needed what a person at the computer can and can't do: it stays, behind
// "Who can use it", with that answer.
export function lockKey(S, A) {
  const st = S.status;
  const O = machine(S);
  const me = st.keys[0] || null;
  const F = S.keyForm || (S.keyForm = { busy: false });
  const made = !!me;
  // Explain where the password lives and why you should protect this computer.
  // Keep the risk of two signatures and the way back together.
  const whoText = tr`Its password sits in a file beside it, so the validator starts by itself. Anyone who uses ${O.this} could copy the key. Keep access to it private.`;
  const worstText = tr("A copy of your key could sign a different TDH result for the same day. The network would then ignore your identity's signatures for 30 days, or a year or more if it has happened before in the past two years. You'll need fresh keys. Your NFTs and TDH stay the same.");
  const who = (worst) => howBox(worst ? [whoText, h("br"), h("br"), worstText] : whoText, "keys", "stolen", tr("Who can use it"));
  const cant = (worst) => h("li", icon("stop", "g dim"), h("div", h("b", tr("It can't move NFTs or funds, and it isn't your wallet.")), who(worst)));
  const signs = (more) => h("li", icon("checkc", "g ok"), h("div", h("b", tr`It signs your identity's daily TDH result${more}.`)));
  // The signing record, said with what it needs (B25: "can never
  // sign twice" overclaimed).
  // What the record needs is the folder card's "What a copy does".
  const record = h("li", icon("checkc", "g ok"), h("div", h("b", tr("It keeps a record of what it signed."))));
  let form, side;
  if (made) {
    // The first signature by one date, the earliest (2026-11-01: no
    // guessed delay: one date per page). "Until it has the network's history, this Mac only follows the
    // network" left all five asking what history, "follows" like on
    // Twitter, and how long: the date alone. firstSignDay counts a grant
    // signed now from the next day, and without the history from the day
    // after the network's first final certificate.
    const sig = firstSignDay(S);
    const own = st.data.history !== "NONE";
    // The code is the key's last 8 characters (lib.js keyCode), and the
    // bars are drawn from them (picture.js stripes).
    form = [h("div.card.you.mb24.made", h("span.label", tr`${O.This}'s validator key`), keycode(me.key.pubkey),
      // The bars' fold at the end of the sentence, never on a line alone.
      h("p.small.mt14", tr`When you authorize it, check that your wallet shows ${keyCode(me.key.pubkey)}.`,
        howBox(tr("The coloured bars are drawn from those 8 characters, so another key looks different. Your wallet shows only the characters."), "keys", "authorize", tr("What the bars mean"))),
      h("div.btns.mt16", { "data-answer": "" }, btn(tr("Authorize it"), { href: "/setup/authorize", arrow: true })),
      h("p.cap.mt12", own ? tr`Once your wallet authorizes it, ${O.this} signs each day by itself, from ${dayDate(sig)}.` : tr`Its first signature is ${dayDate(sig)} or later.`)),
      // The folder's rule as one line under the key, in the step's own
      // column, the new-computer step in the open
      // and the rest behind a How? and a fold.
      // One fold a card (14 Nov): the new computer's two steps in
      // the open, what a copy does behind the fold.
      h("div.card", h("b", folderLine(O)), h("p.small.mt4", freshWords(O).join(" ")),
        h("details.why.mt8", h("summary", tr("What a copy does")), [...keepFolder(O).slice(0, -1), ...copyDoes(O)].map((t) => h("p.small.dim.mt8", t))))];
    side = [h("div.card", h("span.label", tr("This key")), h("ul.list.tight", cant(false), signs(""), record), howKeys(".mt12"))];
  } else {
    // The validator's state first: a key made meanwhile, in the app's
    // window, another browser or before a reload, is the one shown, and
    // nothing new is made (rc.10: two presses made two keys).
    const make = async () => {
      if (F.busy) return;
      F.busy = true; A.rerender();
      await A.refresh();
      const r = S.status && S.status.keys.length ? null : await A.control({ command: "generate_key", label: O.device }, null);
      F.busy = false;
      if (r && r.key) await A.refresh();
      A.rerender();
    };
    // Back reads as the second choice beside the pill, the ghost button of
    // the one button system (6529.io's look);
    // under them only how long it takes. No
    // glyph on the button.
    form = [h("div.btns", { "data-answer": "" }, btn(F.busy ? tr("Making the key…") : tr("Make my key"), { on: make, disabled: F.busy }), btn(tr("Back"), { href: "/setup/welcome", cls: "btn-ghost" })),
      h("p.cap.mt12", tr("It takes about a second, and you type nothing."))];
    // What the key can and can't do, each said once on the page, what it can't do first.
    side = [h("div.card", h("span.label", tr("What this key can do")), h("ul.list", cant(true), signs(", once your wallet authorizes it")), howKeys(".mt12"))];
  }
  const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("section.setup", h("div",
    // The step's number only where the stepper is hidden: a phone
    // (it repeated the stepper two lines apart).
    h("span.label.rise.stepno", { "data-answer": "" }, tr("Step 2 of 3")),
    h("h1.display.rise.d1.mt14", { "data-answer": "" }, made ? tr`${O.This} has its validator key.` : tr`Make ${O.this}'s key.`),
    // The heading names the key, so the lede goes on from it, with no date and one topic
    // (which wallet, and consolidation, are the
    // Authorize step's, where B28's sentence is). 20 words at
    // most (docs/ui-words.md: 22 and 23).
    h("p.lede.rise.d2", { "data-answer": "" }, made ? tr("It's separate from your wallet and its seed phrase. Next, your wallet authorizes it with one signature.")
      : tr`The key stays on ${O.this}. Your wallet then lets it sign for your identity.`),
    h("div.rise.d3.mw560", form)), h("aside.side.rise.d2", side))));
  return { top: { setup: 1 }, main, foot: { setup: true }, title: tr("Your key") };
}

// ---------------------------------------------------------------- Authorize
// The Authorize step follows the node: once the status shows an
// authorization this page didn't sign itself (in the browser the app
// opened, on another device, in a terminal), the step moves on to "You're
// a validator." by itself (rc.5: "the app has not picked up that I
// have done so"). What the node held when the step opened is kept, so a
// step opened on an authorized key waits for a newer authorization.
// Called on every status the page reads (app.js refresh); true: move on.
export function signedElsewhere(S) {
  const st = S.status;
  if (!st || !st.keys.length || (st.setup_pending || []).includes("KEY")) return false;
  const g = latestGrant(S);
  const now = authorized(S) ? `${(g && g.grant_hash) || ""}:${(g && g.auth_version) || ""}` : null;
  // This page's own wallet is signing, or has signed: its flow goes on
  // (grant.js, A.granted).
  const G = S.gf;
  // The signature pasted from the phone, on its way (rc.10), the same.
  const own = !!(G && (["signing", "done"].includes(G.phase) || G.sending));
  // An authorization that counts this key, today or from a later day,
  // leaves nothing to sign: a step opened, or reloaded, after another
  // device signed moves on at once (rc.10, a tester: Keys › Add a computer
  // signed on the laptop, and the desktop's page stayed on Authorize). A
  // key the newest authorization doesn't count (NOT_COUNTED, Sign again)
  // still waits here for a newer one. Every key of this computer is
  // checked, never the first alone (rc.26: Sign again for an old key
  // flicked back to Today), and a computer that has signed before stays
  // here and says why there's nothing to sign (nothingToSign).
  if (!own && nothingToSign(S) && firstSigned(S) == null) return true;
  if (S.authAtOpen === undefined) { S.authAtOpen = now; return false; }
  if (own) return false;
  return now != null && now !== S.authAtOpen;
}

// rc.26: whether the Authorize step has nothing to sign: this computer's
// key counts, today or from a later day, and no other key of it waits for
// a signature (views.js needsSignature, the rule History's Sign again
// reads too). A key no authorization of the account lists now
// (KeyView.unlisted) waits for none: Keys retires it. Null, or what to
// say: the key that counts, and each such key.
export function nothingToSign(S) {
  const st = S.status;
  if (!st || !st.keys || !st.keys.length) return null;
  const counts = (k) => k.standing === "AUTHORIZED" || k.standing === "AUTHORIZED_LATER";
  const me = st.keys[0];
  if (!me || me.excluded_until || !counts(me)) return null;
  const others = st.keys.slice(1);
  if (others.some(needsSignature)) return null;
  return { me, left: others.filter((k) => (k.departed_only || k.unlisted) && !counts(k)) };
}
// The step's words when there's nothing to sign, with the way on.
function nothingCard(N) {
  const code = keyCode(N.me.key.pubkey);
  const from = N.me.standing === "AUTHORIZED_LATER" && N.me.counts_from_day != null ? N.me.counts_from_day : null;
  const left = N.left.map((k) => {
    const w = (k.departed_wallets || [])[0];
    const why = k.departed_only ? tr`is listed only in an old authorization from ${w ? short(w) : "a wallet"}, which left your identity` : "isn't in your identity's authorization any more";
    return h("li", icon("info", "g dim"), h("span", tr`Key ${keyCode(k.key.pubkey)} ${why}. Retire it in Keys.`));
  });
  return h("div.card", { "data-answer": "" }, h("b", from != null ? tr`Key ${code} counts from ${dayDate(from)}.` : tr`Key ${code} counts today.`),
    left.length ? h("ul.list.tight.mt8", left) : null,
    h("div.btns.mt16", btn(tr("Go to Keys"), { href: "/keys", cls: "btn-primary", icon: "key" }), h("a.btn.btn-quiet", { href: "/", "data-nav": "" }, tr("Today"))));
}

// The keys this computer holds besides the one setup authorizes (the key
// step's), none of them authorized yet: said, never drafted (rc.10).
export function spareKeys(S) {
  const ks = S.status.keys;
  return ks.slice(1).filter((k) => !k.granted_for && !["AUTHORIZED", "AUTHORIZED_LATER", "NOT_COUNTED"].includes(k.standing));
}
export function authorize(S, A) {
  if (!S.status.keys.length) return null;
  const O = machine(S);
  // Nothing to sign on a computer that has signed before (Sign again from
  // an old note): said here, never a jump to Today (rc.26). This page's
  // own wallet flow, once started, goes on.
  const N = nothingToSign(S);
  const G = S.gf;
  const busy = !!(G && (G.phase !== "connect" || G.sending));
  if (N && firstSigned(S) != null && !busy) {
    const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("section.setup", h("div",
      h("h1.display.rise.d1.mt14", { "data-answer": "" }, tr("Nothing to sign.")),
      // "Counts for your account" only when it does today (rc.26).
      h("p.lede.rise.d2.mb24", { "data-answer": "" }, tr`${O.This}'s key ${N.me.granted_for ? "counts for your identity" : "is in your identity's authorization"}, so it needs no new signature.`),
      h("div.rise.d3.mw560", nothingCard(N))))));
    return { top: { setup: 2 }, main, foot: { setup: true }, title: tr("Authorize") };
  }
  const b = grantBody(S, A, { variant: "setup" });
  const spare = spareKeys(S);
  // The promise before the button in 20 words (docs/ui-words.md: a 40-word lede). What the signature does is the purpose
  // sentence's, which the wallet shows and the page shows with it.
  const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("section.setup.wide", h("div",
    h("span.label.rise.stepno", { "data-answer": "" }, tr("Step 3 of 3")),
    h("h1.display.rise.d1.mt14", { "data-answer": "" }, b.h1 || tr("Authorize with your wallet.")),
    // More keys than the one it authorizes: said in the lede, which the
    // first screen has room for (rc.10).
    h("p.lede.rise.d2.mb24", { "data-answer": "" }, b.lede || (spare.length ? tr`Your wallet signs for key ${keyCode(S.status.keys[0].key.pubkey)} only. ${O.This} holds ${spare.length + 1} keys.` : tr("Your wallet signs one message. It costs no gas and moves nothing."))),
    b.main), h("aside.side.rise.d3", b.side))));
  return { top: { setup: 2 }, main, foot: { setup: true }, title: tr("Authorize") };
}

// ---------------------------------------------------------------- the peak
// Your key leaves the centre, the ring makes room at 12 o'clock, it lands,
// one pulse, and a wave of light runs round the ring from your seat
// (UI-SPEC §2.5). Drawn by one function of t, animated by app.js.
// Founding (the key counts from the network's first day) or later: from the
// day the key counts from against the network's first certificate, never
// from a list that is empty on a node without history.
// The network's day one is the release's (or a test network's genesis),
// never "no certificate seen yet" (a fresh node that had
// heard nothing called any new holder a founder).
export function peakPlan(S) {
  const st = S.status;
  const net = netFacts(S);
  const from = countsFrom(S) || st.today + 1;
  const founding = net.day1 != null ? from <= net.day1 : net.first != null && from <= net.first;
  return { founding, later: !founding, from, sig: firstSignDay(S), net, day1: net.day1 != null ? net.day1 : net.first, ready: readiness(S).ready };
}

// Where the peak's count is kept: per grant, in this browser.
function peakKey(S) {
  const g = latestGrant(S);
  const hash = (S.lastGrant && S.lastGrant.grant_hash) || (g && g.grant_hash) || null;
  return hash ? `validator.peak.${String(hash).replace(/^0x/i, "").slice(0, 16)}` : null;
}
// The counts the node kept with the grant when it first held it
// (GrantView.keys_when_held, accounts_when_held): the same on every visit
// and every browser. Read as seatCounts reads the live ones: keys past
// this one alone, accounts only where the node had weights.
export function peakHeld(S) {
  const g = latestGrant(S);
  if (!g || g.keys_when_held == null) return null;
  const want = S.lastGrant && S.lastGrant.grant_hash;
  if (want && g.grant_hash && String(g.grant_hash).toLowerCase() !== String(want).toLowerCase()) return null;
  const keys = g.keys_when_held > 1 ? g.keys_when_held : null;
  if (!keys) return null;
  const resolved = g.accounts_when_held != null;
  return { keys, accounts: resolved && g.accounts_when_held > 1 ? g.accounts_when_held : null, resolved };
}
export function peakKept(S) {
  const held = peakHeld(S);
  if (held) return held;
  const k = peakKey(S);
  if (!k) return null;
  try {
    const v = JSON.parse(store(k) || "null");
    return v && typeof v === "object" && v.keys ? v : null;
  } catch (_) { return null; }
}

export function peakFigure(S, t) {
  const O = machine(S);
  const P = peakPlan(S);
  const k = t == null ? 1 : t;
  // The network's day as the meter draws it everywhere: the signed weight
  // fills in, then yours appears at the top, "from" the day it counts
  // (one visual language).
  // While this machine catches up, the newest day the network agreed on
  // (B91: the newest day it held, two days old).
  const m = dayMeterModel(S, O, ringDay(S, leadDay(S)), { size: 440, idle: beadWords(S, P), noYou: k < 0.7, from: null });
  return meter({ ...m, t: phase(k, 0.05, 0.65) });
}

// The bead's words: a founder that signs day one itself is "from day one";
// a machine ready to sign, the day it signs; any other, "authorized", with
// no date ("counts from Sun 1 Nov" on the circle beside
// "first signature Mon 2 Nov or later" in the lede read as two answers; the
// lede gives the one date and its reason). Never "on day one's list": the
// daily list holds the accounts that sign (P53 §6.2).
// A machine whose key counts from a later day has no part in the ring's
// day, so no words on it (B91: "PC authorized" on a day it wasn't
// on); the lede says when it signs.
function beadWords(S, P) {
  // Never a day to sign while signing is paused (rc.5).
  if (S.status && S.status.signing_paused) return "paused";
  if (P.later) return null;
  const d1 = P.day1 != null ? P.day1 : P.from;
  return P.sig <= d1 ? "from day one" : "authorized";
}

// When the wallet authorized, as this browser saw it: kept per grant, so a
// reload still shows it (the API has no grant time yet).
function grantedAt(S, g) {
  const lg = S.lastGrant;
  const hash = (lg && lg.grant_hash) || (g && g.grant_hash) || null;
  const key = hash ? `validator.granted.${String(hash).replace(/^0x/i, "").slice(0, 16)}` : null;
  if (lg && lg.at) {
    if (key) store(key, String(Math.round(lg.at)));
    return lg.at;
  }
  const v = key ? Number(store(key)) : 0;
  if (v > 0) return v;
  return null;
}
// One instant on every visit: the node's own (GrantView.received_unix,
// when it first held the signed grant) as soon as it says, else this
// browser's (00:04 while signing, 00:00 after a reload).
function grantedAtOne(S, g) {
  if (g && g.received_unix && (!S.lastGrant || !S.lastGrant.grant_hash || !g.grant_hash || String(g.grant_hash).toLowerCase() === String(S.lastGrant.grant_hash).toLowerCase())) return g.received_unix;
  return grantedAt(S, g);
}

const cap1 = (t) => t.charAt(0).toUpperCase() + t.slice(1);
// An instant by its relation to today, "Today, 16:05 your time (15:05
// UTC)", else its date (lib.js whenFull).
function whenRel(unix, now) {
  const r = relAt(unix, now);
  return r === "today" || r === "yesterday" ? `${cap1(r)}, ${here(unix)}` : whenFull(unix);
}

// What happens next, in time order and in this machine's calendar words
// (20:30 listed before 01:15, "Tonight" at 10:49, and "the
// first day is tomorrow" after local midnight).
// o.calm: without the first row, "You don't need to do anything", where
// the page's action slot says it (docs/ui-words.md: nothingToDo).
export function peakNext(S, P, O, o = {}) {
  const st = S.status;
  const now = S.now();
  const sig = P.sig;
  const sigAt = sig * DAY + 900;
  const certAt = (d) => d * DAY + 19 * 3600 + 1800;
  const when = (u, about) => `${cap1(relAt(u, now))}, ${about ? "about " : ""}${here(u)}`;
  // "Tonight" only in this computer's own time: beside UTC times it would
  // give the time zone away (B134).
  const nowWord = localTimeShown() && localHour(now) >= 18 ? "Tonight" : "Now";
  const own = st.data.history !== "NONE";
  // The window's end with its own weekday where it is another date here;
  // nothing about sleep on a server. That it
  // needn't stay awake, first ("must I keep it awake
  // overnight?").
  const asleep = (u) => (O.rack ? `If it is off then, it signs when it is back, any time before ${hereFrom(sig * DAY + 19 * 3600, u).replace(/ here$/, "")}.` : `You don't need to keep ${O.this} awake. If it's asleep then, it signs when it wakes, any time before ${hereFrom(sig * DAY + 19 * 3600, u).replace(/ here$/, "")}.`);
  // Without the history the first signature waits for it to check out:
  // a date, never a promised minute.
  // The day by its network name (Chicago: a local date
  // there is the evening before).
  const sigWhen = own ? when(sigAt, true) : `From ${dayDate(sig)}`;
  const sigWhy = own ? asleep(sigAt) : `It signs once ${O.this} has checked the network's history.`;
  const items = [];
  if (P.later) {
    // A node that holds the history has nothing to catch up.
    // "You don't need" once (twice in one row).
    items.push([now, sig > st.today + 1 ? tr("Until then") : nowWord, own ? tr("You don't need to do anything") : tr`${O.This} fetches the history`, own ? tr`${O.This} signs by itself, even with this page closed.` : tr("It gets the history from other validators, then checks it itself, even with this page closed.")]);
    items.push([sigAt, sigWhen, "Its first signature", sigWhy]);
    items.push([certAt(sig), when(certAt(sig)), tr("Its first certificate"), tr("The network's record of who signed.")]);
  } else {
    const d1 = P.day1 != null ? P.day1 : P.from;
    const rd = relDay(d1, now);
    items.push([now, nowWord, tr("You don't need to do anything"), tr`${O.This} carries on even with this page closed. The network's first day is ${rd === "today" || rd === "tomorrow" ? `${rd}, ${dayDate(d1)}` : dayDate(d1)}.`]);
    // A title that fits its column ("The network's first /
    // certificate" wrapped).
    items.push([certAt(d1), when(certAt(d1)), tr("First certificate"), own && sig <= d1 ? tr("It is the network's first certificate, and your signature is in it.") : tr`The first validators make it. Then ${O.this} checks the history itself.`]);
    items.push([sigAt, sigWhen, "Its first signature", sigWhy]);
  }
  return items.filter((x) => !(o.calm && x[0] === now)).sort((a, b) => a[0] - b[0]).map((x) => x.slice(1));
}

// The founding line, as a line of record, said only where this node can
// stand behind it ("one of the first 4 accounts" from a node
// that had reached no peer; counts inflated before weights).
// With no peer yet it says nothing here: the quiet line under the next
// steps says it is waiting to send (a bold "Sending it as
// soon as..." under the headline deflated the moment), and no "authorized
// for the network's first day" (a second date beside the
// first signature's).
// pct: the share of the roster's TDH signed so far today, where the ring
// shows it ("34 accounts signed in the past week", out
// of how many?).
export function foundingLine(S, P, O, pct) {
  const st = S.status;
  const grant = latestGrant(S);
  const heard = !!st.net.peers || !!(grant && grant.seen_by);
  if (!heard) return null;
  const sc = S.peakCount || seatCounts(S);
  if (P.later) {
    // Today's roster: the accounts with a signature in the past week (P53
    // §6.2: "signing this week" beside the ring's
    // percentage read as one more count).
    const acc = S.network && S.network.accounts;
    // The growth the holder adds: the accounts whose keys
    // count tomorrow (NetworkView.next_accounts).
    const next = S.network && S.network.next_accounts;
    // rc.26: both counts are this computer's own roster, which holds only
    // the accounts whose authorization it could check, so known here. The
    // growth only where this key counts from tomorrow, the day those
    // accounts are for, without today's share, and once this computer is
    // ready to sign (its lede is then one short line): the setup answer
    // keeps its 70 words (docs/ui-words.md, peakwords26).
    const sofar = pct ? ` So far ${pct} of their TDH has signed today.` : "";
    const grows = next > acc && !sofar && P.from === st.today + 1 && P.ready ? ` Yours is one of ${plural(next, "identity", "identities")} known here for ${dayDate(P.from)}.` : "";
    return hasWeights(S) && acc > 1 ? tr`${plural(acc, "identity", "identities")} known here signed in the past week.${sofar}${grows}` : null;
  }
  if (sc.accounts) return tr`Your identity is one of the first ${plural(sc.accounts, "identity", "identities")} to authorize a key for the network's first day.`;
  // Before weights the node counts every key sent to it, from any wallet:
  // "so far", never "the first N authorized". Computers,
  // set up, as Welcome says it ("sent an authorization"
  // meant nothing yet).
  if (sc.keys) return tr`So far ${sc.keys} computers, yours among them, are set up for the network's first day.`;
  return null;
}

// Waiting to send, said quietly (see foundingLine).
export function sendingLine(S, O) {
  const st = S.status;
  const grant = latestGrant(S);
  if (st.net.peers || (grant && grant.seen_by)) return null;
  // Calm, and how it goes ("sent as soon as" left the best
  // moment in doubt).
  return tr`Your authorization goes out by itself once ${O.this} connects, usually within minutes.`;
}

// The step a machine waits on, said as a sentence ("Next:
// the network's history, tomorrow." was a colon fragment), with its date
// or how far it has got where the step says so.
const whenWords = (r) => (/^(today|tomorrow|\d+%|\d+ of \d+)$/i.test(String(r || "")) || /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) /.test(String(r || "")) ? r : "");
export function stepLine(x, O) {
  const when = whenWords(x.right);
  if (x.id === "peers") return x.working ? tr("Connecting privately. It usually takes a few minutes.") : tr`${O.This} is looking for other validators.`;
  if (x.id === "eth") return tr`${O.This} is checking Ethereum.`;
  if (x.id === "found") {
    if (x.state === "now") return tr`${O.This} is asking other validators for the network's history.`;
    // readiness: "It comes once day one's result is final, tomorrow at ..."
    return /^It comes once /.test(x.detail || "") ? x.detail.replace(/^It comes/, "The network's history comes") : tr`The network's history comes next${when ? `, ${when}` : ""}.`;
  }
  if (x.id === "download") return x.pct != null ? tr`${O.This} has downloaded ${x.pct}% of the history.` : tr`${O.This} is downloading the history.`;
  if (x.id === "rebuild") return x.blocksShort || x.blocks || (x.state === "now" && x.detail) || (/Ethereum/.test(x.title) ? tr`${O.This} is checking the history against Ethereum.` : tr`${O.This} is checking the history.`);
  return `${x.title}${when ? `, ${when}` : ""}.`;
}

// What the holder can do when a step needs them, as the peak says it.
// The claim "A holder you know who runs a
// validator can also send you its address from Settings › Peers" is true
// only of one with Help new validators find the network on (peers.js
// selfBlock: a home validator otherwise only connects out). The way to add
// one stays on Today's no-peers state; here, where to look first.
function blockLine(S, R, O) {
  const link = (href, words) => h("a", { href, "data-nav": "" }, words);
  if (R.blocker === "tor") return h("p.cap.mt8", tr("Tor is blocked on this network. Add bridges in "), link("/settings#privacy", tr("Settings › Privacy")), ".");
  if (R.blocker === "nopeers") return h("p.cap.mt8", tr("If it finds none in an hour, check that Tor shows Connected in "), link("/settings#privacy", tr("Settings › Privacy")), ".");
  if (R.blocker === "onepeer") return h("p.cap.mt8", tr`${O.This} needs a second validator and keeps looking by itself. `, link("/", tr("Today")), tr(" shows how to add one."));
  if (R.blocker === "ethereum") return h("p.cap.mt8", tr`No Ethereum server answers. ${O.This} keeps trying others.`);
  return null;
}

// Getting ready, as the peak shows it: the bar and the one step it waits
// on (the peak repeated Today's eight steps),
// with every step on Today. No count ("3 of 8 steps
// done" over one step shown left four readers asking for the other
// seven). Where the history is checked is Today's steps' How? (all five read "6529 signs that day into each release and into
// its release list" two or three times and couldn't say what it meant).
// That the rest happens by itself is the action slot's (peak).
export function peakReady(S, R, O) {
  const nx = R.steps.find((x) => !x.optional && x.state !== "done" && !(x.id === "auth" && x.authorized)) || null;
  return h("div.card.tight.readycard.peakready", { role: "group", "aria-label": tr("Getting ready to sign") },
    // The steps counted in words, and one bar, the step in progress's own
    // measure (rc.6: a bar for the whole beside the step's read as
    // a contradiction).
    // The count is the card's name, as on Today (rc.8: over 120 words).
    h("div.spread", h("span.label", tr`${R.done} of ${R.total} steps done`)),
    // B145: when the step last moved (a restart is said on Today).
    nx ? h("p.small.mt12", stepLine(nx, O), nx.state === "now" && nx.fresh ? ` ${nx.fresh}` : null, nx.state === "now" && nx.pct != null ? bar(nx.pct, "mt8") : nx.state === "now" && nx.working ? working("mt8") : null) : null,
    // Every step is on Today, where Go to Today leads (docs/ui-words.md:
    // each thing said once).
    blockLine(S, R, O));
}

// The ring's one caption (docs/ui-words.md: "Each
// validator's daily signature is its account's vote" read as an election,
// on every ring): a day this machine can't check says who reports it; the
// rest as Today says it (views.js leanCaption). What agreed means, with who
// "voted", is its How?.
function peakCaption(m, O) {
  if (m.reported) return reportedLine(m, O);
  // The ring says it while it connects ("Looking for other validators").
  if (m.mode === "connecting" && m.reason) return null;
  return leanCaption(m, O);
}

export function peak(S, A) {
  const st = S.status;
  const O = machine(S);
  const P = peakPlan(S);
  const later = P.later;
  const g = S.lastGrant || null;
  const grant = latestGrant(S);
  const from = P.from;
  const me = st.keys[0];
  const kc = me ? keyCode(me.key.pubkey) : "";
  const version = (g && g.version) || (grant && grant.auth_version) || 1;
  const account = (g && g.account) || (grant && grant.account) || null;
  const acct = st.account;
  const at = grantedAtOne(S, grant);
  const peers = (grant && grant.seen_by) || st.net.peers;
  const t = frameParam();
  const k = t == null ? 1 : t;
  const txt = k < 1 ? " " + opClass(0.15 + 0.85 * phase(k, 0.7, 0.95)) : "";
  const rel = relAt(P.sig * DAY + 900, S.now());
  // The ring's count, read once for this visit's motion,
  // and kept per grant from the first time it is known, so a later visit
  // shows the same numbers.
  if (!S.peakCount) {
    const kept = peakKept(S);
    S.peakCount = kept || seatCounts(S);
    const k = peakKey(S);
    if (k && !kept && S.peakCount.keys) store(k, JSON.stringify(S.peakCount));
  }
  const d1 = P.day1 != null ? P.day1 : P.from;
  // The meter's own caption under it (one visual language), the
  // founding date on a founder's ring, by the day's name
  // alone. No date on the bead.
  const pm = dayMeterModel(S, O, ringDay(S, leadDay(S)), { idle: beadWords(S, P), from: null });
  // Today's share signed so far, as the ring's centre shows it.
  const tot = meterTotals(pm);
  const pct = pm.mode === "accounts" && pm.day === st.today && !pm.final && tot.w > 0 && tot.lead > 0 ? share(tot.lead / tot.w) : null;
  const line = foundingLine(S, P, O, pct);
  const quiet = sendingLine(S, O);
  // Until this machine is ready to sign, how close it is, step by step, in
  // place of the next steps' dates (2026-11-01: "i would not add a
  // pessimistic delay").
  const R = readiness(S);
  const next = R.ready ? peakNext(S, P, O, { calm: true }) : null;
  // One date on the page, the first signature's, the earliest it can be
  // (two dates read as two answers), in 20 words
  // (docs/ui-words.md). "It can't sign day one, because it
  // first needs the history up to day one" was circular, and a letdown
  // after "You're a validator.": what it starts from, said as a fact; when
  // that comes is the ready card's line (readiness: "once day one's result
  // is final, tomorrow at 20:30 your time (19:30 UTC)"). Computing a day
  // needs the history up to it, which other validators can send only once
  // day one's result is final, half an hour after its signing closes.
  // While signing is paused, no date at all: it signs once resumed
  // (rc.5: "Nothing to do" and a first signature's day while paused).
  const step = holderStep(S);
  const paused = step === "paused";
  const lede = paused ? tr`Signing is paused. ${O.This} signs nothing until you resume.`
    // The headline says from when (B133), so the lede doesn't again.
    : later ? (R.ready ? tr`${O.This}'s key signs your identity's daily TDH result.` : firstSignLine(S, O, { noWhy: true }))
      : P.sig <= d1 ? (R.ready ? tr`From day one, ${O.this}'s key signs your identity's daily TDH result.` : tr`${O.This}'s key can sign from day one, once it has finished getting ready.`)
        : firstSignLine(S, O, { noWhy: true });
  // Why that day: its How?, under the lede (B100).
  const why = paused ? null : firstSignWhy(S);
  // When and why that day, in one line (B92: "or later" read as a
  // guess); what it is doing is the ready card's line.
  // Day one has no day before, so its How? says who takes part. No few-accounts line in the open;
  // behind a How? where the ring reports few.
  const dayOne = !later && pm.day === d1;
  const dayOneEmpty = dayOne && pm.mode === "connecting" && !pm.reason && !pm.heard;
  const cap = dayOneEmpty ? tr("This circle fills as validators sign.") : peakCaption(pm, O);
  // The caption and its How? in one block, on one alignment
  // (rc.6), saying which day it is while this machine catches up (B91).
  const figBox = h("div.fig", { id: "peakfig" }, peakFigure(S, t), meterYou(O, pm),
    ringCaption(S, pm, O, { cap, lead: later ? null : h("b", tr`Day one, ${dayDate(d1)}.`), how: howBox(agreedHow(dayOne && dayOneRule(S, pm.day)), "certificate", "weight", tr("What agreed means")), cls: ".peakcap" }), fewHow(pm));
  // The action slot (docs/ui-words.md): where Continue goes, and that nothing is needed, unless a step needs the holder
  // (blockLine). Being offline is never a fault (2026-11-01), said
  // here, where the "When it's off" card stood alone under the page, and no word of rewards to come.
  // "it catches up" beside "it doesn't sign that day" read as two answers:
  // it carries on.
  // Nor while the top bar says something needs the holder (final copy
  // pass): an urgent or unsafe release, one to install by its date, an
  // alert. Today says what to do, which Go to Today opens.
  // rc.5: while signing is paused, Resume is the one action, and
  // Today is a quiet link beside it (views.js holderStep, the rule Today
  // reads).
  // A network that wants a browser sign-in: only the holder can do it.
  const signIn = torUse(st) === "PORTAL";
  const needs = R.blocker === "tor" || R.blocker === "onepeer" || signIn || (!!step && !paused);
  const act = paused ? h("div", { "data-answer": "" }, h("div.btns", resumeButton(A), btn(tr("Go to Today"), { href: "/", cls: "btn-quiet" })))
    : h("div", { "data-answer": "" }, h("div.btns", btn(tr("Go to Today"), { href: "/", arrow: true })),
      // While it gets ready, the card above says what it does by itself
      // (rc.8: over 120 words at 1440).
      signIn ? h("p.small.mt8", tr("This network wants a browser sign-in first. Open any web page in a browser to sign in.")) : null,
      needs ? null : nothingToDo(tr`If ${O.this} is off, it carries on when it's on again.${R.ready ? tr(" Being offline is never a fault.") : ""}`));
  const main = h("main#main", { tabindex: "-1" }, h("div.peak", h("div.in",
    figBox,
    h("div", { class: `ptext${txt}`, id: "peaktext" },
      // One instant, local then UTC; on a reload without
      // it, the mark alone (no second date).
      // By its relation to today where it is today or yesterday (B91: three
      // dates on one screen with nothing to relate them).
      h("div.eyebrow", { "data-answer": "" }, h("span.mark.ok", icon("checkc"), tr("Authorized")), at ? h("span.cap", whenRel(at, S.now())) : null),
      // A key that counts from a later day says from when, as Today and
      // This computer's "Watcher until" do (testers: "it showed me as a
      // validator before and now has changed").
      h("h1.display-xl", { "data-answer": "" }, later && !paused ? tr`You're a validator from ${rel}.` : tr("You're a validator.")),
      line ? h("p.founding", { "data-answer": "" }, line) : null,
      h("p.lede", { "data-answer": "" }, lede),
      // Why that day sits with the first signature below (14 Nov:
      // a fold alone on a line above the button); without the steps, here.
      why && !(R.ready && !paused) ? h("div", { "data-answer": "" }, why) : null,
      act,
      // The first signature's "if it's asleep then" behind a How? (lean:
      // the action slot says it carries on).
      paused ? null : R.ready ? h("div.next3", next.map(([w, a, b]) => h("div", h("div.when", w), h("div.what", tr(a)), a === "Its first signature" ? h("div.why.howrow", why, howBox(b, "day", "signing", O.rack ? tr("If it's off then") : tr("If it's asleep then"))) : h("div.why", /certificate/.test(a) ? howBox(b, "glossary", "certificate", tr("What that is")) : b)))) : peakReady(S, R, O),
      quiet ? h("p.cap.mt16.quietline", icon("globe", "g dim"), ` ${quiet}`) : null)),
    // Full width under both columns, so neither leaves a void.
    h("div.peakmore",
      // Its name alone (docs/ui-words.md: 120 words on the first screen);
      // the number, key and cost are inside.
      h("details.receipt", h("summary", h("span", tr("What your wallet signed"))),
        h("dl",
          h("dt", tr("Authorization")), h("dd", `#${version}, signed with no gas`),
          h("dt", tr("It allows")), h("dd", tr("signing daily TDH results for this identity only")),
          // A share, never "weight" (it sounded like an
          // investment).
          h("dt", tr("Keys")), h("dd", me ? `${kc} (${O.device}), ${grant && grant.keys.length > 1 ? "with your other computers' keys" : "with your identity's whole share (100%)"}` : "–"),
          // The day it is valid from, kept in the authorization's own
          // detail (on the page it read as a second date
          // beside the first signature's). The day can only come earlier
          // (standing.rs), in the words the ready card's step uses.
          h("dt", tr("Valid from")), h("dd", from != null ? fromSentence(S, from, O) : "–"),
          account ? [h("dt", tr("Identity")), h("dd", `${short(account)}${acct ? ` · ${acct.wallets.length} wallet${acct.wallets.length === 1 ? "" : "s"}` : ""}`)] : null,
          h("dt", tr("Sent")), h("dd", sentWords(peers, O)),
          // The key by its code, as the key step showed it ("public part" was jargon to the artist).
          h("dt", tr("Contains")), h("dd", tr`Your wallet address, this key's code (it ends ${kc}) and its share. It doesn't contain your internet address or where you are.`))))));
  // The bar's pill says what just happened ("Getting
  // ready" beside "You're a validator."); the card under the lede says
  // what it is getting ready for.
  // The bar's own "Authorized" pill (app.js PILL.authorized).
  return { top: { plain: true, status: "authorized" }, main, foot: false, title: tr("You're a validator"), motion: t == null ? "peak" : null };
}
